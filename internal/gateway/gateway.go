package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/mosajjal/sniproxy/v2/internal/subscription"
	sniproxy "github.com/mosajjal/sniproxy/v2/pkg"
	"github.com/rcrowley/go-metrics"
	"github.com/rs/zerolog"
	"github.com/txthinking/socks5"
	"golang.org/x/net/proxy"
)

// RuntimeState 是单一不可变运行时快照，将配置、策略快照、独立上游 DNS 客户端、出站拨号器
// 与专属 HTTP 连接池绑定在同一个版本号下，通过单一 atomic.Pointer 原子切换，
// 确保同一条请求绝不混用新旧配置，且不同配置版本之间绝不跨版本复用 HTTP Keep-Alive 连接池。
type RuntimeState struct {
	Version          uint64
	LoadedAt         time.Time
	Config           *Config
	Policy           *policy.Snapshot
	UpstreamURI      string
	UpstreamClient   sniproxy.DNSClient
	PreferredVersion string
	Dialer           proxy.Dialer
	UseSOCKS5        bool
	HTTPTransport    *http.Transport
	LogLevel         zerolog.Level
}

type httpReqContextKey struct{}

type httpRequestState struct {
	runtime        *RuntimeState
	srcAddr        net.Addr
	clientIPStr    string
	hostHeader     string
	normalizedHost string

	mu             sync.Mutex
	targetIP       string
	reusedConn     bool
	policyBlocked  bool
	failureReason  policy.Reason
	failureDetail  string
}

func (s *httpRequestState) setDialResult(targetIP string, policyBlocked bool, reason policy.Reason, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if targetIP != "" {
		s.targetIP = targetIP
	}
	s.policyBlocked = policyBlocked
	s.failureReason = reason
	s.failureDetail = detail
}

func (s *httpRequestState) setReusedRemote(targetIP string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reusedConn = true
	if s.targetIP == "" && targetIP != "" {
		s.targetIP = targetIP
	}
}

func (s *httpRequestState) snapshot() (targetIP string, reused bool, policyBlocked bool, reason policy.Reason, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.targetIP, s.reusedConn, s.policyBlocked, s.failureReason, s.failureDetail
}

type httpsConnContextKey struct{}

type httpsConnectionState struct {
	runtime       *RuntimeState
	srcAddr       net.Addr
	clientIPStr   string
	normalizedSNI string
}

// Option 用于自定义 Gateway 初始化（例如注入日志器、本地测试用自定义上游解析器或 Dialer）。
type Option func(*Gateway)

// WithLogger 指定网关使用的 zerolog.Logger。
func WithLogger(l zerolog.Logger) Option {
	return func(g *Gateway) {
		g.logger = l
	}
}

// WithUpstreamResolverOverride 覆盖上游 DNS 解析器（主要用于可控本地测试）。
func WithUpstreamResolverOverride(r rdns.Resolver) Option {
	return func(g *Gateway) {
		g.overrideResolver = r
	}
}

// WithDialerOverride 覆盖出站 TCP 拨号器（主要用于可控本地测试，不绕过任何策略或目标 IP 检查）。
func WithDialerOverride(d proxy.Dialer) Option {
	return func(g *Gateway) {
		g.overrideDialer = d
	}
}

// WithConfigPath 绑定磁盘配置文件路径，供 ReloadFromFile 热重载使用。
func WithConfigPath(path string) Option {
	return func(g *Gateway) {
		g.configPath = path
	}
}

// WithSubscriptionCacheDir 指定远程黑名单订阅本地缓存目录（留空则默认位于配置文件同级 subscriptions/ 下）。
func WithSubscriptionCacheDir(dir string) Option {
	return func(g *Gateway) {
		g.subCacheDir = strings.TrimSpace(dir)
	}
}

// WithSubscriptionTestOptions 仅用于可控自动化测试（如允许本地 httptest HTTP 订阅源）。
func WithSubscriptionTestOptions(allowHTTP, allowPrivate bool) Option {
	return func(g *Gateway) {
		g.subAllowHTTPTest = allowHTTP
		g.subAllowPrivateTest = allowPrivate
	}
}

// Gateway 是严格白名单隔离网关的核心协调器，实现 sniproxy.GatewayHooks。
// 所有安全策略、客户端白名单、目标 IP 拦截与上游 DNS 均在服务对外监听前同步完成初始化。
type Gateway struct {
	configPath          string
	subCacheDir         string
	subAllowHTTPTest    bool
	subAllowPrivateTest bool
	logger              zerolog.Logger
	policyEngine        *policy.Engine
	logStore            *logging.Store
	subMgr              *subscription.Manager
	connCheck           ConnectivityTracker
	stats               *Stats
	state               atomic.Pointer[RuntimeState]
	proxyCfg            *sniproxy.Config
	selfIPs             []netip.Addr
	overrideResolver    rdns.Resolver
	overrideDialer      proxy.Dialer
	reloadMu            sync.Mutex
	pendingRestartCfg   *Config // 受 reloadMu 保护：记录已落盘但需重启才生效的磁盘配置，防止被后续热更新覆盖
}

// NewFromFile 从 YAML 配置文件同步初始化严格模式网关。
// 任何文件缺失、语法错误、策略非法或网络参数异常均立即返回错误（Fail-Closed）。
func NewFromFile(path string, opts ...Option) (*Gateway, error) {
	cfg, err := LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	opts = append([]Option{WithConfigPath(path)}, opts...)
	return New(cfg, opts...)
}

// New 使用已校验的配置同步初始化严格模式网关。
func New(cfg *Config, opts ...Option) (*Gateway, error) {
	if cfg == nil {
		return nil, fmt.Errorf("gateway config is nil")
	}
	cfgCopy := cfg.Clone()
	cfgCopy.normalizeDefaults()
	if err := cfgCopy.Validate(); err != nil {
		return nil, err
	}

	g := &Gateway{
		logger:       zerolog.Nop(),
		policyEngine: policy.NewEngine(),
		stats:        NewStats(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}

	// 初始化有界访问日志存储
	logStore, err := logging.NewStore(logging.Options{
		MaxEntries:   cfgCopy.Logging.MaxEntries,
		Retention:    cfgCopy.Logging.RetentionDuration(),
		FilePath:     cfgCopy.Logging.AccessLogFile,
		MaxFileBytes: int64(cfgCopy.Logging.MaxFileMB) * 1024 * 1024,
		Logger:       &g.logger,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize access log store: %w", err)
	}
	g.logStore = logStore

	// 收集出站接口地址（如配置）并构造底层监听配置
	baseCfg, selfIPs, err := g.buildBaseSNIProxyConfig(cfgCopy)
	if err != nil {
		_ = logStore.Close()
		return nil, err
	}
	g.proxyCfg = baseCfg
	g.selfIPs = selfIPs

	// 初始化远程黑名单订阅管理器（立即加载本地缓存，不阻塞等待远程网络）
	cacheDir := g.subCacheDir
	if cacheDir == "" && g.configPath != "" {
		cacheDir = filepath.Join(filepath.Dir(g.configPath), "subscriptions")
	}
	subMgr, err := subscription.NewManager(subscription.Options{
		CacheDir:         cacheDir,
		Logger:           g.logger,
		SelfIPs:          g.selfIPs,
		AllowHTTPForTest: g.subAllowHTTPTest,
		AllowPrivateTest: g.subAllowPrivateTest,
		SOCKS5DialerFn: func() (proxy.Dialer, bool, error) {
			st := g.state.Load()
			if st == nil {
				return nil, false, errors.New("gateway runtime state not ready")
			}
			return st.Dialer, st.UseSOCKS5, nil
		},
		OnRulesUpdated: func() {
			if err := g.RebuildPolicyFromSubscriptions(); err != nil {
				g.logger.Error().Err(err).Msg("failed to rebuild policy snapshot after subscription update")
			}
		},
	}, cfgCopy.Subscriptions)
	if err != nil {
		_ = logStore.Close()
		return nil, fmt.Errorf("failed to initialize subscription manager: %w", err)
	}
	g.subMgr = subMgr

	// 构建初始统一不可变 RuntimeState（策略 + 配置 + 独立上游 DNS + 严格 Dialer 同版本同步初始化）
	initialState, err := g.compileRuntimeState(cfgCopy, baseCfg)
	if err != nil {
		_ = logStore.Close()
		return nil, err
	}

	// 单一原子写入，并在对外监听之前完成同步生效（含全局日志等级）
	g.policyEngine.StoreSnapshot(initialState.Policy)
	g.state.Store(initialState)
	zerolog.SetGlobalLevel(initialState.LogLevel)
	baseCfg.DNSClient = initialState.UpstreamClient
	baseCfg.Dialer = initialState.Dialer
	baseCfg.GatewayHooks = g

	return g, nil
}

func (g *Gateway) buildBaseSNIProxyConfig(cfg *Config) (*sniproxy.Config, []netip.Addr, error) {
	c := &sniproxy.Config{
		PublicIPv4:            cfg.Network.GatewayIPv4,
		PublicIPv6:            cfg.Network.GatewayIPv6,
		UpstreamDNS:           cfg.Network.UpstreamDNS,
		UpstreamDNSOverSocks5: cfg.Network.UpstreamDNSOverSOCKS5,
		UpstreamSOCKS5:        cfg.Network.UpstreamSOCKS5,
		BindDNSOverUDP:        cfg.Network.BindDNSUDP,
		BindDNSOverTCP:        cfg.Network.BindDNSTCP,
		BindHTTP:              cfg.Network.BindHTTP,
		BindHTTPAdditional:    cfg.Network.BindHTTPAdditional,
		BindHTTPS:             cfg.Network.BindHTTPS,
		BindHTTPSAdditional:   cfg.Network.BindHTTPSAdditional,
		Interface:             cfg.Network.OutboundInterface,
		PreferredVersion:      cfg.ToPreferredVersion(),
		BindPrometheus:        cfg.Network.BindPrometheus,
		BindPprof:             cfg.Network.BindPprof,
		AllowConnToLocal:      false, // 严格模式强制禁止访问本机与私网目标
		ReceivedHTTP:          metrics.NewCounter(),
		ProxiedHTTP:           metrics.NewCounter(),
		ReceivedHTTPS:         metrics.NewCounter(),
		ProxiedHTTPS:          metrics.NewCounter(),
		ReceivedDNS:           metrics.NewCounter(),
		ProxiedDNS:            metrics.NewCounter(),
	}

	var selfIPs []netip.Addr
	if cfg.Network.OutboundInterface != "" {
		ief, err := net.InterfaceByName(cfg.Network.OutboundInterface)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to find outbound interface %q: %w", cfg.Network.OutboundInterface, err)
		}
		addrs, err := ief.Addrs()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to list addresses of interface %q: %w", cfg.Network.OutboundInterface, err)
		}
		for _, addr := range addrs {
			ipStr, _, _ := strings.Cut(addr.String(), "/")
			if ipAddr, err := netip.ParseAddr(ipStr); err == nil {
				c.SourceAddr = append(c.SourceAddr, ipAddr.Unmap())
				selfIPs = append(selfIPs, ipAddr.Unmap())
			}
		}
	}

	if c.BindHTTP != "" {
		if err := c.SetBindHTTPListeners(g.logger); err != nil {
			return nil, nil, fmt.Errorf("failed to setup HTTP listeners: %w", err)
		}
	}
	if c.BindHTTPS != "" {
		if err := c.SetBindHTTPSListeners(g.logger); err != nil {
			return nil, nil, fmt.Errorf("failed to setup HTTPS listeners: %w", err)
		}
	}
	return c, selfIPs, nil
}

// buildStrictDialer 构造出站 TCP 拨号器。
// 严格禁止原版 SetDialer 中的空指针崩溃与静默回退直连：配置了 upstream_socks5 时必须初始化成功，否则报错。
func (g *Gateway) buildStrictDialer(cfg *Config) (proxy.Dialer, bool, error) {
	if g.overrideDialer != nil {
		return g.overrideDialer, strings.TrimSpace(cfg.Network.UpstreamSOCKS5) != "", nil
	}
	raw := strings.TrimSpace(cfg.Network.UpstreamSOCKS5)
	if raw == "" {
		return proxy.Direct, false, nil
	}
	uri, err := url.Parse(raw)
	if err != nil || uri.Scheme != "socks5" || uri.Host == "" {
		return nil, true, fmt.Errorf("invalid strict upstream_socks5 %q", RedactURL(raw))
	}
	var user, pass string
	if uri.User != nil {
		user = uri.User.Username()
		pass, _ = uri.User.Password()
	}
	client, err := socks5.NewClient(uri.Host, user, pass, sniproxy.SOCKS5TCPTimeout, sniproxy.SOCKS5UDPTimeout)
	if err != nil {
		return nil, true, fmt.Errorf("failed to initialize SOCKS5 dialer %q (direct fallback is forbidden): %s", RedactURL(raw), RedactString(err.Error()))
	}
	return client, true, nil
}

// buildStrictUpstreamDNS 构造独立上游 DNS 客户端。
// 若启用了 upstream_dns_over_socks5，失败时直接返回错误，绝不静默降级为直连 DNS。
func (g *Gateway) buildStrictUpstreamDNS(cfg *Config, baseCfg *sniproxy.Config) (sniproxy.DNSClient, error) {
	if g.overrideResolver != nil {
		return sniproxy.DNSClient{Resolver: g.overrideResolver, C: baseCfg}, nil
	}
	var dnsProxy string
	if cfg.Network.UpstreamDNSOverSOCKS5 {
		dnsProxy = strings.TrimSpace(cfg.Network.UpstreamSOCKS5)
		if dnsProxy == "" {
			return sniproxy.DNSClient{}, errors.New("upstream_dns_over_socks5=true requires upstream_socks5")
		}
	}
	client, err := sniproxy.NewDNSClient(baseCfg, cfg.Network.UpstreamDNS, false, dnsProxy)
	if err != nil {
		return sniproxy.DNSClient{}, fmt.Errorf("failed to initialize independent upstream DNS client %q (proxy=%t, direct fallback forbidden): %s",
			RedactURL(cfg.Network.UpstreamDNS), cfg.Network.UpstreamDNSOverSOCKS5, RedactString(err.Error()))
	}
	return *client, nil
}

func (g *Gateway) compileRuntimeState(cfg *Config, baseCfg *sniproxy.Config) (*RuntimeState, error) {
	dialer, useSOCKS5, err := g.buildStrictDialer(cfg)
	if err != nil {
		return nil, err
	}
	dnsClient, err := g.buildStrictUpstreamDNS(cfg, baseCfg)
	if err != nil {
		return nil, err
	}
	pCfg := cfg.ToPolicyConfig(g.selfIPs)
	if g.subMgr != nil {
		subRules := g.subMgr.EffectiveRules()
		if len(subRules) > 0 {
			combined := make([]policy.BlacklistRule, 0, len(pCfg.Blacklist)+len(subRules))
			combined = append(combined, pCfg.Blacklist...)
			combined = append(combined, subRules...)
			pCfg.Blacklist = combined
		}
	}
	snap, err := g.policyEngine.CompileNextSnapshot(pCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to compile policy snapshot: %w", err)
	}
	logLvl, err := ParseLogLevel(cfg.Logging.Level)
	if err != nil {
		return nil, err
	}
	st := &RuntimeState{
		Version:          snap.Version(),
		LoadedAt:         time.Now().UTC(),
		Config:           cfg.Clone(),
		Policy:           snap,
		UpstreamURI:      cfg.Network.UpstreamDNS,
		UpstreamClient:   dnsClient,
		PreferredVersion: cfg.ToPreferredVersion(),
		Dialer:           dialer,
		UseSOCKS5:        useSOCKS5,
		LogLevel:         logLvl,
	}
	// 每个 RuntimeState 持有专属 HTTP Transport：同版本内可复用 Keep-Alive 连接池，
	// 热更新后切换至全新 Transport 并立即关闭旧版本空闲连接，杜绝跨配置版本复用旧上游/旧策略连接。
	st.HTTPTransport = &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     90 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return g.dialHTTPWithRuntime(ctx, st, network, addr)
		},
	}
	return st, nil
}

// SNIProxyConfig 返回已挂载严格 GatewayHooks 的底层 sniproxy.Config。
func (g *Gateway) SNIProxyConfig() *sniproxy.Config {
	return g.proxyCfg
}

// RuntimeSnapshot 返回当前单一不可变 RuntimeState 指针。
func (g *Gateway) RuntimeSnapshot() *RuntimeState {
	return g.state.Load()
}

// CurrentLogLevel 返回当前生效快照的日志等级。
func (g *Gateway) CurrentLogLevel() zerolog.Level {
	if st := g.state.Load(); st != nil {
		return st.LogLevel
	}
	return zerolog.GlobalLevel()
}

// Config 返回当前生效配置的深拷贝。
func (g *Gateway) Config() *Config {
	st := g.state.Load()
	if st == nil || st.Config == nil {
		return nil
	}
	return st.Config.Clone()
}

// ConfigPath 返回当前绑定的配置文件磁盘路径。
func (g *Gateway) ConfigPath() string {
	return g.configPath
}

// PolicyEngine 返回共享的严格白名单策略引擎。
func (g *Gateway) PolicyEngine() *policy.Engine {
	return g.policyEngine
}

// LogStore 返回有界访问日志存储。
func (g *Gateway) LogStore() *logging.Store {
	return g.logStore
}

// SubscriptionManager 返回远程黑名单订阅管理器。
func (g *Gateway) SubscriptionManager() *subscription.Manager {
	return g.subMgr
}

// StartSubscriptions 启动远程黑名单订阅后台定时更新。
func (g *Gateway) StartSubscriptions(ctx context.Context) {
	if g.subMgr != nil {
		g.subMgr.Start(ctx)
	}
}

// RebuildPolicyFromSubscriptions 在订阅规则更新后原子重建不可变策略快照（不修改 gateway.yaml，无临时放行窗口）。
func (g *Gateway) RebuildPolicyFromSubscriptions() error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cur := g.state.Load()
	if cur == nil || cur.Config == nil {
		return errors.New("gateway runtime state is not initialized")
	}
	pCfg := cur.Config.ToPolicyConfig(g.selfIPs)
	if g.subMgr != nil {
		subRules := g.subMgr.EffectiveRules()
		if len(subRules) > 0 {
			combined := make([]policy.BlacklistRule, 0, len(pCfg.Blacklist)+len(subRules))
			combined = append(combined, pCfg.Blacklist...)
			combined = append(combined, subRules...)
			pCfg.Blacklist = combined
		}
	}
	nextSnap, err := g.policyEngine.CompileNextSnapshot(pCfg)
	if err != nil {
		return err
	}
	nextState := *cur
	nextState.Version = nextSnap.Version()
	nextState.LoadedAt = time.Now().UTC()
	nextState.Policy = nextSnap

	g.state.Store(&nextState)
	g.policyEngine.StoreSnapshot(nextSnap)
	g.prunePendingForSnapshot(nextSnap)
	return nil
}

func (g *Gateway) prunePendingForSnapshot(snap *policy.Snapshot) {
	if g.logStore == nil || snap == nil {
		return
	}
	g.logStore.PrunePending(func(domain string) bool {
		if hits := snap.CheckBlacklist(domain); len(hits) > 0 {
			return true
		}
		if cur := g.state.Load(); cur != nil && cur.Config != nil {
			if cur.Config.LocalConnectivityCheck.NintendoSwitch.Enabled && IsNintendoCheckDomain(domain) {
				return true
			}
			for _, d := range cur.Config.Domains {
				if !d.Enabled {
					continue
				}
				if d.MatchType == policy.MatchExact && strings.EqualFold(strings.TrimSpace(d.Pattern), domain) {
					return true
				}
				if d.MatchType == policy.MatchWildcard && strings.HasPrefix(strings.ToLower(d.Pattern), "*.") {
					base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d.Pattern)), "*.")
					if strings.HasSuffix(domain, "."+base) || (d.IncludeApex && domain == base) {
						return true
					}
				}
			}
		}
		return false
	})
}

// StatsSnapshot 返回实时运行统计与活动连接快照。
func (g *Gateway) StatsSnapshot() StatsSnapshot {
	st := g.state.Load()
	var ver uint64
	var domains, blacklistRules, clients int
	if st != nil && st.Policy != nil {
		ps := st.Policy.Stats()
		ver = ps.Version
		domains = ps.EnabledExactCount + ps.EnabledWildcardCount
		blacklistRules = ps.EnabledBlacklistExactCount + ps.EnabledBlacklistWildcardCount
		clients = ps.EnabledClientCount
	}
	snap := g.stats.Snapshot(ver, domains, clients)
	snap.EnabledBlacklistRules = blacklistRules
	if g.logStore != nil {
		snap.PendingDomainCount = g.logStore.PendingCount()
	}
	return snap
}

// Close 释放日志句柄并关闭当前 HTTP 连接池中的空闲连接。
func (g *Gateway) Close() error {
	if st := g.state.Load(); st != nil && st.HTTPTransport != nil {
		st.HTTPTransport.CloseIdleConnections()
	}
	if g.logStore != nil {
		return g.logStore.Close()
	}
	return nil
}

// ReloadFromFile 从绑定的配置文件原子热重载策略与上游 DNS。
// 与管理后台配置持久化共用同一把 reloadMu 串行锁：读盘、校验、编译与快照切换均在临界区内完成，
// 杜绝 SIGHUP 热加载与后台保存并发时发生旧配置覆盖新配置的竞态。
func (g *Gateway) ReloadFromFile() error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	if g.configPath == "" {
		return fmt.Errorf("gateway has no config file path bound")
	}
	newCfg, err := LoadConfigFile(g.configPath)
	if err != nil {
		g.stats.RecordReload(err)
		return err
	}
	return g.applyConfigLocked(newCfg, false)
}

// ApplyConfig 原子热更新运行配置（使用单一 RuntimeState 指针完成一次性提交）。
func (g *Gateway) ApplyConfig(newCfg *Config) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	return g.applyConfigLocked(newCfg, false)
}

// applyConfigLocked 必须在持有 g.reloadMu 时调用。
// 1. 若变更了必须重启才能生效的字段，直接拒绝热更新并返回 *RestartRequiredError；
// 2. 若任何校验、SOCKS5 或上游 DNS 初始化失败，返回错误并保持原有完整快照不变；
// 3. 若 persist=true 且绑定了 configPath，先原子写盘成功后再切换内存态；
// 4. 单次原子切换 g.state，并回收上一版本 HTTP Transport 空闲连接。
func (g *Gateway) applyConfigLocked(newCfg *Config, persist bool) error {
	if newCfg == nil {
		err := fmt.Errorf("cannot apply nil gateway config")
		g.stats.RecordReload(err)
		return err
	}

	cp := newCfg.Clone()
	cp.normalizeDefaults()
	if err := cp.Validate(); err != nil {
		g.stats.RecordReload(err)
		return err
	}

	if cur := g.state.Load(); cur != nil && cur.Config != nil {
		if restartFields := DetectRestartRequiredChanges(cur.Config, cp); len(restartFields) > 0 {
			err := &RestartRequiredError{Fields: restartFields}
			g.stats.RecordReload(err)
			return err
		}
	}

	// 先同步订阅源配置（保留已缓存规则，移除已删除订阅缓存），再编译含最新订阅规则的单一原子快照
	if g.subMgr != nil {
		g.subMgr.SyncSources(cp.Subscriptions)
	}

	nextState, err := g.compileRuntimeState(cp, g.proxyCfg)
	if err != nil {
		g.stats.RecordReload(err)
		return err
	}

	if persist && g.configPath != "" {
		// 若此前已通过 SaveForRestart 保存过待重启配置，仅将本次热更新字段合并进磁盘配置，
		// 严格保留已保存的必须重启字段，防止后续热操作覆盖待重启配置。
		diskCfg := cp
		if g.pendingRestartCfg != nil {
			merged := g.pendingRestartCfg.Clone()
			CopyHotReloadableFields(merged, cp)
			diskCfg = merged
		}
		if err := SaveConfigFile(g.configPath, diskCfg); err != nil {
			g.stats.RecordReload(err)
			return err
		}
		if g.pendingRestartCfg != nil {
			g.pendingRestartCfg = diskCfg.Clone()
		}
	}

	// 单一原子切换 RuntimeState（并同步更新 policyEngine、全局日志等级与保留周期），
	// 切换完成后主动回收上一版本 HTTP Transport 的空闲连接，避免残留旧连接占用资源。
	prevState := g.state.Swap(nextState)
	g.policyEngine.StoreSnapshot(nextState.Policy)
	g.prunePendingForSnapshot(nextState.Policy)
	zerolog.SetGlobalLevel(nextState.LogLevel)
	if prevState != nil && prevState.HTTPTransport != nil {
		prevState.HTTPTransport.CloseIdleConnections()
	}
	if g.logStore != nil {
		g.logStore.SetRetention(cp.Logging.RetentionDuration())
	}
	if g.pendingRestartCfg == nil {
		g.stats.SetPendingRestart(nil)
	}
	g.stats.RecordReload(nil)
	return nil
}

// StrictMode 实现 sniproxy.GatewayHooks。
func (g *Gateway) StrictMode() bool {
	return true
}

// HandleDNS 实现 sniproxy.GatewayHooks，基于单次加载的 RuntimeState 在本地完成全部 DNS 决策。
// 非白名单域名或未授权客户端一律在本地直接拒答，绝不向上游 DNS 发起任何查询。
func (g *Gateway) HandleDNS(srcAddr net.Addr, q dns.Question) ([]dns.RR, int) {
	st := g.state.Load()
	qTypeStr := dns.TypeToString[q.Qtype]
	if qTypeStr == "" {
		qTypeStr = fmt.Sprintf("TYPE%d", q.Qtype)
	}

	clientIP, err := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, err)

	if st == nil || st.Config == nil || st.Policy == nil {
		g.stats.RecordDNS(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    strings.TrimSuffix(strings.ToLower(q.Name), "."),
			QueryType: qTypeStr,
			Action:    policy.ActionDeny,
			Reason:    policy.ReasonPolicyUninitialized,
		})
		return nil, dns.RcodeRefused
	}

	cfg := st.Config

	// 第一层：客户端身份校验（未授权客户端一律拒绝，不能使用本地网络检测）
	cliDec := st.Policy.EvaluateClient(clientIP)
	if !cliDec.Allowed {
		g.stats.RecordDNS(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    strings.TrimSuffix(strings.ToLower(q.Name), "."),
			QueryType: qTypeStr,
			Action:    policy.ActionDeny,
			Reason:    cliDec.Reason,
			Detail:    dns.RcodeToString[dns.RcodeRefused],
		})
		return nil, dns.RcodeRefused
	}

	// 第二层：已启用的内置本地网络检测规则（即使命中远程黑名单，也仅返回本地响应，零外部连接）
	if ans, rc, handled := g.handleLocalDNSProbe(st, srcAddr, clientIPStr, q, qTypeStr); handled {
		return ans, rc
	}

	// 第三~五层：黑名单 > 白名单 > 默认拒绝（待授权）
	dec := st.Policy.Evaluate(clientIP, q.Name)
	domainForLog := dec.NormalizedDomain
	if domainForLog == "" {
		domainForLog = strings.TrimSuffix(strings.ToLower(q.Name), ".")
	}

	if !dec.Allowed {
		g.stats.RecordDNS(false)
		if dec.Reason == policy.ReasonBlacklisted {
			g.stats.RecordBlacklistBlock()
		}
		rcode := rejectRcodeFromConfig(cfg.DNS.RejectRcode)
		if dec.Reason == policy.ReasonClientNotAllowed ||
			dec.Reason == policy.ReasonClientEmptyWhitelist ||
			dec.Reason == policy.ReasonPolicyUninitialized {
			rcode = dns.RcodeRefused
		}
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    domainForLog,
			QueryType: qTypeStr,
			Action:    policy.ActionDeny,
			Reason:    dec.Reason,
			Detail:    dns.RcodeToString[rcode],
			Sources:   dec.BlacklistSources,
		})
		return nil, rcode
	}

	ttl := cfg.DNS.EffectiveTTL()
	switch q.Qtype {
	case dns.TypeA:
		if cfg.Network.IPMode == IPModeIPv6Only || cfg.Network.GatewayIPv4 == "" {
			g.stats.RecordDNS(false)
			g.logStore.Record(logging.AccessEntry{
				Protocol:  "dns",
				ClientIP:  clientIPStr,
				Domain:    domainForLog,
				QueryType: qTypeStr,
				Action:    policy.ActionDeny,
				Reason:    policy.ReasonIPv4Disabled,
				Detail:    "NODATA",
			})
			return nil, dns.RcodeSuccess
		}
		rr := &dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			A: net.ParseIP(cfg.Network.GatewayIPv4).To4(),
		}
		g.stats.RecordDNS(true)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    domainForLog,
			QueryType: qTypeStr,
			Action:    policy.ActionAllow,
			Reason:    policy.ReasonAllowed,
			TargetIP:  cfg.Network.GatewayIPv4,
		})
		return []dns.RR{rr}, dns.RcodeSuccess

	case dns.TypeAAAA:
		if cfg.Network.IPMode == IPModeIPv4Only || cfg.Network.GatewayIPv6 == "" {
			g.stats.RecordDNS(false)
			g.logStore.Record(logging.AccessEntry{
				Protocol:  "dns",
				ClientIP:  clientIPStr,
				Domain:    domainForLog,
				QueryType: qTypeStr,
				Action:    policy.ActionDeny,
				Reason:    policy.ReasonIPv6Disabled,
				Detail:    "NODATA",
			})
			return nil, dns.RcodeSuccess
		}
		rr := &dns.AAAA{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeAAAA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			AAAA: net.ParseIP(cfg.Network.GatewayIPv6).To16(),
		}
		g.stats.RecordDNS(true)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    domainForLog,
			QueryType: qTypeStr,
			Action:    policy.ActionAllow,
			Reason:    policy.ReasonAllowed,
			TargetIP:  cfg.Network.GatewayIPv6,
		})
		return []dns.RR{rr}, dns.RcodeSuccess

	case dns.TypeHTTPS, dns.TypeSVCB:
		if cfg.DNS.ShouldSuppressQUICDNS() {
			g.stats.RecordDNS(false)
			g.logStore.Record(logging.AccessEntry{
				Protocol:  "dns",
				ClientIP:  clientIPStr,
				Domain:    domainForLog,
				QueryType: qTypeStr,
				Action:    policy.ActionDeny,
				Reason:    policy.ReasonQUICSuppressed,
				Detail:    "NODATA",
			})
			return nil, dns.RcodeSuccess
		}
		fallthrough

	default:
		g.stats.RecordDNS(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    domainForLog,
			QueryType: qTypeStr,
			Action:    policy.ActionDeny,
			Reason:    policy.ReasonUnsupportedDNSQType,
			Detail:    "NODATA",
		})
		return nil, dns.RcodeSuccess
	}
}

// BeginHTTPRequest 在 HTTP 请求入口绑定单一 RuntimeState 快照并执行来源 IP 与 Host 域名二次校验。
func (g *Gateway) BeginHTTPRequest(ctx context.Context, srcAddr net.Addr, hostHeader string) (context.Context, bool, string, string) {
	st := g.state.Load()
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	if st == nil || st.Policy == nil {
		g.stats.RecordHTTP(OutcomePolicyDenied)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   hostHeader,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonPolicyUninitialized,
		})
		return ctx, false, "", string(policy.ReasonPolicyUninitialized)
	}

	hostOnly, err := policy.ExtractHostWithoutPort(hostHeader)
	if err != nil {
		g.stats.RecordHTTP(OutcomePolicyDenied)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   hostHeader,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonMissingHost,
			Detail:   err.Error(),
		})
		return ctx, false, "", string(policy.ReasonMissingHost)
	}

	dec := st.Policy.Evaluate(clientIP, hostOnly)
	if !dec.Allowed {
		g.stats.RecordHTTP(OutcomePolicyDenied)
		if dec.Reason == policy.ReasonBlacklisted {
			g.stats.RecordBlacklistBlock()
		}
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   hostOnly,
			Action:   policy.ActionDeny,
			Reason:   dec.Reason,
			Sources:  dec.BlacklistSources,
		})
		return ctx, false, "", string(dec.Reason)
	}

	reqState := &httpRequestState{
		runtime:        st,
		srcAddr:        srcAddr,
		clientIPStr:    clientIPStr,
		hostHeader:     hostHeader,
		normalizedHost: dec.NormalizedDomain,
	}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused && info.Conn != nil && info.Conn.RemoteAddr() != nil {
				if ip, err := policy.ExtractClientIP(info.Conn.RemoteAddr()); err == nil {
					reqState.setReusedRemote(ip.String())
				}
			}
		},
	}
	reqCtx := context.WithValue(ctx, httpReqContextKey{}, reqState)
	reqCtx = httptrace.WithClientTrace(reqCtx, trace)
	return reqCtx, true, dec.NormalizedDomain, string(policy.ReasonAllowed)
}

// RoundTripHTTP 使用本请求绑定的同版本 RuntimeState 专属 HTTP Transport 执行转发，
// 确保不同配置版本之间完全隔离 HTTP 连接池。
func (g *Gateway) RoundTripHTTP(reqCtx context.Context, req *http.Request) (*http.Response, error) {
	reqState, _ := reqCtx.Value(httpReqContextKey{}).(*httpRequestState)
	var st *RuntimeState
	if reqState != nil {
		st = reqState.runtime
	}
	if st == nil {
		st = g.state.Load()
	}
	if st == nil || st.HTTPTransport == nil {
		return nil, errors.New("strict gateway HTTP transport is not initialized")
	}
	return st.HTTPTransport.RoundTrip(req)
}

// DialHTTPUpstream 使用请求上下文绑定的同版本 RuntimeState 完成独立上游解析、非公网目标拦截与拨号。
func (g *Gateway) DialHTTPUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	reqState, _ := ctx.Value(httpReqContextKey{}).(*httpRequestState)
	var st *RuntimeState
	if reqState != nil {
		st = reqState.runtime
	}
	if st == nil {
		st = g.state.Load()
	}
	return g.dialHTTPWithRuntime(ctx, st, network, addr)
}

func (g *Gateway) dialHTTPWithRuntime(ctx context.Context, st *RuntimeState, _ string, addr string) (net.Conn, error) {
	reqState, _ := ctx.Value(httpReqContextKey{}).(*httpRequestState)
	if st == nil || st.Policy == nil || st.UpstreamClient.Resolver == nil {
		return nil, errors.New("strict gateway runtime state is not initialized")
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "80"
	}

	normDomain, err := policy.NormalizeDomain(host)
	if err != nil {
		if reqState != nil {
			reqState.setDialResult("", true, policy.ReasonInvalidDomain, err.Error())
		}
		return nil, fmt.Errorf("strict gateway refused HTTP target %q: %w", host, err)
	}

	dstIP, err := st.UpstreamClient.LookupDomain(normDomain, st.PreferredVersion)
	if err != nil {
		redactedErr := RedactString(err.Error())
		if reqState != nil {
			reqState.setDialResult("", false, policy.ReasonUpstreamDNSFailed, redactedErr)
		}
		return nil, fmt.Errorf("strict gateway upstream DNS resolution failed for %q: %s", normDomain, redactedErr)
	}

	if allowed, reason := st.Policy.CheckDestinationIP(dstIP); !allowed {
		if reqState != nil {
			reqState.setDialResult(dstIP.String(), true, reason, "blocked before dial")
		}
		return nil, fmt.Errorf("destination IP %s blocked (%s)", dstIP.String(), reason)
	}

	targetAddr := net.JoinHostPort(dstIP.String(), port)
	conn, err := g.dialWithState(ctx, st, targetAddr)
	if err != nil {
		redactedErr := RedactString(err.Error())
		if reqState != nil {
			reqState.setDialResult(dstIP.String(), false, policy.ReasonUpstreamConnectFailed, redactedErr)
		}
		return nil, errors.New(redactedErr)
	}

	if reqState != nil {
		reqState.setDialResult(dstIP.String(), false, policy.ReasonAllowed, "")
	}
	return conn, nil
}

// CompleteHTTPRequest 在单次 HTTP RoundTrip 结束时精确完成 1 次请求统计与 1 条审计日志（支持 Keep-Alive 复用）。
func (g *Gateway) CompleteHTTPRequest(ctx context.Context, err error) {
	reqState, ok := ctx.Value(httpReqContextKey{}).(*httpRequestState)
	if !ok || reqState == nil {
		return
	}
	targetIP, reused, policyBlocked, reason, detail := reqState.snapshot()
	if err == nil {
		g.stats.RecordHTTP(OutcomeAllowed)
		d := reqState.hostHeader
		if reused {
			d = d + " (keep-alive reused)"
		}
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: reqState.clientIPStr,
			Domain:   reqState.normalizedHost,
			Action:   policy.ActionAllow,
			Reason:   policy.ReasonAllowed,
			TargetIP: targetIP,
			Detail:   d,
		})
		return
	}

	if reason == "" || reason == policy.ReasonAllowed {
		reason = policy.ReasonUpstreamConnectFailed
	}
	if detail == "" {
		detail = RedactString(err.Error())
	} else {
		detail = RedactString(detail)
	}
	if policyBlocked {
		g.stats.RecordHTTP(OutcomePolicyDenied)
	} else {
		g.stats.RecordHTTP(OutcomeUpstreamFailed)
	}
	g.logStore.Record(logging.AccessEntry{
		Protocol: "http",
		ClientIP: reqState.clientIPStr,
		Domain:   reqState.normalizedHost,
		Action:   policy.ActionDeny,
		Reason:   reason,
		TargetIP: targetIP,
		Detail:   detail,
	})
}

// RecordHTTPSPreAuthDeny 记录 HTTPS 握手前（如读 ClientHello 失败、缺失 SNI）的策略拒绝。
func (g *Gateway) RecordHTTPSPreAuthDeny(srcAddr net.Addr, reason string, detail string) {
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)
	g.stats.RecordHTTPS(OutcomePolicyDenied)
	g.logStore.Record(logging.AccessEntry{
		Protocol: "https",
		ClientIP: clientIPStr,
		Domain:   "",
		Action:   policy.ActionDeny,
		Reason:   policy.Reason(reason),
		Detail:   RedactString(detail),
	})
}

// BeginHTTPSConnection 在提取 SNI 后加载单一 RuntimeState 快照并执行客户端与 SNI 二次校验。
func (g *Gateway) BeginHTTPSConnection(srcAddr net.Addr, sni string) (context.Context, bool, string, string) {
	st := g.state.Load()
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	if st == nil || st.Policy == nil {
		g.stats.RecordHTTPS(OutcomePolicyDenied)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "https",
			ClientIP: clientIPStr,
			Domain:   strings.TrimSpace(sni),
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonPolicyUninitialized,
		})
		return context.Background(), false, "", string(policy.ReasonPolicyUninitialized)
	}

	// 启用了 Nintendo 本地网络检测时，针对这三个检测域名的 HTTPS 连接必须明确拒绝，绝不回退至公网代理
	if st.Config != nil && st.Config.LocalConnectivityCheck.NintendoSwitch.Enabled {
		if normSNI, err := policy.NormalizeDomain(sni); err == nil && IsNintendoCheckDomain(normSNI) {
			g.stats.RecordHTTPS(OutcomePolicyDenied)
			g.logStore.Record(logging.AccessEntry{
				Protocol: "https",
				ClientIP: clientIPStr,
				Domain:   normSNI,
				Action:   policy.ActionDeny,
				Reason:   policy.ReasonLocalProbeRejected,
				Detail:   "本地网络检测仅允许 HTTP GET /，拒绝 HTTPS 代理",
			})
			return context.Background(), false, "", string(policy.ReasonLocalProbeRejected)
		}
	}

	dec := st.Policy.Evaluate(clientIP, sni)
	if !dec.Allowed {
		g.stats.RecordHTTPS(OutcomePolicyDenied)
		if dec.Reason == policy.ReasonBlacklisted {
			g.stats.RecordBlacklistBlock()
		}
		g.logStore.Record(logging.AccessEntry{
			Protocol: "https",
			ClientIP: clientIPStr,
			Domain:   strings.TrimSpace(sni),
			Action:   policy.ActionDeny,
			Reason:   dec.Reason,
			Sources:  dec.BlacklistSources,
		})
		return context.Background(), false, "", string(dec.Reason)
	}

	connState := &httpsConnectionState{
		runtime:       st,
		srcAddr:       srcAddr,
		clientIPStr:   clientIPStr,
		normalizedSNI: dec.NormalizedDomain,
	}
	return context.WithValue(context.Background(), httpsConnContextKey{}, connState), true, dec.NormalizedDomain, string(policy.ReasonAllowed)
}

// ResolveAndDialHTTPS 使用同版本 RuntimeState 完成上游 DNS 解析、非公网目标拦截与出站拨号，
// 并在结果最终确定时精确记录恰好 1 次统计与 1 条审计日志。
func (g *Gateway) ResolveAndDialHTTPS(connCtx context.Context, lookupDomain string, port int) (net.Conn, string, error) {
	connState, _ := connCtx.Value(httpsConnContextKey{}).(*httpsConnectionState)
	if connState == nil || connState.runtime == nil {
		return nil, "", errors.New("missing HTTPS connection runtime state")
	}
	st := connState.runtime

	dstIP, err := st.UpstreamClient.LookupDomain(lookupDomain, st.PreferredVersion)
	if err != nil {
		redactedErr := RedactString(err.Error())
		g.stats.RecordHTTPS(OutcomeUpstreamFailed)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "https",
			ClientIP: connState.clientIPStr,
			Domain:   connState.normalizedSNI,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonUpstreamDNSFailed,
			Detail:   redactedErr,
		})
		return nil, "", errors.New(redactedErr)
	}

	if allowed, reason := st.Policy.CheckDestinationIP(dstIP); !allowed {
		g.stats.RecordHTTPS(OutcomePolicyDenied)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "https",
			ClientIP: connState.clientIPStr,
			Domain:   connState.normalizedSNI,
			Action:   policy.ActionDeny,
			Reason:   reason,
			TargetIP: dstIP.String(),
		})
		return nil, dstIP.String(), fmt.Errorf("destination IP %s blocked (%s)", dstIP.String(), reason)
	}

	targetAddr := net.JoinHostPort(dstIP.String(), strconv.Itoa(port))
	target, err := g.dialWithState(connCtx, st, targetAddr)
	if err != nil {
		redactedErr := RedactString(err.Error())
		g.stats.RecordHTTPS(OutcomeUpstreamFailed)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "https",
			ClientIP: connState.clientIPStr,
			Domain:   connState.normalizedSNI,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonUpstreamConnectFailed,
			TargetIP: dstIP.String(),
			Detail:   redactedErr,
		})
		return nil, dstIP.String(), errors.New(redactedErr)
	}

	g.stats.RecordHTTPS(OutcomeAllowed)
	g.logStore.Record(logging.AccessEntry{
		Protocol: "https",
		ClientIP: connState.clientIPStr,
		Domain:   connState.normalizedSNI,
		Action:   policy.ActionAllow,
		Reason:   policy.ReasonAllowed,
		TargetIP: dstIP.String(),
	})
	return target, dstIP.String(), nil
}

// ResolveUpstreamIP 使用当前生效快照的独立上游 DNS 解析目标域名。
func (g *Gateway) ResolveUpstreamIP(domain string) (netip.Addr, error) {
	st := g.state.Load()
	if st == nil || st.UpstreamClient.Resolver == nil {
		return netip.Addr{}, fmt.Errorf("upstream DNS client is not initialized")
	}
	return st.UpstreamClient.LookupDomain(domain, st.PreferredVersion)
}

// TrackConnection 实现 sniproxy.GatewayHooks，实时维护活动连接计数。
func (g *Gateway) TrackConnection(proto string) func() {
	return g.stats.TrackConn(proto)
}

func (g *Gateway) dialWithState(ctx context.Context, st *RuntimeState, targetAddr string) (net.Conn, error) {
	// 配置了 SOCKS5 或测试注入自定义 Dialer 时，严格使用对应 Dialer，绝不静默降级为直连。
	if st.Dialer != nil && st.Dialer != proxy.Direct {
		return st.Dialer.Dial("tcp", targetAddr)
	}
	if st.UseSOCKS5 {
		return nil, errors.New("SOCKS5 dialer is required by configuration but unavailable (direct fallback forbidden)")
	}
	var localTCPAddr *net.TCPAddr
	if g.proxyCfg != nil {
		if srcIP := g.proxyCfg.PickSrcAddr(st.PreferredVersion); srcIP != nil {
			localTCPAddr = &net.TCPAddr{IP: srcIP, Port: 0}
		}
	}
	d := net.Dialer{
		Timeout:   10 * time.Second,
		LocalAddr: localTCPAddr,
	}
	return d.DialContext(ctx, "tcp", targetAddr)
}

func rejectRcodeFromConfig(v string) int {
	if strings.EqualFold(strings.TrimSpace(v), RejectREFUSED) {
		return dns.RcodeRefused
	}
	return dns.RcodeNameError
}

func formatAddr(srcAddr net.Addr, ip netip.Addr, err error) string {
	if err == nil && ip.IsValid() {
		return ip.String()
	}
	if srcAddr != nil {
		return srcAddr.String()
	}
	return ""
}
