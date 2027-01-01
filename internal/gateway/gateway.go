package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	sniproxy "github.com/mosajjal/sniproxy/v2/pkg"
	"github.com/rcrowley/go-metrics"
	"github.com/rs/zerolog"
	"golang.org/x/net/proxy"
)

// upstreamResolverHolder 包装可原子替换的上游 DNS 解析器与偏好版本。
type upstreamResolverHolder struct {
	uri              string
	dnsClient        sniproxy.DNSClient
	preferredVersion string
}

// Option 用于自定义 Gateway 初始化（例如注入日志器、本地测试用自定义上游解析器或 Dialer）。
type Option func(*Gateway)

// WithLogger 指定网关使用的 zerolog.Logger。
func WithLogger(l zerolog.Logger) Option {
	return func(g *Gateway) {
		g.logger = l
	}
}

// WithUpstreamResolverOverride 覆盖上游 DNS 解析器构建器（主要用于可控本地测试）。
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

// Gateway 是严格白名单隔离网关的核心协调器，实现 sniproxy.GatewayHooks。
// 所有安全策略、客户端白名单、目标 IP 拦截与上游 DNS 均在服务对外监听前同步完成初始化。
type Gateway struct {
	configPath       string
	logger           zerolog.Logger
	policyEngine     *policy.Engine
	logStore         *logging.Store
	stats            *Stats
	config           atomic.Pointer[Config]
	upstream         atomic.Pointer[upstreamResolverHolder]
	proxyCfg         *sniproxy.Config
	selfIPs          []netip.Addr
	overrideResolver rdns.Resolver
	overrideDialer   proxy.Dialer
	reloadMu         sync.Mutex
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

	// 收集出站接口地址（如配置）与本机网关地址
	baseCfg, selfIPs, err := g.buildBaseSNIProxyConfig(cfgCopy)
	if err != nil {
		_ = logStore.Close()
		return nil, err
	}
	g.proxyCfg = baseCfg
	g.selfIPs = selfIPs

	// 构建独立上游 DNS 客户端
	holder, err := g.buildUpstreamHolder(cfgCopy, baseCfg)
	if err != nil {
		_ = logStore.Close()
		return nil, err
	}

	// 同步编译并应用策略快照（必须在监听对外开放之前完成）
	if err := g.policyEngine.Apply(cfgCopy.ToPolicyConfig(selfIPs)); err != nil {
		_ = logStore.Close()
		return nil, fmt.Errorf("failed to compile initial policy snapshot: %w", err)
	}

	g.config.Store(cfgCopy)
	g.upstream.Store(holder)
	baseCfg.DNSClient = holder.dnsClient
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

	if g.overrideDialer != nil {
		c.Dialer = g.overrideDialer
	} else {
		if err := c.SetDialer(g.logger); err != nil {
			return nil, nil, fmt.Errorf("failed to setup dialer: %w", err)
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

func (g *Gateway) buildUpstreamHolder(cfg *Config, baseCfg *sniproxy.Config) (*upstreamResolverHolder, error) {
	if g.overrideResolver != nil {
		return &upstreamResolverHolder{
			uri:              cfg.Network.UpstreamDNS,
			dnsClient:        sniproxy.DNSClient{Resolver: g.overrideResolver, C: baseCfg},
			preferredVersion: cfg.ToPreferredVersion(),
		}, nil
	}

	var dnsProxy string
	if cfg.Network.UpstreamSOCKS5 != "" && cfg.Network.UpstreamDNSOverSOCKS5 {
		dnsProxy = cfg.Network.UpstreamSOCKS5
	}
	client, err := sniproxy.NewDNSClient(baseCfg, cfg.Network.UpstreamDNS, false, dnsProxy)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize independent upstream DNS client %q: %w", cfg.Network.UpstreamDNS, err)
	}
	return &upstreamResolverHolder{
		uri:              cfg.Network.UpstreamDNS,
		dnsClient:        *client,
		preferredVersion: cfg.ToPreferredVersion(),
	}, nil
}

// SNIProxyConfig 返回已挂载严格 GatewayHooks 的底层 sniproxy.Config。
func (g *Gateway) SNIProxyConfig() *sniproxy.Config {
	return g.proxyCfg
}

// Config 返回当前生效配置的深拷贝。
func (g *Gateway) Config() *Config {
	cur := g.config.Load()
	if cur == nil {
		return nil
	}
	return cur.Clone()
}

// PolicyEngine 返回共享的严格白名单策略引擎。
func (g *Gateway) PolicyEngine() *policy.Engine {
	return g.policyEngine
}

// LogStore 返回有界访问日志存储。
func (g *Gateway) LogStore() *logging.Store {
	return g.logStore
}

// StatsSnapshot 返回实时运行统计与活动连接快照。
func (g *Gateway) StatsSnapshot() StatsSnapshot {
	pStats := g.policyEngine.Stats()
	return g.stats.Snapshot(
		pStats.Version,
		pStats.EnabledExactCount+pStats.EnabledWildcardCount,
		pStats.EnabledClientCount,
	)
}

// Close 释放日志等资源。
func (g *Gateway) Close() error {
	if g.logStore != nil {
		return g.logStore.Close()
	}
	return nil
}

// ReloadFromFile 从绑定的配置文件原子热重载策略与上游 DNS。
// 若文件缺失、解析失败或校验失败，严格保留原有配置与策略，绝不放宽或清空权限。
func (g *Gateway) ReloadFromFile() error {
	if g.configPath == "" {
		return fmt.Errorf("gateway has no config file path bound")
	}
	newCfg, err := LoadConfigFile(g.configPath)
	if err != nil {
		g.stats.RecordReload(err)
		return err
	}
	return g.ApplyConfig(newCfg)
}

// ApplyConfig 原子热更新运行配置（域名白名单、客户端白名单、上游 DNS、IP 模式、DNS 拒答码等）。
// 任何校验或上游初始化失败均直接返回错误，保持原配置与策略完全不变。
func (g *Gateway) ApplyConfig(newCfg *Config) error {
	if newCfg == nil {
		err := fmt.Errorf("cannot apply nil gateway config")
		g.stats.RecordReload(err)
		return err
	}

	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cp := newCfg.Clone()
	cp.normalizeDefaults()
	if err := cp.Validate(); err != nil {
		g.stats.RecordReload(err)
		return err
	}

	holder, err := g.buildUpstreamHolder(cp, g.proxyCfg)
	if err != nil {
		g.stats.RecordReload(err)
		return err
	}

	if err := g.policyEngine.Apply(cp.ToPolicyConfig(g.selfIPs)); err != nil {
		g.stats.RecordReload(err)
		return err
	}

	g.upstream.Store(holder)
	g.config.Store(cp)
	if g.logStore != nil {
		g.logStore.SetRetention(cp.Logging.RetentionDuration())
	}
	g.stats.RecordReload(nil)
	return nil
}

// StrictMode 实现 sniproxy.GatewayHooks。
func (g *Gateway) StrictMode() bool {
	return true
}

// HandleDNS 实现 sniproxy.GatewayHooks，在本地完成全部严格白名单 DNS 决策。
// 非白名单域名或未授权客户端一律在本地直接拒答，绝不向上游 DNS 发起任何查询。
func (g *Gateway) HandleDNS(srcAddr net.Addr, q dns.Question) ([]dns.RR, int) {
	cfg := g.config.Load()
	qTypeStr := dns.TypeToString[q.Qtype]
	if qTypeStr == "" {
		qTypeStr = fmt.Sprintf("TYPE%d", q.Qtype)
	}

	clientIP, err := policy.ExtractClientIP(srcAddr)
	clientIPStr := ""
	if err == nil {
		clientIPStr = clientIP.String()
	} else if srcAddr != nil {
		clientIPStr = srcAddr.String()
	}

	if cfg == nil {
		g.stats.IncDNS(false)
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

	dec := g.policyEngine.Evaluate(clientIP, q.Name)
	domainForLog := dec.NormalizedDomain
	if domainForLog == "" {
		domainForLog = strings.TrimSuffix(strings.ToLower(q.Name), ".")
	}

	if !dec.Allowed {
		g.stats.IncDNS(false)
		rcode := rejectRcodeFromConfig(cfg.DNS.RejectRcode)
		// 未授权客户端或策略未初始化固定返回 REFUSED，更明确反映访问拒绝。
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
		})
		return nil, rcode
	}

	// 白名单命中后，完全在本地按协议与 IP 模式构造应答，禁止外泄至上游 DNS。
	ttl := cfg.DNS.EffectiveTTL()
	switch q.Qtype {
	case dns.TypeA:
		if cfg.Network.IPMode == IPModeIPv6Only || cfg.Network.GatewayIPv4 == "" {
			g.stats.IncDNS(false)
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
		g.stats.IncDNS(true)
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
			g.stats.IncDNS(false)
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
		g.stats.IncDNS(true)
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
		// 严格模式下抑制 HTTPS/SVCB 记录（返回空 NODATA），促使客户端回退至标准 TCP 443 TLS，
		// 避免 QUIC (UDP 443) 或 ECH 配置绕过 SNI 校验。
		if cfg.DNS.ShouldSuppressQUICDNS() {
			g.stats.IncDNS(false)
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
		// 其他记录类型在严格隔离模式下同样禁止转发至上游，返回空 NODATA 杜绝 DNS 隧道外泄。
		g.stats.IncDNS(false)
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

// AuthorizeHTTP 实现 sniproxy.GatewayHooks，对 HTTP 请求执行来源 IP 与 Host 域名二次校验。
func (g *Gateway) AuthorizeHTTP(srcAddr net.Addr, hostHeader string) (bool, string, string) {
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	hostOnly, err := policy.ExtractHostWithoutPort(hostHeader)
	if err != nil {
		g.stats.IncHTTP(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   hostHeader,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonMissingHost,
			Detail:   err.Error(),
		})
		return false, "", string(policy.ReasonMissingHost)
	}

	dec := g.policyEngine.Evaluate(clientIP, hostOnly)
	if !dec.Allowed {
		g.stats.IncHTTP(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   hostOnly,
			Action:   policy.ActionDeny,
			Reason:   dec.Reason,
		})
		return false, "", string(dec.Reason)
	}
	return true, dec.NormalizedDomain, string(policy.ReasonAllowed)
}

// DialHTTPUpstream 实现 sniproxy.GatewayHooks，接管 HTTP 出站拨号：
// 1. 仅使用网关配置的独立上游 DNS 解析目标域名（禁止 OS DNS 绕过）；
// 2. 校验目标 IP 非本机/非私网/非网关自身；
// 3. 按出站拨号器连接目标真实 IP。
func (g *Gateway) DialHTTPUpstream(ctx context.Context, network, addr string, srcAddr net.Addr, hostHeader string) (net.Conn, error) {
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "80"
	}

	normDomain, err := policy.NormalizeDomain(host)
	if err != nil {
		g.stats.IncHTTP(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   host,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonInvalidDomain,
			Detail:   err.Error(),
		})
		return nil, fmt.Errorf("strict gateway refused HTTP target %q: %w", host, err)
	}

	dstIP, err := g.ResolveUpstreamIP(normDomain)
	if err != nil {
		g.stats.IncHTTP(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   normDomain,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonUpstreamDNSFailed,
			Detail:   err.Error(),
		})
		return nil, fmt.Errorf("strict gateway upstream DNS resolution failed for %q: %w", normDomain, err)
	}

	if err := g.ValidateDestinationIP(srcAddr, "http", normDomain, dstIP); err != nil {
		return nil, err
	}

	targetAddr := net.JoinHostPort(dstIP.String(), port)
	conn, err := g.dialTargetTCP(ctx, targetAddr)
	if err != nil {
		g.stats.IncHTTP(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   normDomain,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonUpstreamConnectFailed,
			TargetIP: dstIP.String(),
			Detail:   err.Error(),
		})
		return nil, err
	}

	g.stats.IncHTTP(true)
	g.logStore.Record(logging.AccessEntry{
		Protocol: "http",
		ClientIP: clientIPStr,
		Domain:   normDomain,
		Action:   policy.ActionAllow,
		Reason:   policy.ReasonAllowed,
		TargetIP: dstIP.String(),
		Detail:   hostHeader,
	})
	return conn, nil
}

// AuthorizeHTTPS 实现 sniproxy.GatewayHooks，对 HTTPS SNI 连接执行来源 IP 与域名二次校验。
func (g *Gateway) AuthorizeHTTPS(srcAddr net.Addr, sni string) (bool, string, string) {
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	dec := g.policyEngine.Evaluate(clientIP, sni)
	if !dec.Allowed {
		g.stats.IncHTTPS(false)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "https",
			ClientIP: clientIPStr,
			Domain:   strings.TrimSpace(sni),
			Action:   policy.ActionDeny,
			Reason:   dec.Reason,
		})
		return false, "", string(dec.Reason)
	}
	return true, dec.NormalizedDomain, string(policy.ReasonAllowed)
}

// ResolveUpstreamIP 使用网关当前原子生效的独立上游 DNS 客户端解析目标域名。
func (g *Gateway) ResolveUpstreamIP(domain string) (netip.Addr, error) {
	holder := g.upstream.Load()
	if holder == nil || holder.dnsClient.Resolver == nil {
		return netip.Addr{}, fmt.Errorf("upstream DNS client is not initialized")
	}
	return holder.dnsClient.LookupDomain(domain, holder.preferredVersion)
}

// ValidateDestinationIP 校验上游解析出的目标 IP 是否为允许访问的公网地址。
func (g *Gateway) ValidateDestinationIP(srcAddr net.Addr, proto, domain string, dstIP netip.Addr) error {
	allowed, reason := g.policyEngine.CheckDestinationIP(dstIP)
	if allowed {
		return nil
	}
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	switch proto {
	case "http":
		g.stats.IncHTTP(false)
	case "https":
		g.stats.IncHTTPS(false)
	}
	g.logStore.Record(logging.AccessEntry{
		Protocol: proto,
		ClientIP: clientIPStr,
		Domain:   domain,
		Action:   policy.ActionDeny,
		Reason:   reason,
		TargetIP: dstIP.String(),
	})
	return fmt.Errorf("destination IP %s blocked (%s)", dstIP.String(), reason)
}

// RecordAccess 实现 sniproxy.GatewayHooks，记录 HTTPS 放行或握手/上游异常日志。
func (g *Gateway) RecordAccess(proto string, srcAddr net.Addr, domain string, allowed bool, reason string, targetIP string, detail string) {
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)

	action := policy.ActionDeny
	if allowed {
		action = policy.ActionAllow
	}
	switch proto {
	case "http":
		g.stats.IncHTTP(allowed)
	case "https":
		g.stats.IncHTTPS(allowed)
	}
	g.logStore.Record(logging.AccessEntry{
		Protocol: proto,
		ClientIP: clientIPStr,
		Domain:   domain,
		Action:   action,
		Reason:   policy.Reason(reason),
		TargetIP: targetIP,
		Detail:   detail,
	})
}

// TrackConnection 实现 sniproxy.GatewayHooks，实时维护活动连接计数。
func (g *Gateway) TrackConnection(proto string) func() {
	return g.stats.TrackConn(proto)
}

func (g *Gateway) dialTargetTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	if g.proxyCfg != nil && g.proxyCfg.Dialer != nil && g.proxyCfg.Dialer != proxy.Direct {
		return g.proxyCfg.Dialer.Dial("tcp", targetAddr)
	}
	var localTCPAddr *net.TCPAddr
	if g.proxyCfg != nil {
		pref := ""
		if cur := g.config.Load(); cur != nil {
			pref = cur.ToPreferredVersion()
		}
		if srcIP := g.proxyCfg.PickSrcAddr(pref); srcIP != nil {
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
