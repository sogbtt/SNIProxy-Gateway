package subscription

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/rs/zerolog"
	"golang.org/x/net/proxy"
)

var (
	reSubURLPass  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@:]+):([^/\s@]+)@`)
	reSubURLQuery = regexp.MustCompile(`(?i)([?&](?:[^=&\s]*(?:token|key|secret|pass|pwd|auth|cred|sig|session)[^=&\s]*)=)([^&\s"']+)`)
)

// RedactURL 清洗订阅 URL 中的密码与敏感查询参数，杜绝日志与报错泄露凭据。
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return redactRawString(trimmed)
	}
	changed := false
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
			changed = true
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k, vals := range q {
			lower := strings.ToLower(k)
			if strings.Contains(lower, "token") || strings.Contains(lower, "key") ||
				strings.Contains(lower, "secret") || strings.Contains(lower, "pass") ||
				strings.Contains(lower, "pwd") || strings.Contains(lower, "auth") ||
				strings.Contains(lower, "cred") || strings.Contains(lower, "sig") {
				for i := range vals {
					vals[i] = "REDACTED"
				}
				q[k] = vals
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	if !changed {
		return trimmed
	}
	return u.String()
}

func redactRawString(s string) string {
	if s == "" {
		return ""
	}
	out := reSubURLPass.ReplaceAllString(s, "${1}${2}:REDACTED@")
	return reSubURLQuery.ReplaceAllString(out, "${1}REDACTED")
}

// Manager 负责远程黑名单订阅的本地缓存持久化、安全拉取、原子替换、异常缩水保护与定时调度。
type Manager struct {
	mu           sync.RWMutex
	cacheDir     string
	logger       zerolog.Logger
	sources      []SourceConfig
	statuses     map[string]*RuntimeStatus
	rulesByID    map[string][]policy.BlacklistRule
	onRulesReady func() // 当有效规则集变更时触发上层网关原子重建快照
	socks5Dialer func() (proxy.Dialer, bool, error)
	selfIPs      map[netip.Addr]struct{}

	// 测试专用注入点（生产默认均为 nil / false）
	allowHTTPForTest bool
	allowPrivateTest bool
	customClient     *http.Client
	maxBytes         int64
	maxRules         int
	timeout          time.Duration
}

// Options 配置订阅管理器。
type Options struct {
	CacheDir         string
	Logger           zerolog.Logger
	OnRulesUpdated   func()
	SOCKS5DialerFn   func() (proxy.Dialer, bool, error)
	SelfIPs          []netip.Addr
	AllowHTTPForTest bool
	AllowPrivateTest bool
	HTTPClient       *http.Client
	MaxBytes         int64
	MaxRules         int
	Timeout          time.Duration
}

// NewManager 初始化订阅管理器并立即加载本地持久化缓存（不依赖远程服务器在线）。
func NewManager(opts Options, initialSources []SourceConfig) (*Manager, error) {
	maxB := opts.MaxBytes
	if maxB <= 0 {
		maxB = DefaultMaxBytes
	}
	maxR := opts.MaxRules
	if maxR <= 0 {
		maxR = DefaultMaxRules
	}
	to := opts.Timeout
	if to <= 0 {
		to = DefaultTimeout
	}

	selfMap := make(map[netip.Addr]struct{}, len(opts.SelfIPs))
	for _, ip := range opts.SelfIPs {
		if ip.IsValid() {
			selfMap[ip.Unmap()] = struct{}{}
		}
	}

	m := &Manager{
		cacheDir:         strings.TrimSpace(opts.CacheDir),
		logger:           opts.Logger.With().Str("service", "subscription").Logger(),
		statuses:         make(map[string]*RuntimeStatus),
		rulesByID:        make(map[string][]policy.BlacklistRule),
		onRulesReady:     opts.OnRulesUpdated,
		socks5Dialer:     opts.SOCKS5DialerFn,
		selfIPs:          selfMap,
		allowHTTPForTest: opts.AllowHTTPForTest,
		allowPrivateTest: opts.AllowPrivateTest,
		customClient:     opts.HTTPClient,
		maxBytes:         maxB,
		maxRules:         maxR,
		timeout:          to,
	}
	if m.cacheDir != "" {
		if err := os.MkdirAll(m.cacheDir, 0o750); err != nil {
			return nil, fmt.Errorf("failed to create subscription cache dir %q: %w", m.cacheDir, err)
		}
	}

	m.loadStateLocked()
	m.SetSourcesLocked(initialSources, false)
	return m, nil
}

// ValidateURL 校验订阅 URL 格式及目标地址安全性（默认强制 HTTPS 并禁止指向本机/私网/网关自身）。
func (m *Manager) ValidateURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("订阅 URL 不能为空")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("订阅 URL 格式非法：%s", RedactURL(trimmed))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(m.allowHTTPForTest && scheme == "http") {
		return nil, errors.New("远程黑名单订阅仅支持 https:// 协议")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("订阅 URL 缺少主机名")
	}
	if !m.allowPrivateTest {
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
			return nil, errors.New("出于安全限制，订阅 URL 禁止指向本机地址")
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if err := m.checkSafeIP(ip); err != nil {
				return nil, err
			}
		}
	}
	return u, nil
}

func (m *Manager) checkSafeIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return errors.New("订阅目标 IP 无效")
	}
	ip = ip.Unmap()
	if _, isSelf := m.selfIPs[ip]; isSelf {
		return fmt.Errorf("订阅目标禁止指向网关自身地址 (%s)", ip.String())
	}
	if policy.IsNonPublicIP(ip) {
		return fmt.Errorf("订阅目标禁止指向本机或内网敏感地址 (%s)", ip.String())
	}
	return nil
}

// SyncSources 在配置变更后同步订阅列表：保留已有订阅的有效缓存，移除已删除订阅的内存与缓存文件。
func (m *Manager) SyncSources(sources []SourceConfig) {
	m.mu.Lock()
	m.SetSourcesLocked(sources, true)
	m.mu.Unlock()
}

// SetSourcesLocked 在持有 m.mu 时同步订阅列表并加载本地缓存。
func (m *Manager) SetSourcesLocked(sources []SourceConfig, cleanupDeleted bool) {
	m.sources = make([]SourceConfig, len(sources))
	activeIDs := make(map[string]struct{}, len(sources))
	for i, s := range sources {
		if s.UpdateInterval == "" {
			s.UpdateInterval = DefaultInterval
		}
		m.sources[i] = s
		activeIDs[s.ID] = struct{}{}

		st, ok := m.statuses[s.ID]
		if !ok {
			st = &RuntimeStatus{ID: s.ID, Status: "pending_first"}
			m.statuses[s.ID] = st
		}

		// 若内存尚未载入缓存且磁盘存在缓存文件，立即加载
		if _, loaded := m.rulesByID[s.ID]; !loaded && m.cacheDir != "" {
			m.loadCacheFileLocked(s, st)
		}

		if !s.Enabled {
			st.Status = "disabled"
			st.Active = false
			st.NextUpdateAt = time.Time{}
		} else {
			if len(m.rulesByID[s.ID]) > 0 {
				st.Active = true
				st.RuleCount = len(m.rulesByID[s.ID])
				if st.PendingShrink {
					st.Status = "pending_confirm"
				} else if st.LastError == "" {
					st.Status = "active"
				}
			} else if st.CacheCorrupt {
				st.Status = "corrupt"
				st.Active = false
			} else if st.LastError != "" {
				st.Status = "error"
				st.Active = false
			} else {
				st.Status = "pending_first"
				st.Active = false
			}
			m.updateNextScheduleLocked(s, st, time.Now().UTC())
		}
	}

	if cleanupDeleted {
		for id := range m.rulesByID {
			if _, keep := activeIDs[id]; !keep {
				delete(m.rulesByID, id)
				delete(m.statuses, id)
				if m.cacheDir != "" {
					_ = os.Remove(m.rulesPath(id))
					_ = os.Remove(m.pendingRulesPath(id))
				}
			}
		}
		m.saveStateLocked()
	}
}

func (m *Manager) loadCacheFileLocked(s SourceConfig, st *RuntimeStatus) {
	path := m.rulesPath(s.ID)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		st.CacheCorrupt = true
		st.Status = "corrupt"
		st.Active = false
		st.LastError = redactRawString("读取本地订阅缓存失败：" + err.Error())
		return
	}
	parsed, err := ParseRuleList(data, s.ID, s.Name, m.maxRules)
	if err != nil {
		st.CacheCorrupt = true
		st.Status = "corrupt"
		st.Active = false
		st.LastError = "本地订阅缓存已损坏且无法恢复，请重新拉取更新：" + err.Error()
		m.logger.Error().Str("subscription", s.ID).Err(err).Msg("subscription cache corrupted")
		return
	}
	m.rulesByID[s.ID] = parsed.Rules
	st.CacheCorrupt = false
	st.RuleCount = parsed.ValidCount
	st.Active = s.Enabled
	if s.Enabled && !st.PendingShrink {
		st.Status = "active"
	}
}

// EffectiveRules 返回所有已启用订阅源的合并规则副本（去重由 policy.CompileSnapshot 合并多来源完成）。
func (m *Manager) EffectiveRules() []policy.BlacklistRule {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var total int
	for _, s := range m.sources {
		if s.Enabled {
			total += len(m.rulesByID[s.ID])
		}
	}
	if total == 0 {
		return nil
	}
	out := make([]policy.BlacklistRule, 0, total)
	for _, s := range m.sources {
		if !s.Enabled {
			continue
		}
		rules := m.rulesByID[s.ID]
		for _, r := range rules {
			// 确保源名称始终与最新配置同步
			cp := r
			cp.SourceID = s.ID
			cp.SourceName = s.Name
			out = append(out, cp)
		}
	}
	return out
}

// HasCorruptEnabledCache 返回是否存在已启用但缓存损坏无法恢复的订阅源。
func (m *Manager) HasCorruptEnabledCache() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var bad []string
	for _, s := range m.sources {
		if !s.Enabled {
			continue
		}
		if st, ok := m.statuses[s.ID]; ok && st.CacheCorrupt {
			bad = append(bad, s.Name)
		}
	}
	return bad
}

// ListViews 返回全部订阅源的配置（URL 脱敏）与实时运行状态视图。
func (m *Manager) ListViews() []SourceView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SourceView, 0, len(m.sources))
	for _, s := range m.sources {
		cfgCopy := s
		cfgCopy.URL = RedactURL(cfgCopy.URL)
		var st RuntimeStatus
		if existing, ok := m.statuses[s.ID]; ok {
			st = *existing
		} else {
			st = RuntimeStatus{ID: s.ID, Status: "pending_first"}
		}
		if !s.Enabled {
			st.Status = "disabled"
			st.Active = false
		}
		out = append(out, SourceView{
			SourceConfig:  cfgCopy,
			RuntimeStatus: st,
		})
	}
	return out
}

// Start 启动后台自动更新调度器（随 ctx 关闭退出）。
func (m *Manager) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				m.runDueUpdates(ctx, now.UTC())
			}
		}
	}()
}

func (m *Manager) runDueUpdates(ctx context.Context, now time.Time) {
	m.mu.RLock()
	var dueIDs []string
	for _, s := range m.sources {
		if !s.Enabled {
			continue
		}
		dur, err := ParseIntervalDuration(s.UpdateInterval)
		if err != nil || dur <= 0 {
			continue
		}
		st := m.statuses[s.ID]
		if st == nil || st.PendingShrink {
			continue
		}
		if !st.NextUpdateAt.IsZero() && !now.Before(st.NextUpdateAt) {
			dueIDs = append(dueIDs, s.ID)
		}
	}
	m.mu.RUnlock()

	for _, id := range dueIDs {
		if ctx.Err() != nil {
			return
		}
		if _, err := m.Refresh(ctx, id, false); err != nil {
			m.logger.Warn().Str("subscription", id).Err(err).Msg("scheduled subscription update failed")
		}
	}
}

// Refresh 手动或定时更新指定订阅源。
// confirmShrink 为 false 时，若有效规则较上次锐减超过 50%（基数 >= 20），则暂停覆盖并等待人工确认。
func (m *Manager) Refresh(ctx context.Context, id string, confirmShrink bool) (SourceView, error) {
	m.mu.RLock()
	var src SourceConfig
	found := false
	for _, s := range m.sources {
		if s.ID == id {
			src = s
			found = true
			break
		}
	}
	prevCount := len(m.rulesByID[id])
	m.mu.RUnlock()

	if !found {
		return SourceView{}, fmt.Errorf("未找到订阅源 %q", id)
	}

	// 若是用户确认应用已挂起的大规模缩减候选文件
	if confirmShrink && m.cacheDir != "" {
		if pendData, err := os.ReadFile(m.pendingRulesPath(id)); err == nil {
			parsed, parseErr := ParseRuleList(pendData, src.ID, src.Name, m.maxRules)
			if parseErr == nil {
				return m.commitParsedLocked(src, parsed, time.Now().UTC(), true)
			}
		}
	}

	parsed, err := m.fetchAndParse(ctx, src)
	now := time.Now().UTC()
	if err != nil {
		cleanErr := redactRawString(err.Error())
		m.mu.Lock()
		st := m.ensureStatusLocked(src.ID)
		st.LastAttemptAt = now
		st.LastError = cleanErr
		if len(m.rulesByID[src.ID]) == 0 {
			st.Active = false
			if st.CacheCorrupt {
				st.Status = "corrupt"
			} else {
				st.Status = "error"
			}
		} else {
			// 保留上一份有效规则继续生效
			st.Active = src.Enabled
			st.Status = "error"
		}
		m.updateNextScheduleLocked(src, st, now)
		m.saveStateLocked()
		view := m.buildViewLocked(src, st)
		m.mu.Unlock()
		return view, errors.New(cleanErr)
	}

	// 大规模规则异常缩减保护
	if !confirmShrink && prevCount >= ShrinkGuardMinRules && float64(parsed.ValidCount) < float64(prevCount)*ShrinkGuardRatio {
		msg := fmt.Sprintf("检测到规则数量异常锐减（旧 %d 条 -> 新 %d 条），已保留旧规则等待人工确认", prevCount, parsed.ValidCount)
		m.mu.Lock()
		if m.cacheDir != "" {
			_ = writeFileAtomic(m.pendingRulesPath(src.ID), SerializeNormalizedRules(parsed.Rules))
		}
		st := m.ensureStatusLocked(src.ID)
		st.LastAttemptAt = now
		st.PendingShrink = true
		st.PendingRuleCount = parsed.ValidCount
		st.PendingShrinkMsg = msg
		st.PendingDetectedAt = now
		st.Status = "pending_confirm"
		st.LastError = ""
		m.saveStateLocked()
		view := m.buildViewLocked(src, st)
		m.mu.Unlock()
		return view, nil
	}

	return m.commitParsedLocked(src, parsed, now, false)
}

func (m *Manager) commitParsedLocked(src SourceConfig, parsed *ParseResult, now time.Time, removePending bool) (SourceView, error) {
	if m.cacheDir != "" {
		if err := writeFileAtomic(m.rulesPath(src.ID), SerializeNormalizedRules(parsed.Rules)); err != nil {
			return SourceView{}, fmt.Errorf("订阅规则落盘失败：%w", err)
		}
		if removePending {
			_ = os.Remove(m.pendingRulesPath(src.ID))
		} else {
			_ = os.Remove(m.pendingRulesPath(src.ID))
		}
	}

	m.mu.Lock()
	m.rulesByID[src.ID] = parsed.Rules
	st := m.ensureStatusLocked(src.ID)
	st.LastAttemptAt = now
	st.LastSuccessAt = now
	st.LastError = ""
	st.CacheCorrupt = false
	st.RuleCount = parsed.ValidCount
	st.InvalidCount = len(parsed.InvalidLines)
	if len(parsed.InvalidLines) > 10 {
		st.InvalidSamples = append([]InvalidLine(nil), parsed.InvalidLines[:10]...)
	} else {
		st.InvalidSamples = append([]InvalidLine(nil), parsed.InvalidLines...)
	}
	st.PendingShrink = false
	st.PendingRuleCount = 0
	st.PendingShrinkMsg = ""
	st.PendingDetectedAt = time.Time{}
	if src.Enabled {
		st.Active = true
		st.Status = "active"
	} else {
		st.Active = false
		st.Status = "disabled"
	}
	m.updateNextScheduleLocked(src, st, now)
	m.saveStateLocked()
	cb := m.onRulesReady
	view := m.buildViewLocked(src, st)
	m.mu.Unlock()

	if cb != nil {
		cb()
	}
	return view, nil
}

// RejectPendingShrink 丢弃待确认的缩减候选规则，继续保留当前有效旧规则。
func (m *Manager) RejectPendingShrink(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var src SourceConfig
	found := false
	for _, s := range m.sources {
		if s.ID == id {
			src = s
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("未找到订阅源 %q", id)
	}
	if m.cacheDir != "" {
		_ = os.Remove(m.pendingRulesPath(id))
	}
	st := m.ensureStatusLocked(id)
	st.PendingShrink = false
	st.PendingRuleCount = 0
	st.PendingShrinkMsg = ""
	st.PendingDetectedAt = time.Time{}
	if len(m.rulesByID[id]) > 0 && src.Enabled {
		st.Status = "active"
	}
	m.saveStateLocked()
	return nil
}

func (m *Manager) fetchAndParse(ctx context.Context, src SourceConfig) (*ParseResult, error) {
	u, err := m.ValidateURL(src.URL)
	if err != nil {
		return nil, err
	}
	client, err := m.buildHTTPClient(src.UseSOCKS5)
	if err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("构建订阅请求失败：%s", redactRawString(err.Error()))
	}
	req.Header.Set("User-Agent", "SNIProxy-Gateway/1.0")
	req.Header.Set("Accept", "text/plain, */*;q=0.5")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载订阅失败：%s", redactRawString(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("订阅服务器返回异常状态码：HTTP %d", resp.StatusCode)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") {
		return nil, ErrHTMLContent
	}

	limited := io.LimitReader(resp.Body, m.maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("读取订阅响应失败：%s", redactRawString(err.Error()))
	}
	if int64(len(body)) > m.maxBytes {
		return nil, fmt.Errorf("订阅文件超过大小上限（最大 %d MB）", m.maxBytes/(1024*1024))
	}
	return ParseRuleList(body, src.ID, src.Name, m.maxRules)
}

func (m *Manager) buildHTTPClient(useSOCKS5 bool) (*http.Client, error) {
	if m.customClient != nil {
		cp := *m.customClient
		cp.CheckRedirect = m.checkRedirect
		return &cp, nil
	}

	var socksDialer proxy.Dialer
	if useSOCKS5 {
		if m.socks5Dialer == nil {
			return nil, errors.New("已启用订阅经 SOCKS5 拉取，但未配置上游 SOCKS5 代理（禁止降级直连）")
		}
		d, enabled, err := m.socks5Dialer()
		if err != nil || !enabled || d == nil {
			return nil, errors.New("已启用订阅经 SOCKS5 拉取，但上游 SOCKS5 代理不可用（禁止降级直连）")
		}
		socksDialer = d
	}

	baseDialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("订阅目标地址非法：%w", err)
			}
			// 无论直连还是 SOCKS5，均在拨号前解析并拦截指向本机/内网/敏感地址的 SSRF 访问
			if !m.allowPrivateTest {
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, fmt.Errorf("订阅域名解析失败：%w", err)
				}
				if len(ips) == 0 {
					return nil, errors.New("订阅域名未解析出任何 IP")
				}
				for _, ip := range ips {
					if err := m.checkSafeIP(ip); err != nil {
						return nil, err
					}
				}
				targetAddr := net.JoinHostPort(ips[0].String(), port)
				if socksDialer != nil {
					return socksDialer.Dial("tcp", targetAddr)
				}
				return baseDialer.DialContext(ctx, network, targetAddr)
			}
			if socksDialer != nil {
				return socksDialer.Dial("tcp", addr)
			}
			return baseDialer.DialContext(ctx, network, addr)
		},
	}

	return &http.Client{
		Transport:     tr,
		Timeout:       m.timeout,
		CheckRedirect: m.checkRedirect,
	}, nil
}

func (m *Manager) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("订阅重定向次数过多（最多 5 次）")
	}
	if _, err := m.ValidateURL(req.URL.String()); err != nil {
		return fmt.Errorf("订阅重定向目标被拒绝：%w", err)
	}
	return nil
}

func (m *Manager) ensureStatusLocked(id string) *RuntimeStatus {
	st, ok := m.statuses[id]
	if !ok {
		st = &RuntimeStatus{ID: id, Status: "pending_first"}
		m.statuses[id] = st
	}
	return st
}

func (m *Manager) updateNextScheduleLocked(src SourceConfig, st *RuntimeStatus, ref time.Time) {
	if !src.Enabled {
		st.NextUpdateAt = time.Time{}
		return
	}
	dur, err := ParseIntervalDuration(src.UpdateInterval)
	if err != nil || dur <= 0 {
		st.NextUpdateAt = time.Time{}
		return
	}
	base := ref
	if !st.LastSuccessAt.IsZero() && st.LastSuccessAt.After(base) {
		base = st.LastSuccessAt
	}
	st.NextUpdateAt = base.Add(dur)
}

func (m *Manager) buildViewLocked(src SourceConfig, st *RuntimeStatus) SourceView {
	cfgCopy := src
	cfgCopy.URL = RedactURL(cfgCopy.URL)
	return SourceView{SourceConfig: cfgCopy, RuntimeStatus: *st}
}

func (m *Manager) rulesPath(id string) string {
	return filepath.Join(m.cacheDir, sanitizeID(id)+".rules")
}

func (m *Manager) pendingRulesPath(id string) string {
	return filepath.Join(m.cacheDir, sanitizeID(id)+".pending.rules")
}

func (m *Manager) statePath() string {
	return filepath.Join(m.cacheDir, "state.json")
}

func (m *Manager) loadStateLocked() {
	if m.cacheDir == "" {
		return
	}
	data, err := os.ReadFile(m.statePath())
	if err != nil {
		return
	}
	var loaded map[string]*RuntimeStatus
	if err := json.Unmarshal(data, &loaded); err == nil && loaded != nil {
		m.statuses = loaded
	}
}

func (m *Manager) saveStateLocked() {
	if m.cacheDir == "" {
		return
	}
	b, err := json.MarshalIndent(m.statuses, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(m.statePath(), b)
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sub-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sanitizeID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "sub"
	}
	return b.String()
}
