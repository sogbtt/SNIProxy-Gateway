package gateway

import (
	"sync"
	"sync/atomic"
	"time"
)

// StatsSnapshot 表示网关运行状态与精准连接/请求计数的只读快照。
//
// 统计不变式（严格避免重复统计及 Keep-Alive 复用漏记）：
//   - DNS（按查询计数）：  DNSRequests   == DNSAllowed + DNSDenied
//   - HTTP（按请求计数）： HTTPRequests  == HTTPPolicyAllowed + HTTPPolicyDenied
//                         HTTPPolicyAllowed == HTTPAllowed + HTTPUpstreamFailed
//   - HTTPS（按连接计数）：HTTPSRequests == HTTPSPolicyAllowed + HTTPSPolicyDenied
//                         HTTPSPolicyAllowed == HTTPSAllowed + HTTPSUpstreamFailed
type StatsSnapshot struct {
	StartedAt     time.Time `json:"started_at"`
	UptimeSeconds int64     `json:"uptime_seconds"`

	DNSRequests int64 `json:"dns_requests"`
	DNSAllowed  int64 `json:"dns_allowed"`
	DNSDenied   int64 `json:"dns_denied"`

	BlacklistBlocked int64 `json:"blacklist_blocked"`
	LocalResponses   int64 `json:"local_responses"`

	HTTPRequests       int64 `json:"http_requests"`
	HTTPPolicyAllowed  int64 `json:"http_policy_allowed"`
	HTTPAllowed        int64 `json:"http_allowed"`
	HTTPPolicyDenied   int64 `json:"http_policy_denied"`
	HTTPUpstreamFailed int64 `json:"http_upstream_failed"`

	HTTPSRequests       int64 `json:"https_requests"`
	HTTPSPolicyAllowed  int64 `json:"https_policy_allowed"`
	HTTPSAllowed        int64 `json:"https_allowed"`
	HTTPSPolicyDenied   int64 `json:"https_policy_denied"`
	HTTPSUpstreamFailed int64 `json:"https_upstream_failed"`

	ActiveHTTPConns  int64 `json:"active_http_conns"`
	ActiveHTTPSConns int64 `json:"active_https_conns"`
	ActiveTotalConns int64 `json:"active_total_conns"`

	PolicyVersion         uint64    `json:"policy_version"`
	EnabledDomains        int       `json:"enabled_domains"`
	EnabledBlacklistRules int       `json:"enabled_blacklist_rules"`
	EnabledClients        int       `json:"enabled_clients"`
	PendingDomainCount    int       `json:"pending_domain_count"`
	ReloadCount          int64     `json:"reload_count"`
	LastReloadAt         time.Time `json:"last_reload_at,omitempty"`
	LastReloadError      string    `json:"last_reload_error,omitempty"`
	RestartRequired      bool      `json:"restart_required"`
	PendingRestartFields []string  `json:"pending_restart_fields,omitempty"`
}

// Outcome 表示单次 HTTP 请求或单条 HTTPS 连接的最终唯一结果分类。
type Outcome int

const (
	// OutcomeAllowed 策略放行且上游转发/建连成功。
	OutcomeAllowed Outcome = iota
	// OutcomePolicyDenied 策略拒绝（来源客户端/域名/空SNI/空Host/非公网目标 IP 拦截）。
	OutcomePolicyDenied
	// OutcomeUpstreamFailed 策略已放行，但上游 DNS 解析失败或上游 TCP 建连失败。
	OutcomeUpstreamFailed
)

// Stats 维护网关的无锁原子运行指标。
type Stats struct {
	startedAt time.Time

	dnsRequests      atomic.Int64
	dnsAllowed       atomic.Int64
	dnsDenied        atomic.Int64
	blacklistBlocked atomic.Int64
	localResponses   atomic.Int64

	httpRequests       atomic.Int64
	httpPolicyAllowed  atomic.Int64
	httpAllowed        atomic.Int64
	httpPolicyDenied   atomic.Int64
	httpUpstreamFailed atomic.Int64

	httpsRequests       atomic.Int64
	httpsPolicyAllowed  atomic.Int64
	httpsAllowed        atomic.Int64
	httpsPolicyDenied   atomic.Int64
	httpsUpstreamFailed atomic.Int64

	activeHTTPConns  atomic.Int64
	activeHTTPSConns atomic.Int64
	reloadCount      atomic.Int64

	reloadMu             sync.RWMutex
	lastReloadAt         time.Time
	lastReloadError      string
	pendingRestartFields []string
}

// NewStats 初始化统计器。
func NewStats() *Stats {
	return &Stats{
		startedAt: time.Now().UTC(),
	}
}

// RecordDNS 记录单次 DNS 查询结果。
func (s *Stats) RecordDNS(allowed bool) {
	s.dnsRequests.Add(1)
	if allowed {
		s.dnsAllowed.Add(1)
	} else {
		s.dnsDenied.Add(1)
	}
}

// RecordBlacklistBlock 记录一次黑名单拦截（覆盖 DNS/HTTP/HTTPS）。
func (s *Stats) RecordBlacklistBlock() {
	s.blacklistBlocked.Add(1)
}

// RecordLocalResponse 记录一次内置本地网络检测响应（独立于放行与拦截）。
func (s *Stats) RecordLocalResponse() {
	s.localResponses.Add(1)
}

// RecordHTTP 记录单次 HTTP 请求的最终结果（每次请求仅调用一次）。
func (s *Stats) RecordHTTP(outcome Outcome) {
	s.httpRequests.Add(1)
	switch outcome {
	case OutcomeAllowed:
		s.httpPolicyAllowed.Add(1)
		s.httpAllowed.Add(1)
	case OutcomePolicyDenied:
		s.httpPolicyDenied.Add(1)
	case OutcomeUpstreamFailed:
		s.httpPolicyAllowed.Add(1)
		s.httpUpstreamFailed.Add(1)
	}
}

// RecordHTTPS 记录单条 HTTPS 连接的最终结果（每条连接仅调用一次）。
func (s *Stats) RecordHTTPS(outcome Outcome) {
	s.httpsRequests.Add(1)
	switch outcome {
	case OutcomeAllowed:
		s.httpsPolicyAllowed.Add(1)
		s.httpsAllowed.Add(1)
	case OutcomePolicyDenied:
		s.httpsPolicyDenied.Add(1)
	case OutcomeUpstreamFailed:
		s.httpsPolicyAllowed.Add(1)
		s.httpsUpstreamFailed.Add(1)
	}
}

// TrackConn 增加活动连接计数，返回保证仅执行一次的释放函数。
func (s *Stats) TrackConn(proto string) func() {
	var counter *atomic.Int64
	switch proto {
	case "http":
		counter = &s.activeHTTPConns
	case "https":
		counter = &s.activeHTTPSConns
	default:
		return func() {}
	}
	counter.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			counter.Add(-1)
		})
	}
}

// RecordReload 记录最近一次配置热重载的成功或失败状态。
// 注意：仅尝试修改需重启字段但未实际写盘（被拒绝或用户取消）绝不误标 RestartRequired=true，
// 只有调用 SetPendingRestart（真实写入待重启配置后）才会置为待重启状态。
func (s *Stats) RecordReload(err error) {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if err != nil {
		s.lastReloadError = RedactString(err.Error())
		return
	}
	s.reloadCount.Add(1)
	s.lastReloadAt = time.Now().UTC()
	s.lastReloadError = ""
}

// SetPendingRestart 记录已经真实落盘、等待重启容器生效的字段列表；传空切片表示清除待重启状态。
func (s *Stats) SetPendingRestart(fields []string) {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if len(fields) == 0 {
		s.pendingRestartFields = nil
		return
	}
	s.pendingRestartFields = append([]string(nil), fields...)
}

// Snapshot 采集当前只读统计快照。
func (s *Stats) Snapshot(policyVersion uint64, enabledDomains, enabledClients int) StatsSnapshot {
	httpActive := s.activeHTTPConns.Load()
	httpsActive := s.activeHTTPSConns.Load()

	s.reloadMu.RLock()
	lastReloadAt := s.lastReloadAt
	lastReloadErr := s.lastReloadError
	pending := append([]string(nil), s.pendingRestartFields...)
	s.reloadMu.RUnlock()

	return StatsSnapshot{
		StartedAt:            s.startedAt,
		UptimeSeconds:        int64(time.Since(s.startedAt).Seconds()),
		DNSRequests:          s.dnsRequests.Load(),
		DNSAllowed:           s.dnsAllowed.Load(),
		DNSDenied:            s.dnsDenied.Load(),
		BlacklistBlocked:     s.blacklistBlocked.Load(),
		LocalResponses:       s.localResponses.Load(),
		HTTPRequests:         s.httpRequests.Load(),
		HTTPPolicyAllowed:    s.httpPolicyAllowed.Load(),
		HTTPAllowed:          s.httpAllowed.Load(),
		HTTPPolicyDenied:     s.httpPolicyDenied.Load(),
		HTTPUpstreamFailed:   s.httpUpstreamFailed.Load(),
		HTTPSRequests:        s.httpsRequests.Load(),
		HTTPSPolicyAllowed:   s.httpsPolicyAllowed.Load(),
		HTTPSAllowed:         s.httpsAllowed.Load(),
		HTTPSPolicyDenied:    s.httpsPolicyDenied.Load(),
		HTTPSUpstreamFailed:  s.httpsUpstreamFailed.Load(),
		ActiveHTTPConns:      httpActive,
		ActiveHTTPSConns:     httpsActive,
		ActiveTotalConns:     httpActive + httpsActive,
		PolicyVersion:        policyVersion,
		EnabledDomains:       enabledDomains,
		EnabledClients:       enabledClients,
		ReloadCount:          s.reloadCount.Load(),
		LastReloadAt:         lastReloadAt,
		LastReloadError:      lastReloadErr,
		RestartRequired:      len(pending) > 0,
		PendingRestartFields: pending,
	}
}
