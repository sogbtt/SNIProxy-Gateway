package gateway

import (
	"sync"
	"sync/atomic"
	"time"
)

// StatsSnapshot 表示网关运行状态与连接/流量计数的只读快照。
type StatsSnapshot struct {
	StartedAt        time.Time `json:"started_at"`
	UptimeSeconds    int64     `json:"uptime_seconds"`
	DNSRequests      int64     `json:"dns_requests"`
	DNSAllowed       int64     `json:"dns_allowed"`
	DNSDenied        int64     `json:"dns_denied"`
	HTTPRequests     int64     `json:"http_requests"`
	HTTPAllowed      int64     `json:"http_allowed"`
	HTTPDenied       int64     `json:"http_denied"`
	HTTPSRequests    int64     `json:"https_requests"`
	HTTPSAllowed     int64     `json:"https_allowed"`
	HTTPSDenied      int64     `json:"https_denied"`
	ActiveHTTPConns  int64     `json:"active_http_conns"`
	ActiveHTTPSConns int64     `json:"active_https_conns"`
	ActiveTotalConns int64     `json:"active_total_conns"`
	PolicyVersion    uint64    `json:"policy_version"`
	EnabledDomains   int       `json:"enabled_domains"`
	EnabledClients   int       `json:"enabled_clients"`
	ReloadCount      int64     `json:"reload_count"`
	LastReloadAt     time.Time `json:"last_reload_at,omitempty"`
	LastReloadError  string    `json:"last_reload_error,omitempty"`
}

// Stats 维护网关的无锁原子运行指标。
type Stats struct {
	startedAt time.Time

	dnsRequests      atomic.Int64
	dnsAllowed       atomic.Int64
	dnsDenied        atomic.Int64
	httpRequests     atomic.Int64
	httpAllowed      atomic.Int64
	httpDenied       atomic.Int64
	httpsRequests    atomic.Int64
	httpsAllowed     atomic.Int64
	httpsDenied      atomic.Int64
	activeHTTPConns  atomic.Int64
	activeHTTPSConns atomic.Int64
	reloadCount      atomic.Int64

	reloadMu        sync.RWMutex
	lastReloadAt    time.Time
	lastReloadError string
}

// NewStats 初始化统计器。
func NewStats() *Stats {
	return &Stats{
		startedAt: time.Now().UTC(),
	}
}

func (s *Stats) IncDNS(allowed bool) {
	s.dnsRequests.Add(1)
	if allowed {
		s.dnsAllowed.Add(1)
	} else {
		s.dnsDenied.Add(1)
	}
}

func (s *Stats) IncHTTP(allowed bool) {
	s.httpRequests.Add(1)
	if allowed {
		s.httpAllowed.Add(1)
	} else {
		s.httpDenied.Add(1)
	}
}

func (s *Stats) IncHTTPS(allowed bool) {
	s.httpsRequests.Add(1)
	if allowed {
		s.httpsAllowed.Add(1)
	} else {
		s.httpsDenied.Add(1)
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

func (s *Stats) RecordReload(err error) {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if err != nil {
		s.lastReloadError = err.Error()
		return
	}
	s.reloadCount.Add(1)
	s.lastReloadAt = time.Now().UTC()
	s.lastReloadError = ""
}

// Snapshot 采集当前只读统计快照。
func (s *Stats) Snapshot(policyVersion uint64, enabledDomains, enabledClients int) StatsSnapshot {
	httpActive := s.activeHTTPConns.Load()
	httpsActive := s.activeHTTPSConns.Load()

	s.reloadMu.RLock()
	lastReloadAt := s.lastReloadAt
	lastReloadErr := s.lastReloadError
	s.reloadMu.RUnlock()

	return StatsSnapshot{
		StartedAt:        s.startedAt,
		UptimeSeconds:    int64(time.Since(s.startedAt).Seconds()),
		DNSRequests:      s.dnsRequests.Load(),
		DNSAllowed:       s.dnsAllowed.Load(),
		DNSDenied:        s.dnsDenied.Load(),
		HTTPRequests:     s.httpRequests.Load(),
		HTTPAllowed:      s.httpAllowed.Load(),
		HTTPDenied:       s.httpDenied.Load(),
		HTTPSRequests:    s.httpsRequests.Load(),
		HTTPSAllowed:     s.httpsAllowed.Load(),
		HTTPSDenied:      s.httpsDenied.Load(),
		ActiveHTTPConns:  httpActive,
		ActiveHTTPSConns: httpsActive,
		ActiveTotalConns: httpActive + httpsActive,
		PolicyVersion:    policyVersion,
		EnabledDomains:   enabledDomains,
		EnabledClients:   enabledClients,
		ReloadCount:      s.reloadCount.Load(),
		LastReloadAt:     lastReloadAt,
		LastReloadError:  lastReloadErr,
	}
}
