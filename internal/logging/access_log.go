package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/rs/zerolog"
)

const (
	// DefaultMaxEntries 默认内存保留的最大访问日志条数。
	DefaultMaxEntries = 10000
	// DefaultMaxFileBytes 默认单日志文件滚动上限（10 MiB），防止占满软路由存储。
	DefaultMaxFileBytes int64 = 10 * 1024 * 1024
)

// AccessEntry 表示一条结构化的 DNS/HTTP/HTTPS 访问审计记录。
type AccessEntry struct {
	ID        uint64        `json:"id"`
	Timestamp time.Time     `json:"timestamp"`
	Protocol  string        `json:"protocol"` // dns / http / https
	ClientIP  string        `json:"client_ip"`
	Domain    string        `json:"domain"`
	QueryType string        `json:"query_type,omitempty"` // DNS 记录类型，如 A / AAAA / HTTPS
	Action    policy.Action `json:"action"`
	Reason    policy.Reason `json:"reason"`
	TargetIP  string              `json:"target_ip,omitempty"`
	Detail    string              `json:"detail,omitempty"`
	Sources   []policy.RuleSource `json:"sources,omitempty"`
}

// Options 配置有界访问日志存储。
type Options struct {
	MaxEntries   int
	Retention    time.Duration
	FilePath     string
	MaxFileBytes int64
	Logger       *zerolog.Logger
}

// ClientActivity 记录单个客户端 IP 的最近活动时间与累计访问统计。
type ClientActivity struct {
	ClientIP        string    `json:"client_ip"`
	LastSeen        time.Time `json:"last_seen"`
	TotalRequests   int64     `json:"total_requests"`
	AllowedRequests int64     `json:"allowed_requests"`
	DeniedRequests  int64     `json:"denied_requests"`
	DNSRequests     int64     `json:"dns_requests"`
	HTTPRequests    int64     `json:"http_requests"`
	HTTPSRequests   int64     `json:"https_requests"`
}

// AggregatedDomainEntry 表示按相同域名合并后的访问统计摘要。
type AggregatedDomainEntry struct {
	Domain            string        `json:"domain"`
	TotalCount        int64         `json:"total_count"`
	AllowedCount      int64         `json:"allowed_count"`
	DeniedCount       int64         `json:"denied_count"`
	LastSeen          time.Time     `json:"last_seen"`
	LastClientIP      string        `json:"last_client_ip"`
	LastProtocol      string        `json:"last_protocol"`
	LastAction        policy.Action `json:"last_action"`
	LastReason        policy.Reason `json:"last_reason"`
	Protocols         []string      `json:"protocols"`
	Clients           []string      `json:"clients"`
	CanQuickWhitelist bool          `json:"can_quick_whitelist"`
}

// Filter 定义访问日志检索过滤条件。
type Filter struct {
	Protocol      string
	Action        policy.Action
	Reason        policy.Reason
	Category      string // all / allowed / pending / blacklisted / client_denied / local / other
	HideBlacklist bool   // 为 true 且未显式筛选 blacklisted 时隐藏黑名单记录
	ClientIP      string
	Domain        string
	Keyword       string // 匹配 domain / client_ip / detail / reason
	Limit         int
}

// Store 是并发安全的有界访问日志存储器。
type Store struct {
	mu               sync.RWMutex
	entries          []AccessEntry
	head             int
	count            int
	capacity         int
	retention        time.Duration
	filePath         string
	maxFileBytes     int64
	file             *os.File
	fileSize         int64
	logger           *zerolog.Logger
	nextID           atomic.Uint64
	clientStats      map[string]*ClientActivity
	pending          map[string]*pendingDomainAcc
	blacklistAgg     map[string]*BlacklistHitStat
	blacklistLastLog map[string]time.Time
	ruleHits         map[string]*RuleHitStat
}

// NewStore 初始化有界访问日志存储器。
func NewStore(opts Options) (*Store, error) {
	capN := opts.MaxEntries
	if capN <= 0 {
		capN = DefaultMaxEntries
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}

	s := &Store{
		entries:      make([]AccessEntry, capN),
		capacity:     capN,
		retention:    opts.Retention,
		filePath:     strings.TrimSpace(opts.FilePath),
		maxFileBytes: maxBytes,
		logger:       opts.Logger,
		clientStats:      make(map[string]*ClientActivity),
		pending:          make(map[string]*pendingDomainAcc),
		blacklistAgg:     make(map[string]*BlacklistHitStat),
		blacklistLastLog: make(map[string]time.Time),
		ruleHits:         make(map[string]*RuleHitStat),
	}

	if s.filePath != "" {
		if err := s.openFileLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) openFileLocked() error {
	dir := filepath.Dir(s.filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	s.file = f
	s.fileSize = info.Size()
	return nil
}

// Record 记录一条访问日志。超出容量时自动覆盖最旧记录。
func (s *Store) Record(entry AccessEntry) AccessEntry {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	entry.ID = s.nextID.Add(1)

	s.mu.Lock()
	writeDetailed := s.recordTrackerLocked(entry)
	if writeDetailed {
		idx := (s.head + s.count) % s.capacity
		if s.count < s.capacity {
			s.entries[idx] = entry
			s.count++
		} else {
			s.entries[s.head] = entry
			s.head = (s.head + 1) % s.capacity
		}
	}
	if entry.ClientIP != "" {
		// 限制活跃客户端统计表容量上限（4096）防止异常扫段耗尽软路由内存
		act, ok := s.clientStats[entry.ClientIP]
		if !ok && len(s.clientStats) < 4096 {
			act = &ClientActivity{ClientIP: entry.ClientIP}
			s.clientStats[entry.ClientIP] = act
		}
		if act != nil {
			if entry.Timestamp.After(act.LastSeen) {
				act.LastSeen = entry.Timestamp
			}
			act.TotalRequests++
			if entry.Action == policy.ActionAllow || entry.Action == policy.ActionLocal {
				act.AllowedRequests++
			} else {
				act.DeniedRequests++
			}
			switch strings.ToLower(entry.Protocol) {
			case "dns":
				act.DNSRequests++
			case "http":
				act.HTTPRequests++
			case "https":
				act.HTTPSRequests++
			}
		}
	}
	if writeDetailed {
		s.appendFileLocked(entry)
	}
	s.mu.Unlock()

	if writeDetailed && s.logger != nil {
		evt := s.logger.Info()
		if entry.Action == policy.ActionDeny {
			evt = s.logger.Warn()
		}
		evt.
			Str("protocol", entry.Protocol).
			Str("client_ip", entry.ClientIP).
			Str("domain", entry.Domain).
			Str("action", string(entry.Action)).
			Str("reason", string(entry.Reason)).
			Str("qtype", entry.QueryType).
			Str("target_ip", entry.TargetIP).
			Str("detail", entry.Detail).
			Msg("gateway access")
	}
	return entry
}

func (s *Store) appendFileLocked(entry AccessEntry) {
	if s.file == nil {
		return
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	if s.fileSize+int64(len(line)) > s.maxFileBytes {
		_ = s.file.Close()
		s.file = nil
		_ = os.Rename(s.filePath, s.filePath+".1")
		if err := s.openFileLocked(); err != nil {
			return
		}
	}
	n, err := s.file.Write(line)
	if err == nil {
		s.fileSize += int64(n)
	}
}

// Query 按过滤条件检索访问日志，按时间倒序（最新在前）返回。
func (s *Store) Query(f Filter) []AccessEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.count == 0 {
		return nil
	}

	var cutoff time.Time
	if s.retention > 0 {
		cutoff = time.Now().UTC().Add(-s.retention)
	}
	kw := strings.ToLower(strings.TrimSpace(f.Keyword))
	proto := strings.ToLower(strings.TrimSpace(f.Protocol))
	catFilter := strings.ToLower(strings.TrimSpace(f.Category))
	client := strings.TrimSpace(f.ClientIP)
	domFilter := strings.ToLower(strings.TrimSpace(f.Domain))

	limit := f.Limit
	if limit <= 0 || limit > s.count {
		limit = s.count
	}
	out := make([]AccessEntry, 0, limit)

	for i := s.count - 1; i >= 0; i-- {
		e := s.entries[(s.head+i)%s.capacity]
		if !cutoff.IsZero() && e.Timestamp.Before(cutoff) {
			break
		}
		entryCat := CategoryOf(e)
		if catFilter != "" && catFilter != "all" {
			if entryCat != catFilter {
				continue
			}
		} else if f.HideBlacklist && entryCat == "blacklisted" {
			continue
		}
		if proto != "" && strings.ToLower(e.Protocol) != proto {
			continue
		}
		if f.Action != "" && e.Action != f.Action {
			continue
		}
		if f.Reason != "" && e.Reason != f.Reason {
			continue
		}
		if client != "" && !strings.Contains(e.ClientIP, client) {
			continue
		}
		if domFilter != "" && !strings.Contains(strings.ToLower(e.Domain), domFilter) {
			continue
		}
		if kw != "" {
			if !strings.Contains(strings.ToLower(e.Domain), kw) &&
				!strings.Contains(strings.ToLower(e.ClientIP), kw) &&
				!strings.Contains(strings.ToLower(string(e.Reason)), kw) &&
				!strings.Contains(strings.ToLower(e.Detail), kw) {
				continue
			}
		}
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// QueryAggregated 按相同域名合并过滤后的日志记录并统计总次数、放行次数、拦截次数与一键加白资格。
func (s *Store) QueryAggregated(f Filter) []AggregatedDomainEntry {
	rawFilter := f
	rawFilter.Limit = 0 // 聚合阶段先遍历保留周期内全部匹配日志
	entries := s.Query(rawFilter)
	if len(entries) == 0 {
		return nil
	}

	type acc struct {
		entry     AggregatedDomainEntry
		protoSet  map[string]struct{}
		clientSet map[string]struct{}
	}
	byDomain := make(map[string]*acc)
	for _, e := range entries {
		key := strings.ToLower(strings.TrimSpace(e.Domain))
		if key == "" {
			key = "(空域名)"
		}
		item, ok := byDomain[key]
		if !ok {
			item = &acc{
				entry: AggregatedDomainEntry{
					Domain:       key,
					LastSeen:     e.Timestamp,
					LastClientIP: e.ClientIP,
					LastProtocol: e.Protocol,
					LastAction:   e.Action,
					LastReason:   e.Reason,
				},
				protoSet:  make(map[string]struct{}),
				clientSet: make(map[string]struct{}),
			}
			byDomain[key] = item
		}
		item.entry.TotalCount++
		if e.Action == policy.ActionAllow {
			item.entry.AllowedCount++
		} else {
			item.entry.DeniedCount++
		}
		if e.Reason == policy.ReasonDomainNotWhitelisted || e.Reason == policy.ReasonEmptyWhitelist {
			if _, err := policy.NormalizeDomain(e.Domain); err == nil {
				item.entry.CanQuickWhitelist = true
			}
		}
		if e.Protocol != "" {
			item.protoSet[e.Protocol] = struct{}{}
		}
		if e.ClientIP != "" {
			item.clientSet[e.ClientIP] = struct{}{}
		}
	}

	out := make([]AggregatedDomainEntry, 0, len(byDomain))
	for _, item := range byDomain {
		for p := range item.protoSet {
			item.entry.Protocols = append(item.entry.Protocols, p)
		}
		sort.Strings(item.entry.Protocols)
		for c := range item.clientSet {
			item.entry.Clients = append(item.entry.Clients, c)
		}
		sort.Strings(item.entry.Clients)
		out = append(out, item.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].TotalCount > out[j].TotalCount
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out
}

// ClientActivities 返回按客户端 IP 记录的最近活动与累计统计副本。
func (s *Store) ClientActivities() map[string]ClientActivity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]ClientActivity, len(s.clientStats))
	for k, v := range s.clientStats {
		out[k] = *v
	}
	return out
}

// Count 返回当前内存中保存的日志条数。
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// Clear 清空内存日志缓冲（如开启文件落盘，也截断当前日志文件）。
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		s.entries[i] = AccessEntry{}
	}
	s.head = 0
	s.count = 0
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
		_ = os.Remove(s.filePath)
		_ = os.Remove(s.filePath + ".1")
		return s.openFileLocked()
	}
	return nil
}

// SetRetention 动态更新日志保留周期。
func (s *Store) SetRetention(d time.Duration) {
	s.mu.Lock()
	s.retention = d
	s.mu.Unlock()
}

// Close 关闭底层日志文件句柄。
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		err := s.file.Close()
		s.file = nil
		return err
	}
	return nil
}
