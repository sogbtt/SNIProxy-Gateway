package logging

import (
	"sort"
	"strings"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

const (
	// DefaultMaxPendingEntries 待授权域名列表容量上限，防止异常随机域名耗尽软路由内存。
	DefaultMaxPendingEntries = 2000
	// DefaultMaxBlacklistAggEntries 黑名单聚合统计表容量上限。
	DefaultMaxBlacklistAggEntries = 10000
	// DefaultMaxRuleHitEntries 单条黑名单规则命中统计表容量上限。
	DefaultMaxRuleHitEntries = 20000
	// blacklistSampleWindow 同一 (域名, 客户端, 协议) 黑名单记录写入环形日志与磁盘的采样窗口。
	// 高频重复黑名单请求始终精确累加聚合计数，但默认 60 秒内仅写 1 条明细日志，避免挤占普通日志与爆盘。
	blacklistSampleWindow = 60 * time.Second
)

// PendingDomainEntry 表示待授权域名列表中的单条聚合记录。
// 仅包含：通过客户端授权、未命中黑名单、未命中白名单、因域名未授权被拒绝的请求。
type PendingDomainEntry struct {
	Domain       string    `json:"domain"`
	Clients      []string  `json:"clients"`
	Protocols    []string  `json:"protocols"`
	Count        int64     `json:"count"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	LastClientIP string    `json:"last_client_ip"`
	LastProtocol string    `json:"last_protocol"`
}

type pendingDomainAcc struct {
	entry     PendingDomainEntry
	clientSet map[string]struct{}
	protoSet  map[string]struct{}
}

// BlacklistHitStat 表示黑名单域名聚合拦截统计（保留命中规则及来源）。
type BlacklistHitStat struct {
	Domain       string              `json:"domain"`
	HitCount     int64               `json:"hit_count"`
	FirstSeen    time.Time           `json:"first_seen"`
	LastSeen     time.Time           `json:"last_seen"`
	LastClientIP string              `json:"last_client_ip"`
	LastProtocol string              `json:"last_protocol"`
	Sources      []policy.RuleSource `json:"sources,omitempty"`
}

// RuleHitStat 表示单条黑名单规则（本地或订阅）的命中统计。
type RuleHitStat struct {
	SourceID  string    `json:"source_id"`
	Pattern   string    `json:"pattern"`
	MatchType string    `json:"match_type"`
	HitCount  int64     `json:"hit_count"`
	LastSeen  time.Time `json:"last_seen"`
}

// CategoryOf 返回日志条目对应的统一筛查分类：
// allowed / pending / blacklisted / client_denied / local / other
func CategoryOf(e AccessEntry) string {
	if e.Action == policy.ActionLocal || e.Reason == policy.ReasonLocalProbeResponse {
		return "local"
	}
	if e.Action == policy.ActionAllow {
		return "allowed"
	}
	switch e.Reason {
	case policy.ReasonBlacklisted:
		return "blacklisted"
	case policy.ReasonDomainNotWhitelisted, policy.ReasonEmptyWhitelist:
		return "pending"
	case policy.ReasonClientNotAllowed, policy.ReasonClientEmptyWhitelist, policy.ReasonInvalidClientIP:
		return "client_denied"
	default:
		return "other"
	}
}

// IsPendingCandidate 判断某条记录是否满足进入待授权页面的严格条件。
func IsPendingCandidate(e AccessEntry) bool {
	if e.Action != policy.ActionDeny {
		return false
	}
	if e.Reason != policy.ReasonDomainNotWhitelisted && e.Reason != policy.ReasonEmptyWhitelist {
		return false
	}
	_, err := policy.NormalizeDomain(e.Domain)
	return err == nil
}

func (s *Store) recordTrackerLocked(entry AccessEntry) (writeDetailedLog bool) {
	writeDetailedLog = true
	cat := CategoryOf(entry)
	normDomain := strings.ToLower(strings.TrimSpace(entry.Domain))

	switch cat {
	case "pending":
		if IsPendingCandidate(entry) {
			s.recordPendingLocked(normDomain, entry)
		}
	case "blacklisted":
		if normDomain != "" {
			s.recordBlacklistAggLocked(normDomain, entry)
		}
		// 高频重复黑名单请求采样抑制：相同 (域名, 客户端, 协议) 在采样窗口内不重复写入环形缓冲和磁盘
		sampleKey := normDomain + "|" + entry.ClientIP + "|" + strings.ToLower(entry.Protocol)
		if last, ok := s.blacklistLastLog[sampleKey]; ok && entry.Timestamp.Sub(last) < blacklistSampleWindow {
			writeDetailedLog = false
		} else {
			if len(s.blacklistLastLog) >= DefaultMaxBlacklistAggEntries {
				// 有界淘汰最旧采样项
				var oldestKey string
				var oldestTime time.Time
				for k, ts := range s.blacklistLastLog {
					if oldestKey == "" || ts.Before(oldestTime) {
						oldestKey = k
						oldestTime = ts
					}
				}
				if oldestKey != "" {
					delete(s.blacklistLastLog, oldestKey)
				}
			}
			s.blacklistLastLog[sampleKey] = entry.Timestamp
		}
	}
	return writeDetailedLog
}

func (s *Store) recordPendingLocked(normDomain string, entry AccessEntry) {
	acc, ok := s.pending[normDomain]
	if !ok {
		if len(s.pending) >= DefaultMaxPendingEntries {
			// 容量满时淘汰最久未活跃项，保证内存有界
			var oldestKey string
			var oldestTime time.Time
			for k, v := range s.pending {
				if oldestKey == "" || v.entry.LastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.entry.LastSeen
				}
			}
			if oldestKey != "" {
				delete(s.pending, oldestKey)
			}
		}
		acc = &pendingDomainAcc{
			entry: PendingDomainEntry{
				Domain:    normDomain,
				FirstSeen: entry.Timestamp,
				LastSeen:  entry.Timestamp,
			},
			clientSet: make(map[string]struct{}),
			protoSet:  make(map[string]struct{}),
		}
		s.pending[normDomain] = acc
	}
	acc.entry.Count++
	if entry.Timestamp.Before(acc.entry.FirstSeen) {
		acc.entry.FirstSeen = entry.Timestamp
	}
	if !entry.Timestamp.Before(acc.entry.LastSeen) {
		acc.entry.LastSeen = entry.Timestamp
		acc.entry.LastClientIP = entry.ClientIP
		acc.entry.LastProtocol = strings.ToLower(entry.Protocol)
	}
	if entry.ClientIP != "" && len(acc.clientSet) < 32 {
		acc.clientSet[entry.ClientIP] = struct{}{}
	}
	if entry.Protocol != "" && len(acc.protoSet) < 8 {
		acc.protoSet[strings.ToLower(entry.Protocol)] = struct{}{}
	}
}

func (s *Store) recordBlacklistAggLocked(normDomain string, entry AccessEntry) {
	item, ok := s.blacklistAgg[normDomain]
	if !ok {
		if len(s.blacklistAgg) >= DefaultMaxBlacklistAggEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range s.blacklistAgg {
				if oldestKey == "" || v.LastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.LastSeen
				}
			}
			if oldestKey != "" {
				delete(s.blacklistAgg, oldestKey)
			}
		}
		item = &BlacklistHitStat{
			Domain:    normDomain,
			FirstSeen: entry.Timestamp,
			LastSeen:  entry.Timestamp,
		}
		s.blacklistAgg[normDomain] = item
	}
	item.HitCount++
	if entry.Timestamp.Before(item.FirstSeen) {
		item.FirstSeen = entry.Timestamp
	}
	if !entry.Timestamp.Before(item.LastSeen) {
		item.LastSeen = entry.Timestamp
		item.LastClientIP = entry.ClientIP
		item.LastProtocol = strings.ToLower(entry.Protocol)
	}
	if len(entry.Sources) > 0 {
		item.Sources = append([]policy.RuleSource(nil), entry.Sources...)
		for _, src := range entry.Sources {
			rKey := ruleHitKey(src.SourceID, string(src.MatchType), src.Pattern)
			rh, exists := s.ruleHits[rKey]
			if !exists {
				if len(s.ruleHits) >= DefaultMaxRuleHitEntries {
					continue
				}
				rh = &RuleHitStat{
					SourceID:  src.SourceID,
					Pattern:   src.Pattern,
					MatchType: string(src.MatchType),
					LastSeen:  entry.Timestamp,
				}
				s.ruleHits[rKey] = rh
			}
			rh.HitCount++
			if entry.Timestamp.After(rh.LastSeen) {
				rh.LastSeen = entry.Timestamp
			}
		}
	}
}

func ruleHitKey(sourceID, matchType, pattern string) string {
	return strings.TrimSpace(sourceID) + "|" + strings.ToLower(strings.TrimSpace(matchType)) + "|" + strings.ToLower(strings.TrimSpace(pattern))
}

// PendingDomains 返回当前待授权域名聚合列表（按最近请求时间倒序），支持关键词/设备/协议筛选。
func (s *Store) PendingDomains(keyword, clientIP, protocol string) []PendingDomainEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.pending) == 0 {
		return nil
	}
	kw := strings.ToLower(strings.TrimSpace(keyword))
	cli := strings.TrimSpace(clientIP)
	proto := strings.ToLower(strings.TrimSpace(protocol))

	out := make([]PendingDomainEntry, 0, len(s.pending))
	for _, acc := range s.pending {
		if kw != "" && !strings.Contains(acc.entry.Domain, kw) {
			continue
		}
		if cli != "" {
			if _, ok := acc.clientSet[cli]; !ok && !strings.Contains(acc.entry.LastClientIP, cli) {
				continue
			}
		}
		if proto != "" {
			if _, ok := acc.protoSet[proto]; !ok {
				continue
			}
		}
		item := acc.entry
		for c := range acc.clientSet {
			item.Clients = append(item.Clients, c)
		}
		sort.Strings(item.Clients)
		for p := range acc.protoSet {
			item.Protocols = append(item.Protocols, p)
		}
		sort.Strings(item.Protocols)
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Count > out[j].Count
	})
	return out
}

// PendingCount 返回当前待授权域名总数。
func (s *Store) PendingCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.pending)
}

// ResolvePending 将已加白或已拉黑的域名从待授权列表中立即移除。
// 由于待授权列表仅由新到达的未授权请求驱动，历史日志不会导致已处理域名重新出现。
func (s *Store) ResolvePending(rawDomain string) {
	norm, err := policy.NormalizeDomain(rawDomain)
	if err != nil {
		norm = strings.ToLower(strings.TrimSpace(rawDomain))
	}
	s.mu.Lock()
	delete(s.pending, norm)
	s.mu.Unlock()
}

// PrunePending 批量移除不再属于待授权状态的域名（例如规则更新/订阅生效后）。
func (s *Store) PrunePending(shouldRemove func(domain string) bool) int {
	if shouldRemove == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for dom := range s.pending {
		if shouldRemove(dom) {
			delete(s.pending, dom)
			removed++
		}
	}
	return removed
}

// BlacklistHits 返回黑名单域名聚合拦截列表（按最近命中时间倒序）。
func (s *Store) BlacklistHits(keyword string, limit int) []BlacklistHitStat {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.blacklistAgg) == 0 {
		return nil
	}
	kw := strings.ToLower(strings.TrimSpace(keyword))
	out := make([]BlacklistHitStat, 0, len(s.blacklistAgg))
	for _, item := range s.blacklistAgg {
		if kw != "" && !strings.Contains(item.Domain, kw) {
			continue
		}
		cp := *item
		if len(item.Sources) > 0 {
			cp.Sources = append([]policy.RuleSource(nil), item.Sources...)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].HitCount > out[j].HitCount
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// RuleHitStats 返回按来源+规则汇总的命中统计映射。
func (s *Store) RuleHitStats() map[string]RuleHitStat {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]RuleHitStat, len(s.ruleHits))
	for k, v := range s.ruleHits {
		out[k] = *v
	}
	return out
}

// LookupRuleHit 查询指定规则的命中次数与最近命中时间。
func (s *Store) LookupRuleHit(sourceID, matchType, pattern string) (int64, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := ruleHitKey(sourceID, matchType, pattern)
	if v, ok := s.ruleHits[key]; ok {
		return v.HitCount, v.LastSeen
	}
	return 0, time.Time{}
}

// ClearBlacklistHits 清空黑名单聚合拦截缓存与规则命中计数。
func (s *Store) ClearBlacklistHits() {
	s.mu.Lock()
	s.blacklistAgg = make(map[string]*BlacklistHitStat)
	s.blacklistLastLog = make(map[string]time.Time)
	s.ruleHits = make(map[string]*RuleHitStat)
	s.mu.Unlock()
}
