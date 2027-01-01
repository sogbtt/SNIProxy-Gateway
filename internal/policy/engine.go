package policy

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// nonPublicPrefixes 定义禁止通过隔离网关代理访问的非公网/保留网段。
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 当前网络
	netip.MustParsePrefix("10.0.0.0/8"),         // RFC 1918 私网
	netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 CGNAT 共享地址空间
	netip.MustParsePrefix("127.0.0.0/8"),        // RFC 1122 回环
	netip.MustParsePrefix("169.254.0.0/16"),     // RFC 3927 链路本地
	netip.MustParsePrefix("172.16.0.0/12"),      // RFC 1918 私网
	netip.MustParsePrefix("192.0.0.0/24"),       // RFC 6890 IETF 协议保留
	netip.MustParsePrefix("192.0.2.0/24"),       // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),     // RFC 1918 私网
	netip.MustParsePrefix("198.18.0.0/15"),      // RFC 2544 基准测试网段
	netip.MustParsePrefix("198.51.100.0/24"),    // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),     // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),        // RFC 5771 组播
	netip.MustParsePrefix("240.0.0.0/4"),        // RFC 1112 保留地址
	netip.MustParsePrefix("255.255.255.255/32"), // 受限广播
	netip.MustParsePrefix("::/128"),             // IPv6 未指定
	netip.MustParsePrefix("::1/128"),            // IPv6 回环
	netip.MustParsePrefix("100::/64"),           // RFC 6666 丢弃前缀
	netip.MustParsePrefix("2001:db8::/32"),      // RFC 3849 文档前缀
	netip.MustParsePrefix("fc00::/7"),           // RFC 4193 唯一本地地址 ULA
	netip.MustParsePrefix("fe80::/10"),          // RFC 4291 链路本地
	netip.MustParsePrefix("ff00::/8"),           // RFC 4291 组播
}

type compiledExactRule struct {
	id      string
	pattern string
}

type compiledClientRule struct {
	id     string
	name   string
	cidr   string
	prefix netip.Prefix
}

// suffixTrieNode 是基于倒序 DNS 标签的后缀字典树节点。
// 用于实现 O(标签深度) 级别的通配符域名匹配（通常 2~5 次哈希查找），避免大规模规则时线性遍历。
type suffixTrieNode struct {
	children map[string]*suffixTrieNode
	// 白名单匹配元数据（非 nil 表示 *.当前路径 为已启用白名单通配符）
	allowRule *compiledExactRule
	allowApex bool
	// 黑名单匹配元数据（保留全部命中来源，支持多订阅源叠加与冲突追踪）
	blockSources []RuleSource
	blockApex    []RuleSource
}

func (n *suffixTrieNode) ensureChild(label string) *suffixTrieNode {
	if n.children == nil {
		n.children = make(map[string]*suffixTrieNode, 2)
	}
	child, ok := n.children[label]
	if !ok {
		child = &suffixTrieNode{}
		n.children[label] = child
	}
	return child
}

func insertWildcardAllow(root *suffixTrieNode, baseDomain string, rule compiledExactRule, includeApex bool) {
	node := root
	labels := strings.Split(baseDomain, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		node = node.ensureChild(labels[i])
	}
	if node.allowRule == nil {
		rCopy := rule
		node.allowRule = &rCopy
	}
	if includeApex {
		node.allowApex = true
	}
}

func matchWildcardAllow(root *suffixTrieNode, domain string) (compiledExactRule, bool) {
	if root == nil || len(root.children) == 0 {
		return compiledExactRule{}, false
	}
	node := root
	labels := strings.Split(domain, ".")
	var matched compiledExactRule
	found := false
	for i := len(labels) - 1; i >= 0; i-- {
		next, ok := node.children[labels[i]]
		if !ok {
			break
		}
		node = next
		// i > 0 表示后面还有子域标签（严格匹配 *.base）；i == 0 仅在 includeApex=true 时匹配根域本身
		if node.allowRule != nil && (i > 0 || node.allowApex) {
			matched = *node.allowRule
			found = true
		}
	}
	return matched, found
}

func insertWildcardBlock(root *suffixTrieNode, baseDomain string, src RuleSource, includeApex bool) {
	node := root
	labels := strings.Split(baseDomain, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		node = node.ensureChild(labels[i])
	}
	if !containsSource(node.blockSources, src) {
		node.blockSources = append(node.blockSources, src)
	}
	if includeApex && !containsSource(node.blockApex, src) {
		node.blockApex = append(node.blockApex, src)
	}
}

func matchWildcardBlock(root *suffixTrieNode, domain string) []RuleSource {
	if root == nil || len(root.children) == 0 {
		return nil
	}
	node := root
	labels := strings.Split(domain, ".")
	var hits []RuleSource
	for i := len(labels) - 1; i >= 0; i-- {
		next, ok := node.children[labels[i]]
		if !ok {
			break
		}
		node = next
		if i > 0 && len(node.blockSources) > 0 {
			hits = append(hits, node.blockSources...)
		} else if i == 0 && len(node.blockApex) > 0 {
			hits = append(hits, node.blockApex...)
		}
	}
	return hits
}

func containsSource(list []RuleSource, cand RuleSource) bool {
	for _, item := range list {
		if item.SourceID == cand.SourceID && item.Pattern == cand.Pattern && item.MatchType == cand.MatchType {
			return true
		}
	}
	return false
}

func appendUniqueSources(dst []RuleSource, add []RuleSource) []RuleSource {
	for _, s := range add {
		if !containsSource(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// Snapshot 是不可变的策略快照，通过 atomic.Pointer 实现无锁并发读取与原子热切换。
// 优先级严格遵循：黑名单 > 白名单 > 默认拒绝。
type Snapshot struct {
	version       uint64
	loadedAt      time.Time
	exactRules    map[string]compiledExactRule
	wildcardCount int
	allowTrie     *suffixTrieNode

	blockExact         map[string][]RuleSource
	blockWildcardCount int
	blockTrie          *suffixTrieNode
	blockExactByBase   map[string][]RuleSource // 用于 O(1) 检测通配符白名单下的精确黑名单冲突

	clientRules []compiledClientRule
	selfIPs     map[netip.Addr]struct{}
}

// Engine 是 DNS、HTTP、HTTPS 共享的严格策略引擎。
// 未初始化（快照为 nil）时严格遵循 Fail-Closed，拒绝一切请求。
type Engine struct {
	snapshot atomic.Pointer[Snapshot]
	version  atomic.Uint64
}

// NewEngine 创建策略引擎。初始状态未加载快照，默认拒绝全部请求（Fail-Closed）。
func NewEngine() *Engine {
	return &Engine{}
}

// CompileSnapshot 校验并编译配置为不可变快照。任何规则非法均返回错误。
func CompileSnapshot(cfg Config, version uint64) (*Snapshot, error) {
	exact := make(map[string]compiledExactRule, len(cfg.Domains))
	allowTrie := &suffixTrieNode{}
	seenAllowWild := make(map[string]struct{})
	allowWildCount := 0

	for idx, rule := range cfg.Domains {
		mt, normalizedPattern, baseDomain, err := parseDomainRule(rule.Pattern, rule.MatchType)
		if err != nil {
			return nil, fmt.Errorf("domain rule #%d (%q): %w", idx+1, rule.Pattern, err)
		}
		if !rule.Enabled {
			continue
		}
		ruleID := rule.ID
		if ruleID == "" {
			ruleID = fmt.Sprintf("domain-%d", idx+1)
		}
		switch mt {
		case MatchExact:
			exact[normalizedPattern] = compiledExactRule{
				id:      ruleID,
				pattern: normalizedPattern,
			}
		case MatchWildcard:
			if _, dup := seenAllowWild[normalizedPattern]; !dup {
				seenAllowWild[normalizedPattern] = struct{}{}
				allowWildCount++
			}
			insertWildcardAllow(allowTrie, baseDomain, compiledExactRule{
				id:      ruleID,
				pattern: normalizedPattern,
			}, rule.IncludeApex)
		}
	}

	blockExact := make(map[string][]RuleSource, len(cfg.Blacklist))
	blockTrie := &suffixTrieNode{}
	seenBlockWild := make(map[string]struct{})
	blockWildCount := 0
	blockExactByBase := make(map[string][]RuleSource)

	for idx, rule := range cfg.Blacklist {
		mt, normalizedPattern, baseDomain, err := parseDomainRule(rule.Pattern, rule.MatchType)
		if err != nil {
			return nil, fmt.Errorf("blacklist rule #%d (%q): %w", idx+1, rule.Pattern, err)
		}
		if !rule.Enabled {
			continue
		}
		srcID := strings.TrimSpace(rule.SourceID)
		if srcID == "" {
			srcID = "local"
		}
		srcName := strings.TrimSpace(rule.SourceName)
		if srcName == "" {
			if srcID == "local" {
				srcName = "本地规则"
			} else {
				srcName = srcID
			}
		}
		ruleID := rule.ID
		if ruleID == "" {
			ruleID = fmt.Sprintf("block-%d", idx+1)
		}
		src := RuleSource{
			SourceID:   srcID,
			SourceName: srcName,
			RuleID:     ruleID,
			Pattern:    normalizedPattern,
			MatchType:  mt,
		}
		switch mt {
		case MatchExact:
			if !containsSource(blockExact[normalizedPattern], src) {
				blockExact[normalizedPattern] = append(blockExact[normalizedPattern], src)
			}
			// 登记所有父级域名后缀，以便快速检测通配符白名单 *.base 的精确冲突
			labels := strings.Split(normalizedPattern, ".")
			for i := 1; i < len(labels)-1; i++ {
				parent := strings.Join(labels[i:], ".")
				if len(blockExactByBase[parent]) < 32 && !containsSource(blockExactByBase[parent], src) {
					blockExactByBase[parent] = append(blockExactByBase[parent], src)
				}
			}
		case MatchWildcard:
			if _, dup := seenBlockWild[normalizedPattern]; !dup {
				seenBlockWild[normalizedPattern] = struct{}{}
				blockWildCount++
			}
			insertWildcardBlock(blockTrie, baseDomain, src, rule.IncludeApex)
		}
	}

	clients := make([]compiledClientRule, 0, len(cfg.Clients))
	for idx, rule := range cfg.Clients {
		prefix, err := parseClientCIDR(rule.CIDR)
		if err != nil {
			return nil, fmt.Errorf("client rule #%d (%q): %w", idx+1, rule.CIDR, err)
		}
		if !rule.Enabled {
			continue
		}
		ruleID := rule.ID
		if ruleID == "" {
			ruleID = fmt.Sprintf("client-%d", idx+1)
		}
		clients = append(clients, compiledClientRule{
			id:     ruleID,
			name:   rule.Name,
			cidr:   prefix.String(),
			prefix: prefix,
		})
	}

	selfIPs := make(map[netip.Addr]struct{})
	addSelfIP := func(raw string) error {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("invalid gateway self IP %q: %w", raw, err)
		}
		selfIPs[addr.Unmap()] = struct{}{}
		return nil
	}
	if err := addSelfIP(cfg.GatewayIPv4); err != nil {
		return nil, err
	}
	if err := addSelfIP(cfg.GatewayIPv6); err != nil {
		return nil, err
	}
	for _, addr := range cfg.SelfIPs {
		if addr.IsValid() {
			selfIPs[addr.Unmap()] = struct{}{}
		}
	}

	return &Snapshot{
		version:            version,
		loadedAt:           time.Now().UTC(),
		exactRules:         exact,
		wildcardCount:      allowWildCount,
		allowTrie:          allowTrie,
		blockExact:         blockExact,
		blockWildcardCount: blockWildCount,
		blockTrie:          blockTrie,
		blockExactByBase:   blockExactByBase,
		clientRules:        clients,
		selfIPs:            selfIPs,
	}, nil
}

// Apply 原子应用新策略配置。
// 若新配置校验失败，保留现有快照不变并返回错误（不会清空或放宽策略）。
func (e *Engine) Apply(cfg Config) error {
	nextVer := e.version.Add(1)
	snap, err := CompileSnapshot(cfg, nextVer)
	if err != nil {
		return err
	}
	e.snapshot.Store(snap)
	return nil
}

// CompileNextSnapshot 分配下一个单调递增版本号并编译不可变策略快照，但不立即切换。
func (e *Engine) CompileNextSnapshot(cfg Config) (*Snapshot, error) {
	nextVer := e.version.Add(1)
	return CompileSnapshot(cfg, nextVer)
}

// StoreSnapshot 将已编译好的不可变快照写入引擎。
func (e *Engine) StoreSnapshot(snap *Snapshot) {
	e.snapshot.Store(snap)
}

// LoadSnapshot 返回当前生效的不可变策略快照指针。
func (e *Engine) LoadSnapshot() *Snapshot {
	return e.snapshot.Load()
}

// Version 返回快照版本号。
func (s *Snapshot) Version() uint64 {
	if s == nil {
		return 0
	}
	return s.version
}

// Stats 返回单个快照的统计摘要。
func (s *Snapshot) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	return Stats{
		Version:                       s.version,
		LoadedAt:                      s.loadedAt,
		EnabledExactCount:             len(s.exactRules),
		EnabledWildcardCount:          s.wildcardCount,
		EnabledBlacklistExactCount:    len(s.blockExact),
		EnabledBlacklistWildcardCount: s.blockWildcardCount,
		EnabledClientCount:            len(s.clientRules),
	}
}

// Stats 返回当前快照的统计摘要；未初始化时返回零值。
func (e *Engine) Stats() Stats {
	return e.snapshot.Load().Stats()
}

// EvaluateClient 仅校验来源客户端 IP 是否在白名单内。
func (e *Engine) EvaluateClient(srcIP netip.Addr) Decision {
	return e.snapshot.Load().EvaluateClient(srcIP)
}

// EvaluateClient 在当前不可变快照上校验客户端 IP 是否在白名单内。
func (s *Snapshot) EvaluateClient(srcIP netip.Addr) Decision {
	if s == nil {
		return Decision{Allowed: false, Action: ActionDeny, Reason: ReasonPolicyUninitialized}
	}
	return s.checkClient(srcIP)
}

// CheckBlacklist 检查归一化域名是否命中当前快照中的任意有效黑名单（精确 + 通配符后缀树）。
func (s *Snapshot) CheckBlacklist(normDomain string) []RuleSource {
	if s == nil {
		return nil
	}
	var hits []RuleSource
	if exactHits, ok := s.blockExact[normDomain]; ok {
		hits = appendUniqueSources(hits, exactHits)
	}
	if wildHits := matchWildcardBlock(s.blockTrie, normDomain); len(wildHits) > 0 {
		hits = appendUniqueSources(hits, wildHits)
	}
	return hits
}

// CheckWhitelistRuleConflict 检查一条白名单规则是否被当前快照中的有效黑名单覆盖或产生冲突。
func (s *Snapshot) CheckWhitelistRuleConflict(rule DomainRule) ConflictInfo {
	if s == nil {
		return ConflictInfo{}
	}
	mt, _, baseDomain, err := parseDomainRule(rule.Pattern, rule.MatchType)
	if err != nil {
		return ConflictInfo{}
	}

	if mt == MatchExact {
		hits := s.CheckBlacklist(baseDomain)
		if len(hits) == 0 {
			return ConflictInfo{}
		}
		return ConflictInfo{
			OverriddenByBlacklist: true,
			FullOverride:          true,
			BlacklistRules:        hits,
		}
	}

	// 通配符白名单 *.baseDomain：
	// 1. 若黑名单存在覆盖 *.baseDomain 的通配符规则（*.baseDomain 或 *.parent），视为完全覆盖；
	// 2. 若黑名单存在 baseDomain 下的精确子域名规则，视为部分覆盖冲突。
	var fullHits []RuleSource
	var partialHits []RuleSource

	// 用一个虚拟子域 probe.<baseDomain> 检查是否存在覆盖整个通配符段的黑名单通配符
	probe := "probe-check." + baseDomain
	if wildHits := matchWildcardBlock(s.blockTrie, probe); len(wildHits) > 0 {
		fullHits = appendUniqueSources(fullHits, wildHits)
	}
	if rule.IncludeApex {
		if apexHits := s.CheckBlacklist(baseDomain); len(apexHits) > 0 {
			partialHits = appendUniqueSources(partialHits, apexHits)
		}
	}
	if exactSubHits, ok := s.blockExactByBase[baseDomain]; ok {
		partialHits = appendUniqueSources(partialHits, exactSubHits)
	}

	if len(fullHits) > 0 {
		return ConflictInfo{
			OverriddenByBlacklist: true,
			FullOverride:          true,
			BlacklistRules:        appendUniqueSources(fullHits, partialHits),
		}
	}
	if len(partialHits) > 0 {
		return ConflictInfo{
			OverriddenByBlacklist: true,
			FullOverride:          false,
			BlacklistRules:        partialHits,
		}
	}
	return ConflictInfo{}
}

// Evaluate 对来源客户端 IP 与目标域名执行统一的分级策略判定：
// 客户端校验 -> 黑名单（精确/通配符后缀树） -> 白名单（精确/通配符后缀树） -> 默认拒绝（待授权）。
func (e *Engine) Evaluate(srcIP netip.Addr, rawDomain string) Decision {
	return e.snapshot.Load().Evaluate(srcIP, rawDomain)
}

// Evaluate 在当前不可变快照上执行统一分级策略判定。
func (s *Snapshot) Evaluate(srcIP netip.Addr, rawDomain string) Decision {
	if s == nil {
		return Decision{Allowed: false, Action: ActionDeny, Reason: ReasonPolicyUninitialized}
	}

	clientDec := s.checkClient(srcIP)
	if !clientDec.Allowed {
		return clientDec
	}

	norm, err := NormalizeDomain(rawDomain)
	if err != nil {
		return Decision{
			Allowed:       false,
			Action:        ActionDeny,
			Reason:        ReasonInvalidDomain,
			MatchedClient: clientDec.MatchedClient,
		}
	}

	// 黑名单优先级高于白名单：无论精确或通配符组合，只要命中任意黑名单必须强制拦截。
	if blockHits := s.CheckBlacklist(norm); len(blockHits) > 0 {
		primary := blockHits[0]
		return Decision{
			Allowed:          false,
			Action:           ActionDeny,
			Reason:           ReasonBlacklisted,
			NormalizedDomain: norm,
			MatchedRuleID:    primary.RuleID,
			MatchedPattern:   primary.Pattern,
			MatchedClient:    clientDec.MatchedClient,
			BlacklistSources: blockHits,
		}
	}

	if len(s.exactRules) == 0 && s.wildcardCount == 0 {
		return Decision{
			Allowed:          false,
			Action:           ActionDeny,
			Reason:           ReasonEmptyWhitelist,
			NormalizedDomain: norm,
			MatchedClient:    clientDec.MatchedClient,
		}
	}

	if rule, ok := s.exactRules[norm]; ok {
		return Decision{
			Allowed:          true,
			Action:           ActionAllow,
			Reason:           ReasonAllowed,
			NormalizedDomain: norm,
			MatchedRuleID:    rule.id,
			MatchedPattern:   rule.pattern,
			MatchedClient:    clientDec.MatchedClient,
		}
	}

	if rule, ok := matchWildcardAllow(s.allowTrie, norm); ok {
		return Decision{
			Allowed:          true,
			Action:           ActionAllow,
			Reason:           ReasonAllowed,
			NormalizedDomain: norm,
			MatchedRuleID:    rule.id,
			MatchedPattern:   rule.pattern,
			MatchedClient:    clientDec.MatchedClient,
		}
	}

	return Decision{
		Allowed:          false,
		Action:           ActionDeny,
		Reason:           ReasonDomainNotWhitelisted,
		NormalizedDomain: norm,
		MatchedClient:    clientDec.MatchedClient,
	}
}

// CheckDestinationIP 校验上游解析出的目标 IP 是否允许代理连接。
// 默认禁止访问本机、私网、链路本地、CGNAT、ULA、组播、未指定及网关自身地址。
func (e *Engine) CheckDestinationIP(dstIP netip.Addr) (allowed bool, reason Reason) {
	return e.snapshot.Load().CheckDestinationIP(dstIP)
}

// CheckDestinationIP 在当前不可变快照上校验目标 IP 是否允许代理连接。
func (s *Snapshot) CheckDestinationIP(dstIP netip.Addr) (allowed bool, reason Reason) {
	if !dstIP.IsValid() {
		return false, ReasonPrivateTargetBlocked
	}
	ip := dstIP.Unmap()

	if s == nil {
		return false, ReasonPolicyUninitialized
	}
	if _, isSelf := s.selfIPs[ip]; isSelf {
		return false, ReasonSelfTargetBlocked
	}
	if IsNonPublicIP(ip) {
		return false, ReasonPrivateTargetBlocked
	}
	return true, ReasonAllowed
}

func (s *Snapshot) checkClient(srcIP netip.Addr) Decision {
	if !srcIP.IsValid() {
		return Decision{Allowed: false, Action: ActionDeny, Reason: ReasonInvalidClientIP}
	}
	if len(s.clientRules) == 0 {
		return Decision{Allowed: false, Action: ActionDeny, Reason: ReasonClientEmptyWhitelist}
	}
	ip := srcIP.Unmap()
	for _, c := range s.clientRules {
		if c.prefix.Contains(ip) {
			matched := c.cidr
			if c.name != "" {
				matched = c.name + "(" + c.cidr + ")"
			}
			return Decision{
				Allowed:       true,
				Action:        ActionAllow,
				Reason:        ReasonAllowed,
				MatchedClient: matched,
			}
		}
	}
	return Decision{Allowed: false, Action: ActionDeny, Reason: ReasonClientNotAllowed}
}

// IsNonPublicIP 判断给定 IP 是否属于本机、私网、链路本地、CGNAT 或其他非公网保留段。
func IsNonPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() {
		return true
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ExtractClientIP 从 net.Addr 或 host[:port] 字符串中提取规范化的客户端 IP（已 Unmap）。
func ExtractClientIP(addr net.Addr) (netip.Addr, error) {
	if addr == nil {
		return netip.Addr{}, fmt.Errorf("nil client address")
	}
	switch v := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap(), nil
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap(), nil
		}
	}
	return ParseClientIPString(addr.String())
}

// ParseClientIPString 解析 "ip:port" 或纯 "ip" 字符串为 netip.Addr（已 Unmap）。
func ParseClientIPString(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, fmt.Errorf("empty client IP")
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap(), nil
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// NormalizeDomain 规范化并校验完整域名（FQDN，不含末尾点、不含端口、不能是 IP 字面量）。
func NormalizeDomain(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", fmt.Errorf("empty domain")
	}
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid domain length")
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", fmt.Errorf("IP literal is not a valid domain")
	}
	if strings.ContainsAny(s, ":/\\ \t\r\n*") {
		return "", fmt.Errorf("domain contains invalid characters")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain must contain at least two labels")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("domain label cannot start or end with hyphen")
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return "", fmt.Errorf("domain label contains invalid character %q", ch)
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", fmt.Errorf("numeric TLD is not allowed")
	}
	return s, nil
}

// NormalizeRulePattern 规范化一条用户或订阅输入的域名规则（支持 exact 与 *.example.com）。
func NormalizeRulePattern(raw string, explicit MatchType) (MatchType, string, error) {
	mt, norm, _, err := parseDomainRule(raw, explicit)
	return mt, norm, err
}

// ExtractHostWithoutPort 从 HTTP Host 头中剥离可选端口并返回主机名。
func ExtractHostWithoutPort(rawHost string) (string, error) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", fmt.Errorf("empty host")
	}
	if strings.HasPrefix(rawHost, "[") {
		if host, _, err := net.SplitHostPort(rawHost); err == nil {
			return host, nil
		}
		return strings.Trim(rawHost, "[]"), nil
	}
	if strings.Count(rawHost, ":") == 1 {
		host, port, err := net.SplitHostPort(rawHost)
		if err != nil || port == "" {
			return "", fmt.Errorf("invalid host:port %q", rawHost)
		}
		return host, nil
	}
	if strings.Contains(rawHost, ":") {
		return rawHost, nil
	}
	return rawHost, nil
}

func parseDomainRule(rawPattern string, explicit MatchType) (MatchType, string, string, error) {
	p := strings.ToLower(strings.TrimSpace(rawPattern))
	if p == "" {
		return "", "", "", fmt.Errorf("empty pattern")
	}
	mt := explicit
	if mt == "" {
		if strings.HasPrefix(p, "*.") {
			mt = MatchWildcard
		} else {
			mt = MatchExact
		}
	}
	switch mt {
	case MatchExact:
		if strings.Contains(p, "*") {
			return "", "", "", fmt.Errorf("exact rule cannot contain wildcard '*'")
		}
		norm, err := NormalizeDomain(p)
		if err != nil {
			return "", "", "", err
		}
		return MatchExact, norm, norm, nil
	case MatchWildcard:
		if !strings.HasPrefix(p, "*.") {
			return "", "", "", fmt.Errorf("wildcard rule must start with '*.'")
		}
		base, err := NormalizeDomain(strings.TrimPrefix(p, "*."))
		if err != nil {
			return "", "", "", fmt.Errorf("invalid wildcard base domain: %w", err)
		}
		return MatchWildcard, "*." + base, base, nil
	default:
		return "", "", "", fmt.Errorf("unsupported match_type %q (expected exact or wildcard)", mt)
	}
}

func parseClientCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, fmt.Errorf("empty client CIDR/IP")
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := p.Addr().Unmap()
		bits := p.Bits()
		if p.Addr().Is4In6() && bits >= 96 {
			bits -= 96
		}
		return netip.PrefixFrom(addr, bits).Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
