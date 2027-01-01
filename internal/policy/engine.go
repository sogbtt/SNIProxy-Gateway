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

type compiledWildcardRule struct {
	id          string
	pattern     string
	baseDomain  string
	dotSuffix   string // 形如 ".example.com"，确保严格按标签边界匹配
	includeApex bool
}

type compiledClientRule struct {
	id     string
	name   string
	cidr   string
	prefix netip.Prefix
}

// Snapshot 是不可变的策略快照，通过 atomic.Pointer 实现无锁并发读取与原子热切换。
type Snapshot struct {
	version       uint64
	loadedAt      time.Time
	exactRules    map[string]compiledExactRule
	wildcardRules []compiledWildcardRule
	clientRules   []compiledClientRule
	selfIPs       map[netip.Addr]struct{}
}

// Engine 是 DNS、HTTP、HTTPS 共享的严格白名单策略引擎。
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
	wildcards := make([]compiledWildcardRule, 0)
	seenWildcards := make(map[string]struct{})

	for idx, rule := range cfg.Domains {
		mt, normalizedPattern, baseDomain, err := parseDomainRule(rule)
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
			if _, dup := seenWildcards[normalizedPattern]; dup {
				continue
			}
			seenWildcards[normalizedPattern] = struct{}{}
			wildcards = append(wildcards, compiledWildcardRule{
				id:          ruleID,
				pattern:     normalizedPattern,
				baseDomain:  baseDomain,
				dotSuffix:   "." + baseDomain,
				includeApex: rule.IncludeApex,
			})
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
		version:       version,
		loadedAt:      time.Now().UTC(),
		exactRules:    exact,
		wildcardRules: wildcards,
		clientRules:   clients,
		selfIPs:       selfIPs,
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
// 供上层协调器与配置、上游 DNS 客户端一起打包进单一原子 RuntimeState 后同步生效。
func (e *Engine) CompileNextSnapshot(cfg Config) (*Snapshot, error) {
	nextVer := e.version.Add(1)
	return CompileSnapshot(cfg, nextVer)
}

// StoreSnapshot 将已编译好的不可变快照写入引擎（用于与外部 RuntimeState 保持同一快照指针）。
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
		Version:              s.version,
		LoadedAt:             s.loadedAt,
		EnabledExactCount:    len(s.exactRules),
		EnabledWildcardCount: len(s.wildcardRules),
		EnabledClientCount:   len(s.clientRules),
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

// Evaluate 对来源客户端 IP 与目标域名执行统一的严格白名单判定。
func (e *Engine) Evaluate(srcIP netip.Addr, rawDomain string) Decision {
	return e.snapshot.Load().Evaluate(srcIP, rawDomain)
}

// Evaluate 在当前不可变快照上执行来源客户端与目标域名的统一严格白名单判定。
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

	if len(s.exactRules) == 0 && len(s.wildcardRules) == 0 {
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

	for _, w := range s.wildcardRules {
		if strings.HasSuffix(norm, w.dotSuffix) || (w.includeApex && norm == w.baseDomain) {
			return Decision{
				Allowed:          true,
				Action:           ActionAllow,
				Reason:           ReasonAllowed,
				NormalizedDomain: norm,
				MatchedRuleID:    w.id,
				MatchedPattern:   w.pattern,
				MatchedClient:    clientDec.MatchedClient,
			}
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
	// 仅剥离单个根点，保留连续点以便下方严格校验拒绝。
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("invalid domain length")
	}
	// 禁止 IP 字面量冒充域名
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", fmt.Errorf("IP literal is not a valid domain")
	}
	// 禁止包含端口或其他非法字符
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
	// 顶级域不能全为纯数字（防止类似 127.0.0.1 或非标准数字结尾绕过）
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

// ExtractHostWithoutPort 从 HTTP Host 头中剥离可选端口并返回主机名。
func ExtractHostWithoutPort(rawHost string) (string, error) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", fmt.Errorf("empty host")
	}
	// IPv6 字面量或 host:port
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
		// 多冒号但无中括号（如裸 IPv6）
		return rawHost, nil
	}
	return rawHost, nil
}

func parseDomainRule(rule DomainRule) (MatchType, string, string, error) {
	p := strings.ToLower(strings.TrimSpace(rule.Pattern))
	if p == "" {
		return "", "", "", fmt.Errorf("empty pattern")
	}
	mt := rule.MatchType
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
		// 规范化前缀地址，确保 Unmap 一致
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
