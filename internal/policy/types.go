package policy

import (
	"net/netip"
	"time"
)

// MatchType 定义域名白名单的匹配方式。
type MatchType string

const (
	// MatchExact 完整域名精确匹配（例如 github.com）。
	MatchExact MatchType = "exact"
	// MatchWildcard 严格子域名通配符匹配（例如 *.github.com，按点号标签边界匹配）。
	MatchWildcard MatchType = "wildcard"
)

// Action 表示策略引擎的最终判定结果。
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

// Reason 表示标准化的放行或拒绝原因码，便于日志检索与测试断言。
type Reason string

const (
	ReasonAllowed                Reason = "allowed"
	ReasonPolicyUninitialized    Reason = "policy_uninitialized"
	ReasonClientEmptyWhitelist   Reason = "client_whitelist_empty"
	ReasonClientNotAllowed       Reason = "client_not_allowed"
	ReasonInvalidClientIP        Reason = "invalid_client_ip"
	ReasonEmptyWhitelist         Reason = "domain_whitelist_empty"
	ReasonDomainNotWhitelisted   Reason = "domain_not_whitelisted"
	ReasonInvalidDomain          Reason = "invalid_domain"
	ReasonMissingSNI             Reason = "missing_sni"
	ReasonMissingHost            Reason = "missing_host"
	ReasonPrivateTargetBlocked   Reason = "private_target_blocked"
	ReasonSelfTargetBlocked      Reason = "self_target_blocked"
	ReasonUpstreamDNSFailed      Reason = "upstream_dns_failed"
	ReasonUpstreamConnectFailed  Reason = "upstream_connect_failed"
	ReasonIPv6Disabled           Reason = "ipv6_disabled"
	ReasonIPv4Disabled           Reason = "ipv4_disabled"
	ReasonQUICSuppressed         Reason = "quic_suppressed"
	ReasonUnsupportedDNSQType    Reason = "unsupported_dns_qtype"
	ReasonClientHelloReadFailed  Reason = "client_hello_read_failed"
)

// DomainRule 表示单条域名白名单规则。
type DomainRule struct {
	ID          string    `yaml:"id,omitempty" json:"id,omitempty"`
	Pattern     string    `yaml:"pattern" json:"pattern"`
	MatchType   MatchType `yaml:"match_type,omitempty" json:"match_type,omitempty"`
	IncludeApex bool      `yaml:"include_apex,omitempty" json:"include_apex,omitempty"`
	Enabled     bool      `yaml:"enabled" json:"enabled"`
	Group       string    `yaml:"group,omitempty" json:"group,omitempty"`
	Note        string    `yaml:"note,omitempty" json:"note,omitempty"`
}

// ClientRule 表示单条客户端来源 IP/CIDR 白名单规则。
type ClientRule struct {
	ID      string `yaml:"id,omitempty" json:"id,omitempty"`
	CIDR    string `yaml:"cidr" json:"cidr"`
	Name    string `yaml:"name,omitempty" json:"name,omitempty"`
	Note    string `yaml:"note,omitempty" json:"note,omitempty"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

// Config 表示策略引擎的可热更新配置输入。
type Config struct {
	Domains     []DomainRule
	Clients     []ClientRule
	GatewayIPv4 string
	GatewayIPv6 string
	SelfIPs     []netip.Addr
}

// Decision 表示一次策略校验的详细输出。
type Decision struct {
	Allowed          bool
	Action           Action
	Reason           Reason
	NormalizedDomain string
	MatchedRuleID    string
	MatchedPattern   string
	MatchedClient    string
}

// Stats 反映当前生效策略快照的摘要信息。
type Stats struct {
	Version              uint64    `json:"version"`
	LoadedAt             time.Time `json:"loaded_at"`
	EnabledExactCount    int       `json:"enabled_exact_count"`
	EnabledWildcardCount int       `json:"enabled_wildcard_count"`
	EnabledClientCount   int       `json:"enabled_client_count"`
}
