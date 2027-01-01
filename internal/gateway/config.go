package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/mosajjal/sniproxy/v2/internal/subscription"
	"github.com/rs/zerolog"
	"gopkg.in/yaml.v3"
)

// ParseLogLevel 解析并校验严格网关支持的日志等级（debug / info / warn / error）。
func ParseLogLevel(raw string) (zerolog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return zerolog.DebugLevel, nil
	case "info", "":
		return zerolog.InfoLevel, nil
	case "warn", "warning":
		return zerolog.WarnLevel, nil
	case "error":
		return zerolog.ErrorLevel, nil
	default:
		return zerolog.InfoLevel, fmt.Errorf("invalid logging.level %q (expected debug, info, warn, or error)", raw)
	}
}

// RestartRequiredError 表示热更新包含必须重启服务才能生效的字段。
// 严格模式绝不允许出现“配置对外显示已生效，底层仍沿用旧监听/旧资源”的假热更新状态。
type RestartRequiredError struct {
	Fields []string
}

func (e *RestartRequiredError) Error() string {
	return fmt.Sprintf("hot reload rejected: fields require gateway restart to take effect: %s", strings.Join(e.Fields, ", "))
}

const (
	ModeStrict = "strict"

	RejectNXDOMAIN = "NXDOMAIN"
	RejectREFUSED  = "REFUSED"

	IPModeIPv4Only      = "ipv4_only"
	IPModeIPv4Preferred = "ipv4_preferred"
	IPModeIPv6Preferred = "ipv6_preferred"
	IPModeIPv6Only      = "ipv6_only"
	IPModeAny           = "any"
)

// Config 定义 SNIProxy-Gateway 严格隔离网关的统一持久化配置。
// 新增字段（blacklist / subscriptions / local_connectivity_check）均为可选且提供合理默认值，
// 100% 兼容旧版本 gateway.yaml 配置文件。
type Config struct {
	Mode                   string                      `yaml:"mode" json:"mode"`
	Network                NetworkConfig               `yaml:"network" json:"network"`
	DNS                    DNSConfig                   `yaml:"dns" json:"dns"`
	Logging                LoggingConfig               `yaml:"logging" json:"logging"`
	Management             ManagementConfig            `yaml:"management,omitempty" json:"management,omitempty"`
	LocalConnectivityCheck LocalConnectivityConfig     `yaml:"local_connectivity_check,omitempty" json:"local_connectivity_check,omitempty"`
	Clients                []policy.ClientRule         `yaml:"clients" json:"clients"`
	Domains                []policy.DomainRule         `yaml:"domains" json:"domains"`
	Blacklist              []policy.BlacklistRule      `yaml:"blacklist,omitempty" json:"blacklist,omitempty"`
	Subscriptions          []subscription.SourceConfig `yaml:"subscriptions,omitempty" json:"subscriptions,omitempty"`
}

// ManagementConfig 定义内置中文 Web 管理后台的独立监听、认证与受信任来源控制。
// 注意：allowed_cidrs 完全独立于代理客户端 clients 白名单，避免受限设备（如 PS5）访问管理后台。
type ManagementConfig struct {
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	Bind            string   `yaml:"bind,omitempty" json:"bind,omitempty"`
	AuthFile        string   `yaml:"auth_file,omitempty" json:"auth_file,omitempty"`
	AllowedCIDRs    []string `yaml:"allowed_cidrs,omitempty" json:"allowed_cidrs,omitempty"`
	SessionTTLHours int      `yaml:"session_ttl_hours,omitempty" json:"session_ttl_hours,omitempty"`
}

// NetworkConfig 定义网络监听、局域网网关地址、出站接口、IP 版本及独立上游配置。
type NetworkConfig struct {
	GatewayIPv4           string   `yaml:"gateway_ipv4" json:"gateway_ipv4"`
	GatewayIPv6           string   `yaml:"gateway_ipv6,omitempty" json:"gateway_ipv6,omitempty"`
	BindDNSUDP            string   `yaml:"bind_dns_udp" json:"bind_dns_udp"`
	BindDNSTCP            string   `yaml:"bind_dns_tcp,omitempty" json:"bind_dns_tcp,omitempty"`
	BindHTTP              string   `yaml:"bind_http" json:"bind_http"`
	BindHTTPAdditional    []string `yaml:"bind_http_additional,omitempty" json:"bind_http_additional,omitempty"`
	BindHTTPS             string   `yaml:"bind_https" json:"bind_https"`
	BindHTTPSAdditional   []string `yaml:"bind_https_additional,omitempty" json:"bind_https_additional,omitempty"`
	OutboundInterface     string   `yaml:"outbound_interface,omitempty" json:"outbound_interface,omitempty"`
	IPMode                string   `yaml:"ip_mode" json:"ip_mode"`
	UpstreamDNS           string   `yaml:"upstream_dns" json:"upstream_dns"`
	UpstreamSOCKS5        string   `yaml:"upstream_socks5,omitempty" json:"upstream_socks5,omitempty"`
	UpstreamDNSOverSOCKS5 bool     `yaml:"upstream_dns_over_socks5,omitempty" json:"upstream_dns_over_socks5,omitempty"`
	BindPrometheus        string   `yaml:"bind_prometheus,omitempty" json:"bind_prometheus,omitempty"`
	BindPprof             string   `yaml:"bind_pprof,omitempty" json:"bind_pprof,omitempty"`
}

// DNSConfig 定义严格模式下的 DNS 应答与协议控制行为。
type DNSConfig struct {
	RejectRcode     string `yaml:"reject_rcode" json:"reject_rcode"`
	AnswerTTL       uint32 `yaml:"answer_ttl" json:"answer_ttl"`
	SuppressQUICDNS *bool  `yaml:"suppress_quic_dns,omitempty" json:"suppress_quic_dns,omitempty"`
}

// LoggingConfig 定义日志级别与访问审计日志容量上限。
type LoggingConfig struct {
	Level         string `yaml:"level,omitempty" json:"level,omitempty"`
	MaxEntries    int    `yaml:"max_entries,omitempty" json:"max_entries,omitempty"`
	RetentionDays int    `yaml:"retention_days,omitempty" json:"retention_days,omitempty"`
	AccessLogFile string `yaml:"access_log_file,omitempty" json:"access_log_file,omitempty"`
	MaxFileMB     int    `yaml:"max_file_mb,omitempty" json:"max_file_mb,omitempty"`
}

// ShouldSuppressQUICDNS 返回是否默认抑制 HTTPS/SVCB DNS 记录，默认开启以防止 QUIC/ECH 绕过。
func (d DNSConfig) ShouldSuppressQUICDNS() bool {
	if d.SuppressQUICDNS == nil {
		return true
	}
	return *d.SuppressQUICDNS
}

// EffectiveTTL 返回生效的 DNS 应答 TTL（默认 60 秒）。
func (d DNSConfig) EffectiveTTL() uint32 {
	if d.AnswerTTL == 0 {
		return 60
	}
	return d.AnswerTTL
}

// RetentionDuration 返回访问日志保留时长。
func (l LoggingConfig) RetentionDuration() time.Duration {
	if l.RetentionDays <= 0 {
		return 0
	}
	return time.Duration(l.RetentionDays) * 24 * time.Hour
}

// LoadConfigFile 从 YAML 文件读取并严格校验网关配置。
// 遵循 Fail-Closed：文件缺失、YAML 语法错误或字段非法均直接返回错误。
func LoadConfigFile(path string) (*Config, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("gateway config path is empty")
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304 - 配置文件路径来自管理员显式配置
	if err != nil {
		return nil, fmt.Errorf("failed to read gateway config %q: %w", path, err)
	}
	return ParseConfigBytes(data)
}

// ParseConfigBytes 解析并严格校验 YAML 字节内容。
func ParseConfigBytes(data []byte) (*Config, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("gateway config is empty")
	}
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse gateway config YAML: %w", err)
	}
	cfg.normalizeDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) normalizeDefaults() {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	c.Network.IPMode = strings.ToLower(strings.TrimSpace(c.Network.IPMode))
	if c.Network.IPMode == "" {
		c.Network.IPMode = IPModeIPv4Only
	}
	c.DNS.RejectRcode = strings.ToUpper(strings.TrimSpace(c.DNS.RejectRcode))
	if c.DNS.RejectRcode == "" {
		c.DNS.RejectRcode = RejectNXDOMAIN
	}
	if c.DNS.AnswerTTL == 0 {
		c.DNS.AnswerTTL = 60
	}
	if c.DNS.SuppressQUICDNS == nil {
		v := true
		c.DNS.SuppressQUICDNS = &v
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	} else {
		c.Logging.Level = strings.ToLower(strings.TrimSpace(c.Logging.Level))
	}
	if c.Logging.MaxEntries <= 0 {
		c.Logging.MaxEntries = 10000
	}
	if c.Logging.MaxFileMB <= 0 {
		c.Logging.MaxFileMB = 10
	}
	if c.Management.Enabled {
		c.Management.Bind = strings.TrimSpace(c.Management.Bind)
		if c.Management.Bind == "" {
			if strings.TrimSpace(c.Network.GatewayIPv4) != "" {
				c.Management.Bind = net.JoinHostPort(strings.TrimSpace(c.Network.GatewayIPv4), "8088")
			} else {
				c.Management.Bind = "192.168.1.53:8088"
			}
		}
		if c.Management.SessionTTLHours <= 0 {
			c.Management.SessionTTLHours = 12
		}
	}
}

// Validate 对严格模式配置做完整校验，确保不会以开放或非法状态启动。
func (c *Config) Validate() error {
	if c.Mode != ModeStrict {
		return fmt.Errorf("invalid gateway mode %q: strict gateway requires mode: %q", c.Mode, ModeStrict)
	}

	switch c.Network.IPMode {
	case IPModeIPv4Only, IPModeIPv4Preferred, IPModeIPv6Preferred, IPModeIPv6Only, IPModeAny:
	default:
		return fmt.Errorf("invalid network.ip_mode %q", c.Network.IPMode)
	}

	if c.Network.BindDNSUDP == "" && c.Network.BindDNSTCP == "" {
		return errors.New("at least one of network.bind_dns_udp or network.bind_dns_tcp is required")
	}
	if c.Network.BindHTTP == "" && c.Network.BindHTTPS == "" {
		return errors.New("at least one of network.bind_http or network.bind_https is required")
	}
	for name, bind := range map[string]string{
		"network.bind_dns_udp":    c.Network.BindDNSUDP,
		"network.bind_dns_tcp":    c.Network.BindDNSTCP,
		"network.bind_http":       c.Network.BindHTTP,
		"network.bind_https":      c.Network.BindHTTPS,
		"network.bind_prometheus": c.Network.BindPrometheus,
		"network.bind_pprof":      c.Network.BindPprof,
	} {
		if bind == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(bind); err != nil {
			return fmt.Errorf("invalid %s %q: %w", name, bind, err)
		}
	}

	// 严格模式禁止自动探测公网 IP，必须显式提供本网关的局域网 IP。
	var hasV4, hasV6 bool
	if c.Network.GatewayIPv4 != "" {
		ip, err := netip.ParseAddr(strings.TrimSpace(c.Network.GatewayIPv4))
		if err != nil || !ip.Is4() {
			return fmt.Errorf("invalid network.gateway_ipv4 %q", c.Network.GatewayIPv4)
		}
		hasV4 = true
	}
	if c.Network.GatewayIPv6 != "" {
		ip, err := netip.ParseAddr(strings.TrimSpace(c.Network.GatewayIPv6))
		if err != nil || !ip.Is6() || ip.Is4In6() {
			return fmt.Errorf("invalid network.gateway_ipv6 %q", c.Network.GatewayIPv6)
		}
		hasV6 = true
	}
	if !hasV4 && !hasV6 {
		return errors.New("strict gateway requires explicit network.gateway_ipv4 or network.gateway_ipv6 (public IP auto-detection is forbidden)")
	}
	if c.Network.IPMode == IPModeIPv4Only && !hasV4 {
		return errors.New("network.ip_mode=ipv4_only requires network.gateway_ipv4")
	}
	if c.Network.IPMode == IPModeIPv6Only && !hasV6 {
		return errors.New("network.ip_mode=ipv6_only requires network.gateway_ipv6")
	}

	if strings.TrimSpace(c.Network.UpstreamDNS) == "" {
		return errors.New("network.upstream_dns is required")
	}
	parsedDNS, err := url.Parse(c.Network.UpstreamDNS)
	if err != nil || parsedDNS.Host == "" {
		return fmt.Errorf("invalid network.upstream_dns %q", RedactURL(c.Network.UpstreamDNS))
	}
	switch parsedDNS.Scheme {
	case "udp", "udp6", "tcp", "tcp6", "tls", "tls6", "tcp-tls", "tcp-tls6", "https", "quic":
	default:
		return fmt.Errorf("unsupported network.upstream_dns scheme %q", parsedDNS.Scheme)
	}

	if c.Network.UpstreamSOCKS5 != "" {
		u, err := url.Parse(c.Network.UpstreamSOCKS5)
		if err != nil || u.Scheme != "socks5" || u.Host == "" {
			return fmt.Errorf("invalid network.upstream_socks5 %q (expected socks5://host:port)", RedactURL(c.Network.UpstreamSOCKS5))
		}
		host, portStr, err := net.SplitHostPort(u.Host)
		if err != nil || strings.TrimSpace(host) == "" {
			return fmt.Errorf("invalid network.upstream_socks5 %q: explicit host:port is required", RedactURL(c.Network.UpstreamSOCKS5))
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid network.upstream_socks5 port %q", portStr)
		}
	}

	// 严格校验上游 DNS 经 SOCKS5 代理的组合，禁止静默降级为直连。
	if c.Network.UpstreamDNSOverSOCKS5 {
		if strings.TrimSpace(c.Network.UpstreamSOCKS5) == "" {
			return errors.New("network.upstream_dns_over_socks5=true requires network.upstream_socks5 to be configured (direct fallback is forbidden)")
		}
		switch parsedDNS.Scheme {
		case "tcp", "tcp6", "tls", "tls6", "tcp-tls", "tcp-tls6", "https":
		case "udp", "udp6", "quic":
			return fmt.Errorf("network.upstream_dns scheme %q is not supported when network.upstream_dns_over_socks5=true (use tcp/tcp6/tls/tcp-tls/https to avoid silent direct fallback or UDP associate failure)", parsedDNS.Scheme)
		default:
			return fmt.Errorf("unsupported network.upstream_dns scheme %q over SOCKS5", parsedDNS.Scheme)
		}
	}

	switch c.DNS.RejectRcode {
	case RejectNXDOMAIN, RejectREFUSED:
	default:
		return fmt.Errorf("invalid dns.reject_rcode %q (expected NXDOMAIN or REFUSED)", c.DNS.RejectRcode)
	}

	if _, err := ParseLogLevel(c.Logging.Level); err != nil {
		return err
	}

	// 严格校验管理后台配置：启用时必须明确限定受信任管理来源 IP/CIDR（Fail-Closed，绝不默认开放给全部来源）。
	if c.Management.Enabled {
		if _, _, err := net.SplitHostPort(c.Management.Bind); err != nil {
			return fmt.Errorf("invalid management.bind %q: %w", c.Management.Bind, err)
		}
		if len(c.Management.AllowedCIDRs) == 0 {
			return errors.New("management.enabled=true requires at least one management.allowed_cidrs entry (fail-closed)")
		}
		for i, raw := range c.Management.AllowedCIDRs {
			if _, err := ParseManagementCIDR(raw); err != nil {
				return fmt.Errorf("invalid management.allowed_cidrs[%d] %q: %w", i, raw, err)
			}
		}
		if c.Management.SessionTTLHours < 1 || c.Management.SessionTTLHours > 720 {
			return fmt.Errorf("management.session_ttl_hours must be between 1 and 720, got %d", c.Management.SessionTTLHours)
		}
	}

	// 校验订阅配置基本合法性
	seenSubIDs := make(map[string]struct{}, len(c.Subscriptions))
	for i, s := range c.Subscriptions {
		if strings.TrimSpace(s.ID) == "" {
			return fmt.Errorf("subscriptions[%d].id is required", i)
		}
		if _, dup := seenSubIDs[s.ID]; dup {
			return fmt.Errorf("duplicate subscription id %q", s.ID)
		}
		seenSubIDs[s.ID] = struct{}{}
		if strings.TrimSpace(s.Name) == "" {
			return fmt.Errorf("subscriptions[%d].name is required", i)
		}
		if strings.TrimSpace(s.URL) == "" {
			return fmt.Errorf("subscriptions[%d].url is required", i)
		}
		if _, err := subscription.ParseIntervalDuration(s.UpdateInterval); err != nil {
			return fmt.Errorf("subscriptions[%d]: %w", i, err)
		}
	}

	// 校验所有策略规则语法（空白名单本身合法，将在运行期按 Fail-Closed 拒绝全部请求）。
	if _, err := policy.CompileSnapshot(c.ToPolicyConfig(nil), 0); err != nil {
		return fmt.Errorf("invalid policy rules: %w", err)
	}

	return nil
}

// ToPolicyConfig 将网关配置转换为策略引擎配置。
func (c *Config) ToPolicyConfig(selfIPs []netip.Addr) policy.Config {
	return policy.Config{
		Domains:     c.Domains,
		Blacklist:   c.Blacklist,
		Clients:     c.Clients,
		GatewayIPv4: c.Network.GatewayIPv4,
		GatewayIPv6: c.Network.GatewayIPv6,
		SelfIPs:     selfIPs,
	}
}

// ToPreferredVersion 将网关 ip_mode 映射为原版 sniproxy PreferredVersion 值。
func (c *Config) ToPreferredVersion() string {
	switch c.Network.IPMode {
	case IPModeIPv4Only:
		return "ipv4only"
	case IPModeIPv6Only:
		return "ipv6only"
	case IPModeIPv4Preferred:
		return "ipv4"
	case IPModeIPv6Preferred:
		return "ipv6"
	default:
		return "any"
	}
}

// DetectRestartRequiredChanges 对比当前运行配置与目标配置，返回所有必须重启服务才能生效的变更字段。
//
// 字段分类约定：
//   - 支持原子热更新（Hot-Reloadable）：
//     domains, clients, network.gateway_ipv4, network.gateway_ipv6, network.ip_mode,
//     network.upstream_dns, network.upstream_socks5, network.upstream_dns_over_socks5,
//     dns.reject_rcode, dns.answer_ttl, dns.suppress_quic_dns,
//     logging.level, logging.retention_days
//   - 必须重启生效（Restart-Required，热更新时严格拒绝并保留旧快照）：
//     network.bind_dns_udp, network.bind_dns_tcp,
//     network.bind_http, network.bind_http_additional,
//     network.bind_https, network.bind_https_additional,
//     network.outbound_interface, network.bind_prometheus, network.bind_pprof,
//     logging.access_log_file, logging.max_entries, logging.max_file_mb
func DetectRestartRequiredChanges(current, next *Config) []string {
	if current == nil || next == nil {
		return nil
	}
	var changed []string
	checkStr := func(name, a, b string) {
		if strings.TrimSpace(a) != strings.TrimSpace(b) {
			changed = append(changed, name)
		}
	}
	checkInt := func(name string, a, b int) {
		if a != b {
			changed = append(changed, name)
		}
	}

	checkStr("network.bind_dns_udp", current.Network.BindDNSUDP, next.Network.BindDNSUDP)
	checkStr("network.bind_dns_tcp", current.Network.BindDNSTCP, next.Network.BindDNSTCP)
	checkStr("network.bind_http", current.Network.BindHTTP, next.Network.BindHTTP)
	if !slices.Equal(current.Network.BindHTTPAdditional, next.Network.BindHTTPAdditional) {
		changed = append(changed, "network.bind_http_additional")
	}
	checkStr("network.bind_https", current.Network.BindHTTPS, next.Network.BindHTTPS)
	if !slices.Equal(current.Network.BindHTTPSAdditional, next.Network.BindHTTPSAdditional) {
		changed = append(changed, "network.bind_https_additional")
	}
	checkStr("network.outbound_interface", current.Network.OutboundInterface, next.Network.OutboundInterface)
	checkStr("network.bind_prometheus", current.Network.BindPrometheus, next.Network.BindPrometheus)
	checkStr("network.bind_pprof", current.Network.BindPprof, next.Network.BindPprof)
	checkStr("logging.access_log_file", current.Logging.AccessLogFile, next.Logging.AccessLogFile)
	checkInt("logging.max_entries", current.Logging.MaxEntries, next.Logging.MaxEntries)
	checkInt("logging.max_file_mb", current.Logging.MaxFileMB, next.Logging.MaxFileMB)
	if current.Management.Enabled != next.Management.Enabled {
		changed = append(changed, "management.enabled")
	}
	checkStr("management.bind", current.Management.Bind, next.Management.Bind)
	checkStr("management.auth_file", current.Management.AuthFile, next.Management.AuthFile)
	return changed
}

// ParseManagementCIDR 解析管理接口受信任设备来源 IP 或 CIDR（自动 Unmap）。
func ParseManagementCIDR(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, errors.New("empty CIDR/IP")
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

// CopyHotReloadableFields 将 src 中所有支持热更新的字段同步复制到 dst，
// 保持 dst 中必须重启才能生效的字段（监听地址、网卡、日志路径/上限、管理监听/认证路径）原样不变。
// 用于在存在已保存待重启配置时，确保后续白名单/客户端/热设置持久化不会覆盖待重启修改。
func CopyHotReloadableFields(dst, src *Config) {
	if dst == nil || src == nil {
		return
	}
	dst.Domains = append([]policy.DomainRule(nil), src.Domains...)
	dst.Blacklist = append([]policy.BlacklistRule(nil), src.Blacklist...)
	dst.Subscriptions = append([]subscription.SourceConfig(nil), src.Subscriptions...)
	dst.LocalConnectivityCheck = src.LocalConnectivityCheck
	dst.Clients = append([]policy.ClientRule(nil), src.Clients...)
	dst.Network.GatewayIPv4 = src.Network.GatewayIPv4
	dst.Network.GatewayIPv6 = src.Network.GatewayIPv6
	dst.Network.IPMode = src.Network.IPMode
	dst.Network.UpstreamDNS = src.Network.UpstreamDNS
	dst.Network.UpstreamSOCKS5 = src.Network.UpstreamSOCKS5
	dst.Network.UpstreamDNSOverSOCKS5 = src.Network.UpstreamDNSOverSOCKS5
	dst.DNS = src.DNS
	if src.DNS.SuppressQUICDNS != nil {
		v := *src.DNS.SuppressQUICDNS
		dst.DNS.SuppressQUICDNS = &v
	}
	dst.Logging.Level = src.Logging.Level
	dst.Logging.RetentionDays = src.Logging.RetentionDays
	dst.Management.AllowedCIDRs = append([]string(nil), src.Management.AllowedCIDRs...)
	dst.Management.SessionTTLHours = src.Management.SessionTTLHours
}

// Clone 深拷贝配置对象，避免外部切片修改影响运行态。
func (c *Config) Clone() *Config {
	cp := *c
	cp.Network.BindHTTPAdditional = append([]string(nil), c.Network.BindHTTPAdditional...)
	cp.Network.BindHTTPSAdditional = append([]string(nil), c.Network.BindHTTPSAdditional...)
	cp.Management.AllowedCIDRs = append([]string(nil), c.Management.AllowedCIDRs...)
	cp.Clients = append([]policy.ClientRule(nil), c.Clients...)
	cp.Domains = append([]policy.DomainRule(nil), c.Domains...)
	cp.Blacklist = append([]policy.BlacklistRule(nil), c.Blacklist...)
	cp.Subscriptions = append([]subscription.SourceConfig(nil), c.Subscriptions...)
	if c.DNS.SuppressQUICDNS != nil {
		v := *c.DNS.SuppressQUICDNS
		cp.DNS.SuppressQUICDNS = &v
	}
	return &cp
}
