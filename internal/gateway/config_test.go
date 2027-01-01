package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadExampleConfig(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "gateway.example.yaml")
	cfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile(%s) failed: %v", cfgPath, err)
	}
	if cfg.Mode != ModeStrict {
		t.Fatalf("expected mode=strict, got %q", cfg.Mode)
	}
	if cfg.Network.GatewayIPv4 != "192.168.1.53" {
		t.Fatalf("unexpected gateway_ipv4: %q", cfg.Network.GatewayIPv4)
	}
	if len(cfg.Clients) == 0 || len(cfg.Domains) == 0 {
		t.Fatalf("expected example clients and domains to be populated")
	}
}

func TestConfigFailClosedValidation(t *testing.T) {
	// 1. 配置文件不存在
	if _, err := LoadConfigFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error when config file is missing")
	}

	// 2. 空文件
	emptyFile := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(emptyFile, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(emptyFile); err == nil {
		t.Fatal("expected error when config file is empty")
	}

	// 3. 严格模式未配置 gateway_ipv4/gateway_ipv6（禁止自动探测公网 IP）
	_, err := ParseConfigBytes([]byte(`
mode: strict
network:
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  ip_mode: "ipv4_only"
  upstream_dns: "udp://127.0.0.1:5353"
`))
	if err == nil {
		t.Fatal("expected error when gateway_ipv4 is omitted in strict mode")
	}

	// 4. 非 strict 模式拒绝启动
	_, err = ParseConfigBytes([]byte(`
mode: open
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "udp://127.0.0.1:5353"
`))
	if err == nil {
		t.Fatal("expected error when mode is not strict")
	}

	// 5. 未知字段严格拒绝（避免拼错安全配置被静默忽略）
	_, err = ParseConfigBytes([]byte(`
mode: strict
unknown_field: true
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "udp://127.0.0.1:5353"
`))
	if err == nil {
		t.Fatal("expected error for unknown YAML fields")
	}
}

func TestConfigStrictSOCKS5Combinations(t *testing.T) {
	invalidCases := []struct {
		name string
		yaml string
	}{
		{
			name: "dns_over_socks5 without upstream_socks5",
			yaml: `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "tcp://1.1.1.1:53"
  upstream_dns_over_socks5: true
`,
		},
		{
			name: "dns_over_socks5 with udp upstream",
			yaml: `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "udp://1.1.1.1:53"
  upstream_socks5: "socks5://127.0.0.1:7890"
  upstream_dns_over_socks5: true
`,
		},
		{
			name: "dns_over_socks5 with quic upstream",
			yaml: `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "quic://dns.adguard.com:8853"
  upstream_socks5: "socks5://127.0.0.1:7890"
  upstream_dns_over_socks5: true
`,
		},
		{
			name: "socks5 missing port",
			yaml: `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "tcp://1.1.1.1:53"
  upstream_socks5: "socks5://127.0.0.1"
`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfigBytes([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}

	// 合法组合：SOCKS5 + tcp/https 上游 DNS
	validYAML := `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_https: "127.0.0.1:443"
  upstream_dns: "tcp://1.1.1.1:53"
  upstream_socks5: "socks5://127.0.0.1:7890"
  upstream_dns_over_socks5: true
`
	if _, err := ParseConfigBytes([]byte(validYAML)); err != nil {
		t.Fatalf("expected valid SOCKS5 + tcp DNS combination, got error: %v", err)
	}
}

func TestDetectRestartRequiredChanges(t *testing.T) {
	base, err := ParseConfigBytes([]byte(`
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:53"
  bind_http: "127.0.0.1:80"
  bind_https: "127.0.0.1:443"
  upstream_dns: "udp://127.0.0.1:5353"
logging:
  max_entries: 5000
`))
	if err != nil {
		t.Fatal(err)
	}

	// 仅修改热更新字段 -> 不应触发重启要求
	hotNext := base.Clone()
	hotNext.Network.UpstreamDNS = "tcp://1.1.1.1:53"
	hotNext.Network.IPMode = IPModeIPv4Preferred
	hotNext.DNS.RejectRcode = RejectREFUSED
	if fields := DetectRestartRequiredChanges(base, hotNext); len(fields) != 0 {
		t.Fatalf("hot-reloadable changes should not require restart, got %v", fields)
	}

	// 修改监听地址与日志上限 -> 必须准确识别为需重启字段
	restartNext := base.Clone()
	restartNext.Network.BindHTTP = "127.0.0.1:8080"
	restartNext.Network.OutboundInterface = "eth1"
	restartNext.Logging.MaxEntries = 20000
	fields := DetectRestartRequiredChanges(base, restartNext)
	if len(fields) != 3 {
		t.Fatalf("expected 3 restart-required fields, got %v", fields)
	}
}
