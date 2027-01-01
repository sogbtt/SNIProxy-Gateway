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
