package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

func TestSaveConfigFileAndApplyAndPersist(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")

	initial := &Config{
		Mode: ModeStrict,
		Network: NetworkConfig{
			GatewayIPv4: "192.168.1.53",
			BindDNSUDP:  "127.0.0.1:0",
			BindHTTP:    "127.0.0.1:0",
			BindHTTPS:   "127.0.0.1:0",
			IPMode:      IPModeIPv4Only,
			UpstreamDNS: "udp://127.0.0.1:5353",
		},
		Clients: []policy.ClientRule{
			{ID: "ps5", Name: "PS5", CIDR: "192.168.1.99", Enabled: true},
		},
		Domains: []policy.DomainRule{
			{ID: "gh", Pattern: "github.com", MatchType: policy.MatchExact, Enabled: true},
		},
	}

	if err := SaveConfigFile(cfgPath, initial); err != nil {
		t.Fatalf("SaveConfigFile initial failed: %v", err)
	}

	gw, err := NewFromFile(cfgPath)
	if err != nil {
		t.Fatalf("NewFromFile failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// 1. 合法热更新 + 持久化：磁盘与内存同时更新
	updated := gw.Config()
	updated.Domains = append(updated.Domains, policy.DomainRule{
		ID: "gh-sub", Pattern: "*.github.com", MatchType: policy.MatchWildcard, Enabled: true,
	})
	if err := gw.ApplyAndPersist(updated); err != nil {
		t.Fatalf("ApplyAndPersist failed: %v", err)
	}

	reloaded, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile after persist failed: %v", err)
	}
	if len(reloaded.Domains) != 2 {
		t.Fatalf("expected 2 persisted domains on disk, got %d", len(reloaded.Domains))
	}

	// 2. 包含需重启字段：拒绝热更新且不改写磁盘原配置
	beforeDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	restartReq := gw.Config()
	restartReq.Network.BindHTTP = "127.0.0.1:18080"
	err = gw.ApplyAndPersist(restartReq)
	var rErr *RestartRequiredError
	if !errors.As(err, &rErr) {
		t.Fatalf("expected RestartRequiredError, got %v", err)
	}
	afterDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeDisk) != string(afterDisk) {
		t.Fatal("disk config must not be modified when ApplyAndPersist rejects restart-required fields")
	}

	// 3. 导出 YAML 必须可重新解析
	exported, err := gw.ExportConfigYAML()
	if err != nil {
		t.Fatalf("ExportConfigYAML failed: %v", err)
	}
	if _, err := ParseConfigBytes(exported); err != nil {
		t.Fatalf("exported YAML failed validation: %v", err)
	}
}

// 验证管理后台 MutateAndPersist 与并发 SIGHUP ReloadFromFile 共用同一把串行锁，绝不出现旧配置覆盖新配置。
func TestSerializedMutateAndReloadNoStaleOverwrite(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")

	initial := &Config{
		Mode: ModeStrict,
		Network: NetworkConfig{
			GatewayIPv4: "192.168.1.53",
			BindDNSUDP:  "127.0.0.1:0",
			BindHTTP:    "127.0.0.1:0",
			BindHTTPS:   "127.0.0.1:0",
			IPMode:      IPModeIPv4Only,
			UpstreamDNS: "udp://127.0.0.1:5353",
		},
		Clients: []policy.ClientRule{
			{ID: "ps5", Name: "PS5", CIDR: "192.168.1.99", Enabled: true},
		},
	}
	if err := SaveConfigFile(cfgPath, initial); err != nil {
		t.Fatal(err)
	}

	gw, err := NewFromFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	const totalAdds = 25
	var wg sync.WaitGroup
	errCh := make(chan error, totalAdds*2)

	// 并发模拟管理后台连续新增 25 条域名规则
	for i := 0; i < totalAdds; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := gw.MutateAndPersist(func(cur *Config) (*Config, error) {
				cur.Domains = append(cur.Domains, policy.DomainRule{
					ID:        fmt.Sprintf("rule-%d", n),
					Pattern:   fmt.Sprintf("svc-%d.example.com", n),
					MatchType: policy.MatchExact,
					Enabled:   true,
				})
				return cur, nil
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}

	// 并发模拟频繁 SIGHUP 触发 ReloadFromFile
	for i := 0; i < totalAdds; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := gw.ReloadFromFile(); err != nil {
				errCh <- err
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent mutate/reload error: %v", err)
	}

	// 内存与磁盘都必须精准保留全部 25 条规则，零覆盖丢失
	if got := len(gw.Config().Domains); got != totalAdds {
		t.Fatalf("memory domains count=%d, want %d (stale reload overwrite detected!)", got, totalAdds)
	}
	diskCfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(diskCfg.Domains); got != totalAdds {
		t.Fatalf("disk domains count=%d, want %d", got, totalAdds)
	}
}
