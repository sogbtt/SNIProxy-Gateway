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

// 回归测试（P0-1 & P0-2）：
// 1. 仅尝试修改需重启字段并被拒绝（模拟用户取消保存）时，RestartRequired 必须保持 false；
// 2. SaveForRestart 真实写盘后 RestartRequired 为 true；
// 3. 后续 MutateAndPersist 修改白名单/热更新配置时，既即时生效又必须保留已保存的待重启配置，绝不覆盖。
func TestSaveForRestartPreservedAcrossMutationsAndCancelState(t *testing.T) {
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
		Logging: LoggingConfig{
			Level:         "info",
			MaxEntries:    5000,
			MaxFileMB:     10,
			RetentionDays: 7,
		},
		Clients: []policy.ClientRule{
			{ID: "ps5", Name: "PS5", CIDR: "192.168.1.99", Enabled: true},
		},
		Domains: []policy.DomainRule{
			{ID: "gh", Pattern: "github.com", MatchType: policy.MatchExact, Enabled: true},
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

	// 1. 仅尝试修改需重启字段被拒绝（未调用 SaveForRestart，相当于用户点击取消）
	_, err = gw.MutateAndPersist(func(cur *Config) (*Config, error) {
		cur.Logging.MaxEntries = 25000
		return cur, nil
	})
	var rErr *RestartRequiredError
	if !errors.As(err, &rErr) {
		t.Fatalf("expected RestartRequiredError, got %v", err)
	}
	stAttempt := gw.StatsSnapshot()
	if stAttempt.RestartRequired || len(stAttempt.PendingRestartFields) != 0 {
		t.Fatalf("canceled/rejected attempt must NOT set RestartRequired=true, got %+v", stAttempt)
	}

	// 2. 实际确认保存待重启配置：max_entries = 25000
	fields, err := gw.SaveForRestart(func(cur *Config) (*Config, error) {
		cur.Logging.MaxEntries = 25000
		return cur, nil
	})
	if err != nil || len(fields) != 1 || fields[0] != "logging.max_entries" {
		t.Fatalf("SaveForRestart failed: fields=%v err=%v", fields, err)
	}
	if gw.Config().Logging.MaxEntries != 5000 {
		t.Fatalf("live runtime config must not fake-apply max_entries, got %d", gw.Config().Logging.MaxEntries)
	}
	if st := gw.StatsSnapshot(); !st.RestartRequired || len(st.PendingRestartFields) != 1 {
		t.Fatalf("expected RestartRequired=true after SaveForRestart, got %+v", st)
	}

	// 3. 连续执行后续热更新（新增域名 + 修改拒答码）-> 必须保留磁盘上的 max_entries=25000
	if _, err := gw.MutateAndPersist(func(cur *Config) (*Config, error) {
		cur.Domains = append(cur.Domains, policy.DomainRule{
			ID: "new1", Pattern: "after-restart-save.example.com", MatchType: policy.MatchExact, Enabled: true,
		})
		cur.DNS.RejectRcode = RejectREFUSED
		return cur, nil
	}); err != nil {
		t.Fatalf("subsequent MutateAndPersist failed: %v", err)
	}

	// 内存中热更新项已即时生效
	if gw.Config().DNS.RejectRcode != RejectREFUSED || len(gw.Config().Domains) != 2 {
		t.Fatalf("hot changes did not take effect in memory")
	}
	// 待重启状态必须保持 true
	if st := gw.StatsSnapshot(); !st.RestartRequired || len(st.PendingRestartFields) != 1 || st.PendingRestartFields[0] != "logging.max_entries" {
		t.Fatalf("subsequent hot mutation must preserve PendingRestartFields, got %+v", st)
	}

	// 磁盘上必须同时保留 max_entries=25000 和新增的热更新域名/拒答码！
	diskCfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if diskCfg.Logging.MaxEntries != 25000 {
		t.Fatalf("pending restart setting max_entries=25000 was overwritten on disk! got %d", diskCfg.Logging.MaxEntries)
	}
	if diskCfg.DNS.RejectRcode != RejectREFUSED || len(diskCfg.Domains) != 2 {
		t.Fatalf("subsequent hot updates missing on disk: rcode=%s domains=%d", diskCfg.DNS.RejectRcode, len(diskCfg.Domains))
	}

	// 4. 再次 SaveForRestart 叠加修改 max_file_mb=50 -> 两个待重启字段与新域名均同时保留
	fields2, err := gw.SaveForRestart(func(cur *Config) (*Config, error) {
		cur.Logging.MaxFileMB = 50
		return cur, nil
	})
	if err != nil || len(fields2) != 2 {
		t.Fatalf("second SaveForRestart expected 2 pending fields, got %v err=%v", fields2, err)
	}
	diskCfg2, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if diskCfg2.Logging.MaxEntries != 25000 || diskCfg2.Logging.MaxFileMB != 50 || len(diskCfg2.Domains) != 2 {
		t.Fatalf("second SaveForRestart lost previous pending or hot fields: %+v", diskCfg2.Logging)
	}
}
