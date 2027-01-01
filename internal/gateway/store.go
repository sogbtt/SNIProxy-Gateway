package gateway

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// MarshalConfigYAML 将严格模式配置序列化为规范化 YAML 字节流（序列化前强制校验合法性）。
func MarshalConfigYAML(cfg *Config) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("gateway config is nil")
	}
	cp := cfg.Clone()
	cp.normalizeDefaults()
	if err := cp.Validate(); err != nil {
		return nil, fmt.Errorf("refusing to serialize invalid gateway config: %w", err)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cp); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("failed to marshal gateway config YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SaveConfigFile 原子将已校验的配置写入磁盘（同目录临时文件 -> fsync -> rename），
// 任何校验失败或 I/O 异常都不会破坏原有配置文件。
func SaveConfigFile(path string, cfg *Config) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("config file path is empty")
	}
	data, err := MarshalConfigYAML(cfg)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("failed to create config directory %q: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".gateway-config-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp config file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to set temp config permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to fsync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temp config file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to atomically replace config file %q: %w", path, err)
	}
	cleanup = false
	return nil
}

// ApplyAndPersist 先校验并编译新的 RuntimeState（禁止含必须重启字段），
// 若绑定了配置文件路径则先原子落盘，落盘成功后再原子切换内存快照，确保内存与磁盘强一致。
// 与 ReloadFromFile(SIGHUP) 共用同一把 reloadMu 串行锁。
func (g *Gateway) ApplyAndPersist(newCfg *Config) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	return g.applyConfigLocked(newCfg, true)
}

// MutateAndPersist 在 reloadMu 串行锁内读取当前生效配置副本、执行变更回调、校验、原子落盘并切换内存快照。
// 供管理后台增删改规则与热更新设置使用，与 SIGHUP 热加载严格串行，杜绝旧配置覆盖新配置。
func (g *Gateway) MutateAndPersist(mutate func(cur *Config) (*Config, error)) (*Config, error) {
	if mutate == nil {
		return nil, fmt.Errorf("mutate callback is nil")
	}
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	st := g.state.Load()
	if st == nil || st.Config == nil {
		return nil, fmt.Errorf("gateway config is not initialized")
	}
	nextCfg, err := mutate(st.Config.Clone())
	if err != nil {
		return nil, err
	}
	if err := g.applyConfigLocked(nextCfg, true); err != nil {
		return nil, err
	}
	return g.state.Load().Config.Clone(), nil
}

// SaveForRestart 在 reloadMu 串行锁内保存包含必须重启字段的配置至磁盘，不篡改当前运行中内存态，
// 并仅在实际落盘成功后才记录 PendingRestartFields 与 pendingRestartCfg，
// 确保后续 MutateAndPersist 热更新会保留这些待重启字段而不互相覆盖。
func (g *Gateway) SaveForRestart(mutate func(cur *Config) (*Config, error)) ([]string, error) {
	if mutate == nil {
		return nil, fmt.Errorf("mutate callback is nil")
	}
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	st := g.state.Load()
	if st == nil || st.Config == nil {
		return nil, fmt.Errorf("gateway config is not initialized")
	}
	// 若已有已落盘待重启配置，基于该配置叠加修改以保留既有待重启项
	base := st.Config.Clone()
	if g.pendingRestartCfg != nil {
		base = g.pendingRestartCfg.Clone()
		CopyHotReloadableFields(base, st.Config)
	}
	nextCfg, err := mutate(base)
	if err != nil {
		return nil, err
	}
	if nextCfg == nil {
		return nil, fmt.Errorf("mutated config is nil")
	}
	cp := nextCfg.Clone()
	cp.normalizeDefaults()
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	restartFields := DetectRestartRequiredChanges(st.Config, cp)
	if len(restartFields) == 0 {
		// 若需重启字段已改回与当前运行态一致，清除待重启挂起态并直接热更新落盘
		g.pendingRestartCfg = nil
		if err := g.applyConfigLocked(cp, true); err != nil {
			return nil, err
		}
		g.stats.SetPendingRestart(nil)
		return nil, nil
	}
	if g.configPath == "" {
		return restartFields, fmt.Errorf("gateway has no config file path bound for restart persistence")
	}
	if err := SaveConfigFile(g.configPath, cp); err != nil {
		return restartFields, err
	}
	// 实际写盘成功后才记录待重启配置与 PendingRestartFields，当前运行态不假生效
	g.pendingRestartCfg = cp.Clone()
	g.stats.SetPendingRestart(restartFields)
	return restartFields, nil
}

// PendingRestartConfig 返回当前已落盘等待重启生效的配置副本；无待重启配置时返回 nil。
func (g *Gateway) PendingRestartConfig() *Config {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	if g.pendingRestartCfg == nil {
		return nil
	}
	return g.pendingRestartCfg.Clone()
}

// ExportConfigYAML 导出当前生效配置的脱敏 YAML（自动隐藏 SOCKS5 密码与上游 DNS URL 凭据，且不含管理员密码哈希）。
func (g *Gateway) ExportConfigYAML() ([]byte, error) {
	cur := g.Config()
	if cur == nil {
		return nil, fmt.Errorf("gateway config is not initialized")
	}
	// 若存在已落盘待重启配置，导出以待重启配置为基础合并最新热更新字段并脱敏
	if pending := g.PendingRestartConfig(); pending != nil {
		CopyHotReloadableFields(pending, cur)
		cur = pending
	}
	return MarshalConfigYAML(RedactConfig(cur))
}
