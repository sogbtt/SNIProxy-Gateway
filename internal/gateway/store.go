package gateway

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog"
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
func (g *Gateway) ApplyAndPersist(newCfg *Config) error {
	if newCfg == nil {
		err := fmt.Errorf("cannot apply nil gateway config")
		g.stats.RecordReload(err)
		return err
	}

	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cp := newCfg.Clone()
	cp.normalizeDefaults()
	if err := cp.Validate(); err != nil {
		g.stats.RecordReload(err)
		return err
	}

	if cur := g.state.Load(); cur != nil && cur.Config != nil {
		if restartFields := DetectRestartRequiredChanges(cur.Config, cp); len(restartFields) > 0 {
			err := &RestartRequiredError{Fields: restartFields}
			g.stats.RecordReload(err)
			return err
		}
	}

	nextState, err := g.compileRuntimeState(cp, g.proxyCfg)
	if err != nil {
		g.stats.RecordReload(err)
		return err
	}

	if g.configPath != "" {
		if err := SaveConfigFile(g.configPath, cp); err != nil {
			g.stats.RecordReload(err)
			return err
		}
	}

	prevState := g.state.Swap(nextState)
	g.policyEngine.StoreSnapshot(nextState.Policy)
	zerolog.SetGlobalLevel(nextState.LogLevel)
	if prevState != nil && prevState.HTTPTransport != nil {
		prevState.HTTPTransport.CloseIdleConnections()
	}
	if g.logStore != nil {
		g.logStore.SetRetention(cp.Logging.RetentionDuration())
	}
	g.stats.RecordReload(nil)
	return nil
}

// ExportConfigYAML 导出当前生效配置的 YAML（用于第三阶段备份与审计，不含管理员凭据）。
func (g *Gateway) ExportConfigYAML() ([]byte, error) {
	cur := g.Config()
	if cur == nil {
		return nil, fmt.Errorf("gateway config is not initialized")
	}
	return MarshalConfigYAML(cur)
}
