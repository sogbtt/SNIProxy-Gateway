package subscription

import (
	"fmt"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

const (
	// DefaultMaxBytes 单个订阅文件的最大下载字节上限（5 MiB）。
	DefaultMaxBytes int64 = 5 * 1024 * 1024
	// DefaultMaxRules 单个订阅源允许的最大有效规则数。
	DefaultMaxRules = 100000
	// DefaultTimeout 单个订阅拉取超时时间。
	DefaultTimeout = 15 * time.Second
	// DefaultInterval 默认自动更新周期。
	DefaultInterval = "24h"
	// ShrinkGuardMinRules 触发大规模规则减少保护的最小旧规则基数。
	ShrinkGuardMinRules = 20
	// ShrinkGuardRatio 新规则数低于旧规则数的此比例时暂停覆盖并等待人工确认。
	ShrinkGuardRatio = 0.5
)

// SourceConfig 定义单条远程黑名单订阅的持久化配置（写入 gateway.yaml）。
type SourceConfig struct {
	ID             string `yaml:"id" json:"id"`
	Name           string `yaml:"name" json:"name"`
	URL            string `yaml:"url" json:"url"`
	Description    string `yaml:"description,omitempty" json:"description,omitempty"`
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	UpdateInterval string `yaml:"update_interval,omitempty" json:"update_interval,omitempty"` // manual / 6h / 12h / 24h / 7d
	UseSOCKS5      bool   `yaml:"use_socks5,omitempty" json:"use_socks5,omitempty"`
}

// ParseIntervalDuration 将订阅更新周期字符串解析为 time.Duration（manual 返回 0）。
func ParseIntervalDuration(raw string) (time.Duration, error) {
	switch raw {
	case "", DefaultInterval:
		return 24 * time.Hour, nil
	case "manual":
		return 0, nil
	case "6h":
		return 6 * time.Hour, nil
	case "12h":
		return 12 * time.Hour, nil
	case "7d":
		return 7 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("invalid update_interval %q (expected manual, 6h, 12h, 24h, or 7d)", raw)
	}
}

// InvalidLine 描述订阅文本中解析失败的单行规则。
type InvalidLine struct {
	Line   int    `json:"line"`
	Raw    string `json:"raw"`
	Reason string `json:"reason"`
}

// ParseResult 描述单次订阅文本解析结果。
type ParseResult struct {
	Rules        []policy.BlacklistRule
	ValidCount   int
	DuplicateCnt int
	InvalidLines []InvalidLine
}

// RuntimeStatus 保存单个订阅源的运行态元数据（持久化到 subscriptions/state.json）。
type RuntimeStatus struct {
	ID                string        `json:"id"`
	Status            string        `json:"status"` // pending_first / active / pending_confirm / error / corrupt / disabled
	Active            bool          `json:"active"` // 是否已有有效规则正在参与拦截
	RuleCount         int           `json:"rule_count"`
	InvalidCount      int           `json:"invalid_count"`
	InvalidSamples    []InvalidLine `json:"invalid_samples,omitempty"`
	LastAttemptAt     time.Time     `json:"last_attempt_at,omitempty"`
	LastSuccessAt     time.Time     `json:"last_success_at,omitempty"`
	NextUpdateAt      time.Time     `json:"next_update_at,omitempty"`
	LastError         string        `json:"last_error,omitempty"`
	CacheCorrupt      bool          `json:"cache_corrupt,omitempty"`
	PendingShrink     bool          `json:"pending_shrink,omitempty"`
	PendingRuleCount  int           `json:"pending_rule_count,omitempty"`
	PendingShrinkMsg  string        `json:"pending_shrink_msg,omitempty"`
	PendingDetectedAt time.Time     `json:"pending_detected_at,omitempty"`
}

// SourceView 合并订阅配置（URL 已脱敏）与运行状态，供管理后台 API 返回。
type SourceView struct {
	SourceConfig
	RuntimeStatus
}
