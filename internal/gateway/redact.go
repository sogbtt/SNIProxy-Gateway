package gateway

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// RedactedSecret 是配置导出、API 回显、日志和错误提示中统一使用的脱敏占位符。
const RedactedSecret = "REDACTED"

var (
	// 匹配任意协议 URL 中包含 user:pass@host 的凭据段（兜底清洗错误和日志字符串）。
	reURLUserInfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@:]+):([^/\s@]+)@`)
	// 匹配查询参数中的常见敏感键。
	reQuerySecret = regexp.MustCompile(`(?i)([?&](?:[^=&\s]*(?:token|key|secret|pass|pwd|auth|cred|sig|session)[^=&\s]*)=)([^&\s"']+)`)
)

func isSensitiveQueryParam(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{"token", "key", "secret", "pass", "pwd", "auth", "cred", "sig", "session"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// RedactURL 对单条 URL（SOCKS5 代理或上游 DNS）中的密码与敏感 Query 凭据执行脱敏。
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return RedactString(trimmed)
	}
	changed := false
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), RedactedSecret)
			changed = true
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k, vals := range q {
			if isSensitiveQueryParam(k) && len(vals) > 0 {
				for i := range vals {
					vals[i] = RedactedSecret
				}
				q[k] = vals
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	if !changed {
		return trimmed
	}
	return u.String()
}

// RedactString 清洗任意日志或报错字符串中可能出现的 URL 凭据与敏感查询参数。
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := reURLUserInfo.ReplaceAllString(s, "${1}${2}:"+RedactedSecret+"@")
	out = reQuerySecret.ReplaceAllString(out, "${1}"+RedactedSecret)
	return out
}

// RedactConfig 返回脱敏后的配置深拷贝（对 SOCKS5 密码与上游 DNS URL 凭据脱敏）。
func RedactConfig(cfg *Config) *Config {
	if cfg == nil {
		return nil
	}
	cp := cfg.Clone()
	cp.Network.UpstreamSOCKS5 = RedactURL(cp.Network.UpstreamSOCKS5)
	cp.Network.UpstreamDNS = RedactURL(cp.Network.UpstreamDNS)
	for i := range cp.Subscriptions {
		cp.Subscriptions[i].URL = RedactURL(cp.Subscriptions[i].URL)
	}
	return cp
}

// RestoreRedactedSecrets 在恢复脱敏备份或保存脱敏回显表单时，将未改动主机的 REDACTED 占位符
// 还原为 existing 中的原有真实凭据，避免意外清空 SOCKS5 密码或上游 DNS Token；
// 若目标主机/路径已更换却仍残留 REDACTED 占位符，则返回明确错误防止凭据跨主机泄露。
func RestoreRedactedSecrets(incoming, existing *Config) error {
	if incoming == nil {
		return nil
	}
	var existingSOCKS, existingDNS string
	if existing != nil {
		existingSOCKS = existing.Network.UpstreamSOCKS5
		existingDNS = existing.Network.UpstreamDNS
	}

	if restored, err := restoreURLSecrets("network.upstream_socks5", incoming.Network.UpstreamSOCKS5, existingSOCKS); err != nil {
		return err
	} else {
		incoming.Network.UpstreamSOCKS5 = restored
	}

	if restored, err := restoreURLSecrets("network.upstream_dns", incoming.Network.UpstreamDNS, existingDNS); err != nil {
		return err
	} else {
		incoming.Network.UpstreamDNS = restored
	}

	if existing != nil && len(incoming.Subscriptions) > 0 {
		exByID := make(map[string]string, len(existing.Subscriptions))
		for _, s := range existing.Subscriptions {
			exByID[s.ID] = s.URL
		}
		for i := range incoming.Subscriptions {
			if exURL, ok := exByID[incoming.Subscriptions[i].ID]; ok {
				restored, err := restoreURLSecrets("subscriptions["+incoming.Subscriptions[i].ID+"].url", incoming.Subscriptions[i].URL, exURL)
				if err != nil {
					return err
				}
				incoming.Subscriptions[i].URL = restored
			}
		}
	}
	return nil
}

func restoreURLSecrets(fieldName, incomingRaw, existingRaw string) (string, error) {
	incomingTrim := strings.TrimSpace(incomingRaw)
	if incomingTrim == "" {
		return "", nil
	}
	existingTrim := strings.TrimSpace(existingRaw)
	// 若提交值与现有配置的脱敏回显完全一致，直接原样保留原 URL（不改动编码与查询参数顺序）
	if existingTrim != "" && incomingTrim == RedactURL(existingTrim) {
		return existingTrim, nil
	}
	inURL, err := url.Parse(incomingTrim)
	if err != nil {
		return incomingRaw, nil
	}

	var exURL *url.URL
	if existingTrim != "" {
		exURL, _ = url.Parse(existingTrim)
	}

	sameEndpoint := exURL != nil &&
		strings.EqualFold(inURL.Scheme, exURL.Scheme) &&
		strings.EqualFold(inURL.Host, exURL.Host) &&
		inURL.Path == exURL.Path

	changed := false

	// 1. 还原 URL userinfo 密码
	if inURL.User != nil {
		if pass, hasPass := inURL.User.Password(); hasPass && pass == RedactedSecret {
			if !sameEndpoint || exURL.User == nil || exURL.User.Username() != inURL.User.Username() {
				return "", fmt.Errorf("%s contains %s placeholder for a different endpoint/username; please provide the actual credential", fieldName, RedactedSecret)
			}
			exPass, exHasPass := exURL.User.Password()
			if !exHasPass {
				return "", fmt.Errorf("%s contains %s placeholder but no existing credential is stored", fieldName, RedactedSecret)
			}
			inURL.User = url.UserPassword(inURL.User.Username(), exPass)
			changed = true
		}
	}

	// 2. 还原敏感 Query 参数（如 token / key / secret）
	if inURL.RawQuery != "" {
		inQ := inURL.Query()
		var exQ url.Values
		if exURL != nil {
			exQ = exURL.Query()
		}
		for k, vals := range inQ {
			if !isSensitiveQueryParam(k) {
				continue
			}
			for i, v := range vals {
				if v != RedactedSecret {
					continue
				}
				if !sameEndpoint || exQ == nil || len(exQ[k]) <= i {
					return "", fmt.Errorf("%s query parameter %q contains %s placeholder for a different endpoint; please provide the actual value", fieldName, k, RedactedSecret)
				}
				vals[i] = exQ[k][i]
				changed = true
			}
			inQ[k] = vals
		}
		if changed {
			inURL.RawQuery = inQ.Encode()
		}
	}

	if !changed {
		return incomingTrim, nil
	}
	return inURL.String(), nil
}
