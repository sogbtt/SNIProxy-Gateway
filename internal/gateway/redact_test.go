package gateway

import (
	"errors"
	"strings"
	"testing"
)

func TestRedactURLAndString(t *testing.T) {
	socks := "socks5://proxyuser:S3cr3tPass!@172.28.0.1:7890"
	gotSocks := RedactURL(socks)
	if strings.Contains(gotSocks, "S3cr3tPass!") {
		t.Fatalf("SOCKS5 password leaked: %s", gotSocks)
	}
	if gotSocks != "socks5://proxyuser:REDACTED@172.28.0.1:7890" {
		t.Fatalf("unexpected redacted SOCKS5 URL: %s", gotSocks)
	}

	doh := "https://dnsuser:DnsPass99@dns.example.com/dns-query?token=TopSecretTok&key=ApiKey88&mode=fast"
	gotDoH := RedactURL(doh)
	for _, secret := range []string{"DnsPass99", "TopSecretTok", "ApiKey88"} {
		if strings.Contains(gotDoH, secret) {
			t.Fatalf("upstream DNS secret %q leaked: %s", secret, gotDoH)
		}
	}
	if !strings.Contains(gotDoH, "mode=fast") || !strings.Contains(gotDoH, "REDACTED") {
		t.Fatalf("unexpected redacted DoH URL: %s", gotDoH)
	}

	// 错误字符串与日志清洗
	rawErr := `Post "https://u:HiddenPwd@dns.example.com/dns-query?auth_token=Tok777": dial tcp 1.2.3.4:443: i/o timeout`
	cleaned := RedactString(rawErr)
	if strings.Contains(cleaned, "HiddenPwd") || strings.Contains(cleaned, "Tok777") {
		t.Fatalf("RedactString leaked secret: %s", cleaned)
	}
	if !strings.Contains(cleaned, "REDACTED") {
		t.Fatalf("expected REDACTED marker in cleaned error: %s", cleaned)
	}
}

func TestRestoreRedactedSecretsPreservesCredentials(t *testing.T) {
	existing := &Config{
		Mode: ModeStrict,
		Network: NetworkConfig{
			GatewayIPv4:    "192.168.1.53",
			BindDNSUDP:     "127.0.0.1:0",
			BindHTTPS:      "127.0.0.1:0",
			UpstreamSOCKS5: "socks5://admin:RealSocksPass@172.28.0.1:7890",
			UpstreamDNS:    "https://u1:RealDnsPass@dns.example.com/dns-query?token=RealDnsToken",
		},
	}

	// 1. 导出脱敏配置 -> 确认不含明文凭据
	redacted := RedactConfig(existing)
	if strings.Contains(redacted.Network.UpstreamSOCKS5, "RealSocksPass") ||
		strings.Contains(redacted.Network.UpstreamDNS, "RealDnsPass") ||
		strings.Contains(redacted.Network.UpstreamDNS, "RealDnsToken") {
		t.Fatalf("RedactConfig leaked secrets: %+v", redacted.Network)
	}

	// 2. 使用脱敏配置恢复 -> 必须完整还原原有真实凭据，绝不清空或保存 REDACTED
	incoming := redacted.Clone()
	if err := RestoreRedactedSecrets(incoming, existing); err != nil {
		t.Fatalf("RestoreRedactedSecrets failed: %v", err)
	}
	if incoming.Network.UpstreamSOCKS5 != existing.Network.UpstreamSOCKS5 {
		t.Fatalf("SOCKS5 credential not preserved: got %q, want %q", incoming.Network.UpstreamSOCKS5, existing.Network.UpstreamSOCKS5)
	}
	if !strings.Contains(incoming.Network.UpstreamDNS, "RealDnsPass") || !strings.Contains(incoming.Network.UpstreamDNS, "RealDnsToken") {
		t.Fatalf("UpstreamDNS credentials not preserved: %q", incoming.Network.UpstreamDNS)
	}

	// 3. 更换为全新代理主机但仍保留 REDACTED 占位符 -> 必须报错拒绝（防止把旧密码带给新主机）
	switchedHost := redacted.Clone()
	switchedHost.Network.UpstreamSOCKS5 = "socks5://admin:REDACTED@172.28.0.99:7890"
	if err := RestoreRedactedSecrets(switchedHost, existing); err == nil {
		t.Fatal("expected error when REDACTED placeholder is used with a different SOCKS5 host")
	}

	// 4. 校验错误提示与 LastReloadError 不泄露明文密码
	badCfg := existing.Clone()
	badCfg.Network.UpstreamSOCKS5 = "socks5://admin:LeakCheckSecret@172.28.0.1" // 缺端口触发校验失败
	err := badCfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for SOCKS5 missing port")
	}
	if strings.Contains(err.Error(), "LeakCheckSecret") {
		t.Fatalf("validation error leaked SOCKS5 password: %v", err)
	}

	st := NewStats()
	st.RecordReload(errors.New("dial failed for socks5://admin:ReloadSecret@172.28.0.1:7890"))
	snap := st.Snapshot(1, 0, 0)
	if strings.Contains(snap.LastReloadError, "ReloadSecret") {
		t.Fatalf("Stats.LastReloadError leaked secret: %s", snap.LastReloadError)
	}
}
