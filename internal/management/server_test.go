package management

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/rs/zerolog"
)

func setupTestManagement(t *testing.T) (*gateway.Gateway, *Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")
	authPath := filepath.Join(dir, "auth.json")

	cfg := &gateway.Config{
		Mode: gateway.ModeStrict,
		Network: gateway.NetworkConfig{
			GatewayIPv4: "192.168.1.53",
			BindDNSUDP:  "127.0.0.1:0",
			BindHTTP:    "127.0.0.1:0",
			BindHTTPS:   "127.0.0.1:0",
			IPMode:      gateway.IPModeIPv4Only,
			UpstreamDNS: "udp://127.0.0.1:5353",
		},
		DNS: gateway.DNSConfig{
			RejectRcode: gateway.RejectNXDOMAIN,
			AnswerTTL:   60,
		},
		Logging: gateway.LoggingConfig{
			Level:         "error",
			MaxEntries:    500,
			RetentionDays: 7,
		},
		Management: gateway.ManagementConfig{
			Enabled:         true,
			Bind:            "127.0.0.1:0",
			AuthFile:        authPath,
			AllowedCIDRs:    []string{"127.0.0.1/32", "192.168.1.10/32"},
			SessionTTLHours: 12,
		},
		Clients: []policy.ClientRule{
			{ID: "ps5", Name: "客厅 PS5", CIDR: "192.168.1.99", Enabled: true, Note: "受限设备"},
		},
		Domains: []policy.DomainRule{
			{ID: "gh", Pattern: "github.com", MatchType: policy.MatchExact, Enabled: true, Group: "GitHub"},
		},
	}
	if err := gateway.SaveConfigFile(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfigFile failed: %v", err)
	}
	gw, err := gateway.NewFromFile(cfgPath, gateway.WithLogger(zerolog.Nop()))
	if err != nil {
		t.Fatalf("NewFromFile failed: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	srv, err := NewServer(Options{
		Gateway: gw,
		BuildInfo: BuildInfo{
			Version: "v0.1.0-test",
			Commit:  "testsha",
		},
		Logger: zerolog.Nop(),
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	return gw, srv, cfgPath
}

func doReq(t *testing.T, h http.Handler, method, path, remoteAddr string, cookie *http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = remoteAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func extractCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	return nil
}

func TestManagement_TrustedAdminIsolationAuthCSRFAndRateLimit(t *testing.T) {
	_, srv, _ := setupTestManagement(t)
	h := srv.Handler()

	// 1. 代理白名单设备 PS5 (192.168.1.99) 不在 management.allowed_cidrs 中 -> 必须返回 403
	recPS5 := doReq(t, h, http.MethodGet, "/api/v1/auth/status", "192.168.1.99:55555", nil, "", nil)
	if recPS5.Code != http.StatusForbidden {
		t.Fatalf("PS5 must not access management API, expected 403 got %d", recPS5.Code)
	}
	recPS5Page := doReq(t, h, http.MethodGet, "/", "192.168.1.99:55555", nil, "", nil)
	if recPS5Page.Code != http.StatusForbidden {
		t.Fatalf("PS5 must not access management HTML, expected 403 got %d", recPS5Page.Code)
	}

	// 2. 受信任管理设备 (192.168.1.10) 未初始化前访问业务 API 返回 401
	recUnauth := doReq(t, h, http.MethodGet, "/api/v1/overview", "192.168.1.10:50000", nil, "", nil)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before setup, got %d", recUnauth.Code)
	}

	// 3. 首次初始化：弱密码拒绝，强密码通过并签发 HttpOnly Cookie + CSRF Token
	recWeak := doReq(t, h, http.MethodPost, "/api/v1/auth/setup", "192.168.1.10:50000", nil, "", map[string]string{"password": "short"})
	if recWeak.Code != http.StatusBadRequest {
		t.Fatalf("weak password expected 400, got %d", recWeak.Code)
	}
	recSetup := doReq(t, h, http.MethodPost, "/api/v1/auth/setup", "192.168.1.10:50000", nil, "", map[string]string{"password": "AdminPass#2027"})
	if recSetup.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", recSetup.Code, recSetup.Body.String())
	}
	cookie := extractCookie(recSetup)
	if cookie == nil || !cookie.HttpOnly {
		t.Fatalf("expected HttpOnly session cookie")
	}
	var setupBody map[string]any
	_ = json.Unmarshal(recSetup.Body.Bytes(), &setupBody)
	csrf, _ := setupBody["csrf_token"].(string)
	if csrf == "" {
		t.Fatal("expected csrf_token on setup")
	}

	// 4. CSRF 防护：写请求不带 X-CSRF-Token 必须被 403 拦截
	recNoCSRF := doReq(t, h, http.MethodPost, "/api/v1/domains", "192.168.1.10:50000", cookie, "", map[string]any{
		"pattern": "example.com", "match_type": "exact", "enabled": true,
	})
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF token must return 403, got %d", recNoCSRF.Code)
	}

	// 5. 修改密码：旧会话吊销，新会话生效
	recPwd := doReq(t, h, http.MethodPut, "/api/v1/auth/password", "192.168.1.10:50000", cookie, csrf, map[string]string{
		"old_password": "AdminPass#2027",
		"new_password": "NewStrong#2027",
	})
	if recPwd.Code != http.StatusOK {
		t.Fatalf("change password failed: %d %s", recPwd.Code, recPwd.Body.String())
	}
	recOldSess := doReq(t, h, http.MethodGet, "/api/v1/overview", "192.168.1.10:50000", cookie, "", nil)
	if recOldSess.Code != http.StatusUnauthorized {
		t.Fatalf("old session must be revoked after password change, got %d", recOldSess.Code)
	}

	// 6. 登录限流：另一受信任 IP (127.0.0.1) 连续错误密码 8 次触发 429
	for i := 0; i < 7; i++ {
		recFail := doReq(t, h, http.MethodPost, "/api/v1/auth/login", "127.0.0.1:41000", nil, "", map[string]string{"password": "wrong-password"})
		if recFail.Code != http.StatusUnauthorized {
			t.Fatalf("attempt #%d expected 401, got %d", i+1, recFail.Code)
		}
	}
	recLock := doReq(t, h, http.MethodPost, "/api/v1/auth/login", "127.0.0.1:41000", nil, "", map[string]string{"password": "wrong-password"})
	if recLock.Code != http.StatusTooManyRequests {
		t.Fatalf("8th failed attempt expected 429 rate limit, got %d", recLock.Code)
	}
}

func TestManagement_DomainsLogsQuickWhitelistClientsSettingsAndBackup(t *testing.T) {
	gw, srv, cfgPath := setupTestManagement(t)
	h := srv.Handler()
	admin := "127.0.0.1:50001"

	// 初始化并获取会话
	recSetup := doReq(t, h, http.MethodPost, "/api/v1/auth/setup", admin, nil, "", map[string]string{"password": "SecretAdmin#99"})
	if recSetup.Code != http.StatusOK {
		t.Fatalf("setup failed: %d", recSetup.Code)
	}
	cookie := extractCookie(recSetup)
	var setupData map[string]any
	_ = json.Unmarshal(recSetup.Body.Bytes(), &setupData)
	csrf := setupData["csrf_token"].(string)

	// 1. 制造真实 PS5 流量（1 次放行 github.com，3 次拦截 play.sony.com）
	ps5Addr := &net.UDPAddr{IP: net.ParseIP("192.168.1.99"), Port: 53000}
	if _, rcode := gw.HandleDNS(ps5Addr, dns.Question{Name: "github.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rcode != dns.RcodeSuccess {
		t.Fatalf("expected github.com allowed, got rcode=%d", rcode)
	}
	for i := 0; i < 3; i++ {
		if _, rcode := gw.HandleDNS(ps5Addr, dns.Question{Name: "play.sony.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rcode != dns.RcodeNameError {
			t.Fatalf("expected play.sony.com NXDOMAIN, got rcode=%d", rcode)
		}
	}

	// 2. 验证运行概览真实数据
	recOv := doReq(t, h, http.MethodGet, "/api/v1/overview", admin, cookie, "", nil)
	if recOv.Code != http.StatusOK {
		t.Fatalf("overview failed: %d", recOv.Code)
	}
	if !strings.Contains(recOv.Body.String(), "play.sony.com") {
		t.Fatalf("overview should contain recent denied domain play.sony.com")
	}

	// 3. 验证访问日志：仅看拦截 + 同域名合并统计
	recAgg := doReq(t, h, http.MethodGet, "/api/v1/logs?only_denied=true&aggregate=true", admin, cookie, "", nil)
	if recAgg.Code != http.StatusOK {
		t.Fatalf("logs aggregate failed: %d", recAgg.Code)
	}
	var aggResp struct {
		Aggregated bool                       `json:"aggregated"`
		Items      []decoratedAggregatedEntry `json:"items"`
	}
	_ = json.Unmarshal(recAgg.Body.Bytes(), &aggResp)
	if !aggResp.Aggregated || len(aggResp.Items) != 1 || aggResp.Items[0].TotalCount != 3 || !aggResp.Items[0].CanQuickWhitelist {
		t.Fatalf("unexpected aggregated denied logs: %+v", aggResp)
	}

	// 4. 日志一键精确加白 play.sony.com（绝不扩大为通配符）
	recQuick := doReq(t, h, http.MethodPost, "/api/v1/logs/whitelist", admin, cookie, csrf, map[string]string{
		"domain": "play.sony.com",
	})
	if recQuick.Code != http.StatusCreated {
		t.Fatalf("quick whitelist failed: %d %s", recQuick.Code, recQuick.Body.String())
	}
	if _, rcode := gw.HandleDNS(ps5Addr, dns.Question{Name: "play.sony.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rcode != dns.RcodeSuccess {
		t.Fatalf("play.sony.com should be allowed immediately after quick whitelist, got %d", rcode)
	}
	if _, rcode := gw.HandleDNS(ps5Addr, dns.Question{Name: "sub.play.sony.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rcode != dns.RcodeNameError {
		t.Fatalf("subdomain sub.play.sony.com must remain denied (exact match must not expand scope), got %d", rcode)
	}

	// 5. 域名批量导入与删除
	recImport := doReq(t, h, http.MethodPost, "/api/v1/domains/import", admin, cookie, csrf, map[string]any{
		"text":  "*.githubassets.com\n# comment\nreleases.example.org,exact,下载,测试备注",
		"group": "默认",
	})
	if recImport.Code != http.StatusOK {
		t.Fatalf("domain import failed: %d %s", recImport.Code, recImport.Body.String())
	}

	// 验证客户端统计（PS5 应包含 5 条请求记录）
	recCli := doReq(t, h, http.MethodGet, "/api/v1/clients", admin, cookie, "", nil)
	if recCli.Code != http.StatusOK {
		t.Fatalf("clients GET failed: %d", recCli.Code)
	}
	var cliResp struct {
		Items []clientRuleView `json:"items"`
	}
	_ = json.Unmarshal(recCli.Body.Bytes(), &cliResp)
	if len(cliResp.Items) != 1 || cliResp.Items[0].TotalRequests < 5 || cliResp.Items[0].LastSeen == nil {
		t.Fatalf("expected real client activity stats for PS5, got %+v", cliResp.Items)
	}

	// 6. 系统设置：修改需重启字段 max_entries -> 首次返回 409，确认后写入磁盘并标记 restart_required
	cur := gw.Config()
	payload := settingsUpdatePayload{
		UpstreamDNS:       cur.Network.UpstreamDNS,
		IPMode:            cur.Network.IPMode,
		GatewayIPv4:       cur.Network.GatewayIPv4,
		RejectRcode:       gateway.RejectREFUSED,
		AnswerTTL:         120,
		SuppressQUICDNS:   true,
		LogLevel:          "info",
		RetentionDays:     14,
		MaxEntries:        2000, // 需重启字段
		MaxFileMB:         cur.Logging.MaxFileMB,
		ManagementBind:    cur.Management.Bind,
		ManagementAllowed: cur.Management.AllowedCIDRs,
		SessionTTLHours:   12,
	}
	rec409 := doReq(t, h, http.MethodPut, "/api/v1/settings", admin, cookie, csrf, payload)
	if rec409.Code != http.StatusConflict {
		t.Fatalf("changing restart-required field without confirm expected 409, got %d %s", rec409.Code, rec409.Body.String())
	}
	// 尚未确认落盘前，RestartRequired 必须保持 false（模拟取消保存）
	if gw.StatsSnapshot().RestartRequired {
		t.Fatal("RestartRequired must stay false when user has not confirmed SaveForRestart")
	}
	payload.ConfirmRestartSave = true
	recSaveRestart := doReq(t, h, http.MethodPut, "/api/v1/settings", admin, cookie, csrf, payload)
	if recSaveRestart.Code != http.StatusOK {
		t.Fatalf("confirm restart save failed: %d %s", recSaveRestart.Code, recSaveRestart.Body.String())
	}
	if !gw.StatsSnapshot().RestartRequired {
		t.Fatal("expected RestartRequired=true after saving restart-required setting")
	}

	// 连续操作验证：保存待重启配置后再通过管理后台新增白名单，不得覆盖已保存的 max_entries=2000
	recAddAfter := doReq(t, h, http.MethodPost, "/api/v1/domains", admin, cookie, csrf, map[string]any{
		"pattern": "keep-pending.example.org", "match_type": "exact", "enabled": true,
	})
	if recAddAfter.Code != http.StatusCreated {
		t.Fatalf("add domain after SaveForRestart failed: %d %s", recAddAfter.Code, recAddAfter.Body.String())
	}

	// 7. 备份导出：绝不包含密码原文或 scrypt 凭据，且可重新加载验证持久化
	recExport := doReq(t, h, http.MethodGet, "/api/v1/backup/export", admin, cookie, "", nil)
	if recExport.Code != http.StatusOK {
		t.Fatalf("backup export failed: %d", recExport.Code)
	}
	exportedYAML := recExport.Body.String()
	for _, secret := range []string{"SecretAdmin#99", "scrypt", "hash:"} {
		if strings.Contains(exportedYAML, secret) {
			t.Fatalf("exported config leaked sensitive credential marker %q", secret)
		}
	}

	// 模拟重启重新加载磁盘配置，确认一键加白与设置已持久化
	diskCfg, err := gateway.LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("reloading persisted config failed: %v", err)
	}
	if diskCfg.Logging.MaxEntries != 2000 {
		t.Fatalf("expected persisted max_entries=2000 on disk, got %d", diskCfg.Logging.MaxEntries)
	}
	foundQuick := false
	for _, d := range diskCfg.Domains {
		if d.Pattern == "play.sony.com" && d.MatchType == policy.MatchExact && d.Enabled {
			foundQuick = true
		}
	}
	if !foundQuick {
		t.Fatal("expected quick-whitelisted domain play.sony.com persisted on disk")
	}

	// 8. 清空访问日志
	recClear := doReq(t, h, http.MethodDelete, "/api/v1/logs", admin, cookie, csrf, nil)
	if recClear.Code != http.StatusOK || gw.LogStore().Count() != 0 {
		t.Fatalf("clear logs failed: code=%d count=%d", recClear.Code, gw.LogStore().Count())
	}
}

func TestManagement_CredentialRedactionAndRestorePreservation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")
	authPath := filepath.Join(dir, "auth.json")

	realSOCKS := "socks5://proxyuser:SocksPass!2027@172.28.0.1:7890"
	realDNS := "https://dnsuser:DnsPass!2027@dns.example.com/dns-query?mode=fast&token=DnsTok9988"

	cfg := &gateway.Config{
		Mode: gateway.ModeStrict,
		Network: gateway.NetworkConfig{
			GatewayIPv4:           "192.168.1.53",
			BindDNSUDP:            "127.0.0.1:0",
			BindHTTP:              "127.0.0.1:0",
			BindHTTPS:             "127.0.0.1:0",
			IPMode:                gateway.IPModeIPv4Only,
			UpstreamDNS:           realDNS,
			UpstreamSOCKS5:        realSOCKS,
			UpstreamDNSOverSOCKS5: true,
		},
		DNS: gateway.DNSConfig{
			RejectRcode: gateway.RejectNXDOMAIN,
			AnswerTTL:   60,
		},
		Logging: gateway.LoggingConfig{
			Level:         "error",
			MaxEntries:    500,
			RetentionDays: 7,
		},
		Management: gateway.ManagementConfig{
			Enabled:         true,
			Bind:            "127.0.0.1:0",
			AuthFile:        authPath,
			AllowedCIDRs:    []string{"127.0.0.1/32"},
			SessionTTLHours: 12,
		},
		Clients: []policy.ClientRule{
			{ID: "ps5", Name: "客厅 PS5", CIDR: "192.168.1.99", Enabled: true},
		},
		Domains: []policy.DomainRule{
			{ID: "gh", Pattern: "github.com", MatchType: policy.MatchExact, Enabled: true},
		},
	}
	if err := gateway.SaveConfigFile(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfigFile failed: %v", err)
	}
	gw, err := gateway.NewFromFile(cfgPath, gateway.WithLogger(zerolog.Nop()))
	if err != nil {
		t.Fatalf("NewFromFile failed: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	srv, err := NewServer(Options{
		Gateway: gw,
		Logger:  zerolog.Nop(),
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	h := srv.Handler()
	admin := "127.0.0.1:50002"

	recSetup := doReq(t, h, http.MethodPost, "/api/v1/auth/setup", admin, nil, "", map[string]string{"password": "AdminSecret#2027"})
	if recSetup.Code != http.StatusOK {
		t.Fatalf("setup failed: %d", recSetup.Code)
	}
	cookie := extractCookie(recSetup)
	var setupData map[string]any
	_ = json.Unmarshal(recSetup.Body.Bytes(), &setupData)
	csrf := setupData["csrf_token"].(string)

	// 制造一条含 URL 凭据的拒绝日志详情，验证日志接口不泄露明文
	gw.RecordHTTPSPreAuthDeny(
		&net.TCPAddr{IP: net.ParseIP("192.168.1.99"), Port: 44321},
		string(policy.ReasonUpstreamConnectFailed),
		"dial failed via socks5://proxyuser:SocksPass!2027@172.28.0.1:7890 and https://dnsuser:DnsPass!2027@dns.example.com/dns-query?token=DnsTok9988",
	)

	secrets := []string{"SocksPass!2027", "DnsPass!2027", "DnsTok9988"}

	// 1. 导出 YAML、系统设置、运行概览、访问日志均不得泄露明文凭据
	endpoints := []string{
		"/api/v1/backup/export",
		"/api/v1/settings",
		"/api/v1/overview",
		"/api/v1/logs",
	}
	var exportedYAML string
	var settingsResp struct {
		Network gateway.NetworkConfig `json:"network"`
	}
	for _, ep := range endpoints {
		rec := doReq(t, h, http.MethodGet, ep, admin, cookie, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, sec := range secrets {
			if strings.Contains(body, sec) {
				t.Fatalf("GET %s leaked secret %q: %s", ep, sec, body)
			}
		}
		if !strings.Contains(body, gateway.RedactedSecret) {
			t.Fatalf("GET %s expected REDACTED placeholder in response: %s", ep, body)
		}
		if ep == "/api/v1/backup/export" {
			exportedYAML = body
		}
		if ep == "/api/v1/settings" {
			_ = json.Unmarshal(rec.Body.Bytes(), &settingsResp)
		}
	}

	// 2. 触发错误提示时（无效 SOCKS5 缺少端口）不得泄露提交的明文密码
	badPayload := settingsUpdatePayload{
		UpstreamDNS:           settingsResp.Network.UpstreamDNS,
		UpstreamSOCKS5:        "socks5://badu:ErrLeakPass!99@172.28.0.1",
		UpstreamDNSOverSOCKS5: true,
		IPMode:                gateway.IPModeIPv4Only,
		GatewayIPv4:           "192.168.1.53",
		RejectRcode:           gateway.RejectNXDOMAIN,
		AnswerTTL:             60,
		SuppressQUICDNS:       true,
		LogLevel:              "error",
		RetentionDays:         7,
		MaxEntries:            500,
		MaxFileMB:             10,
		ManagementBind:        "127.0.0.1:0",
		ManagementAllowed:     []string{"127.0.0.1/32"},
		SessionTTLHours:       12,
	}
	recErr := doReq(t, h, http.MethodPut, "/api/v1/settings", admin, cookie, csrf, badPayload)
	if recErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid SOCKS5 URL, got %d", recErr.Code)
	}
	if strings.Contains(recErr.Body.String(), "ErrLeakPass!99") {
		t.Fatalf("error response leaked submitted SOCKS5 password: %s", recErr.Body.String())
	}

	// 3. 使用脱敏后的设置回显保存其他字段（修改 answer_ttl=120）-> 原有真实凭据必须完整保留
	savePayload := badPayload
	savePayload.UpstreamSOCKS5 = settingsResp.Network.UpstreamSOCKS5
	savePayload.AnswerTTL = 120
	recSave := doReq(t, h, http.MethodPut, "/api/v1/settings", admin, cookie, csrf, savePayload)
	if recSave.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/settings with redacted echo failed: %d %s", recSave.Code, recSave.Body.String())
	}
	if got := gw.Config().Network.UpstreamSOCKS5; got != realSOCKS {
		t.Fatalf("SOCKS5 secret wiped after settings update: got %q, want %q", got, realSOCKS)
	}
	if got := gw.Config().Network.UpstreamDNS; !strings.Contains(got, "DnsPass!2027") || !strings.Contains(got, "DnsTok9988") {
		t.Fatalf("UpstreamDNS secrets wiped after settings update: got %q", got)
	}

	// 4. 使用前面导出的脱敏 YAML 备份执行恢复 -> 不得清空或覆写原有真实凭据
	recRestore := doReq(t, h, http.MethodPost, "/api/v1/backup/restore", admin, cookie, csrf, map[string]any{
		"yaml": exportedYAML,
	})
	if recRestore.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/backup/restore failed: %d %s", recRestore.Code, recRestore.Body.String())
	}
	if got := gw.Config().Network.UpstreamSOCKS5; got != realSOCKS {
		t.Fatalf("SOCKS5 secret lost after redacted backup restore: got %q, want %q", got, realSOCKS)
	}
	if got := gw.Config().Network.UpstreamDNS; !strings.Contains(got, "DnsPass!2027") || !strings.Contains(got, "DnsTok9988") {
		t.Fatalf("UpstreamDNS secrets lost after redacted backup restore: got %q", got)
	}
	diskCfg, err := gateway.LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile after restore failed: %v", err)
	}
	if diskCfg.Network.UpstreamSOCKS5 != realSOCKS || !strings.Contains(diskCfg.Network.UpstreamDNS, "DnsTok9988") {
		t.Fatalf("disk config lost credentials after redacted restore: %+v", diskCfg.Network)
	}
}
