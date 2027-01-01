package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/management"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/mosajjal/sniproxy/v2/internal/subscription"
	sniproxy "github.com/mosajjal/sniproxy/v2/pkg"
	"github.com/rs/zerolog"
)

type countingDialer struct {
	count atomic.Int64
}

func (d *countingDialer) Dial(network, addr string) (net.Conn, error) {
	d.count.Add(1)
	return nil, fmt.Errorf("unexpected outbound dial %s %s", network, addr)
}

func TestV1_NintendoLocalConnectivityCheckStrictBytesAndIsolation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")

	upstream := newMockUpstreamResolver()
	upstream.failAll = true // 模拟上游 DNS 完全离线
	dialer := &countingDialer{}

	// 使用非 192.168.1.53 的自定义网关 IP，确保绝无硬编码
	customGWIP := "10.99.88.77"
	cfg := &gateway.Config{
		Mode: gateway.ModeStrict,
		Network: gateway.NetworkConfig{
			GatewayIPv4: customGWIP,
			BindDNSUDP:  "127.0.0.1:0",
			BindHTTP:    "127.0.0.1:0",
			BindHTTPS:   "127.0.0.1:0",
			IPMode:      gateway.IPModeIPv4Only,
			UpstreamDNS: "udp://127.0.0.1:5353",
		},
		DNS: gateway.DNSConfig{RejectRcode: gateway.RejectNXDOMAIN, AnswerTTL: 60},
		LocalConnectivityCheck: gateway.LocalConnectivityConfig{
			NintendoSwitch: gateway.NintendoSwitchCheckConfig{Enabled: true},
		},
		Clients: []policy.ClientRule{
			{ID: "sw", Name: "Switch", CIDR: "192.168.1.99", Enabled: true},
		},
		Domains: []policy.DomainRule{
			{ID: "gh", Pattern: "github.com", MatchType: policy.MatchExact, Enabled: true},
		},
		// 即使远程或本地黑名单包含 *.nintendo.net，启用的本地检测也只能返回本地固定响应，零外网连接！
		Blacklist: []policy.BlacklistRule{
			{ID: "blk-nin", Pattern: "*.nintendo.net", MatchType: policy.MatchWildcard, Enabled: true},
		},
	}
	if err := gateway.SaveConfigFile(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfigFile failed: %v", err)
	}
	gw, err := gateway.NewFromFile(cfgPath,
		gateway.WithLogger(zerolog.Nop()),
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("NewFromFile failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	swAddr := &net.UDPAddr{IP: net.ParseIP("192.168.1.99"), Port: 53000}
	unauthAddr := &net.UDPAddr{IP: net.ParseIP("192.168.1.88"), Port: 53000}

	// 1. 三个精确域名 A 返回 gateway_ipv4 (10.99.88.77)，AAAA 返回 NOERROR/NODATA
	for _, dom := range gateway.NintendoSwitchCheckDomains {
		ans, rc := gw.HandleDNS(swAddr, dns.Question{Name: dom + ".", Qtype: dns.TypeA, Qclass: dns.ClassINET})
		if rc != dns.RcodeSuccess || len(ans) != 1 || ans[0].(*dns.A).A.String() != customGWIP {
			t.Fatalf("DNS A %s expected %s, got rc=%d ans=%v", dom, customGWIP, rc, ans)
		}
		ans6, rc6 := gw.HandleDNS(swAddr, dns.Question{Name: dom + ".", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET})
		if rc6 != dns.RcodeSuccess || len(ans6) != 0 {
			t.Fatalf("DNS AAAA %s expected NODATA, got rc=%d ans=%v", dom, rc6, ans6)
		}
	}

	// 2. 未授权客户端不能使用本地网络检测 -> REFUSED
	if _, rc := gw.HandleDNS(unauthAddr, dns.Question{Name: "ctest.cdn.nintendo.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rc != dns.RcodeRefused {
		t.Fatalf("unauthorized client expected REFUSED, got %d", rc)
	}

	// 3. 非指定域名 *.nintendo.net 不得触发本地检测 -> 被黑名单拦截
	if _, rc := gw.HandleDNS(swAddr, dns.Question{Name: "other.nintendo.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rc != dns.RcodeNameError {
		t.Fatalf("non-check domain other.nintendo.net must be blocked, got rc=%d", rc)
	}

	// 4. HTTP GET / 严格返回 2 字节 "ok" (0x6f 0x6b)、Content-Length: 2、X-Organization: Nintendo（含 :80 端口）
	httpHandler := sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil)
	for _, host := range []string{"ctest.cdn.nintendo.net", "ctest.cdn.nintendo.net:80", "ctest.p01.ctest.srv.nintendo.net", "ctest-ipv6.p01.ctest.srv.nintendo.net"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Host = host
		req.RemoteAddr = "192.168.1.99:55555"
		rec := httptest.NewRecorder()
		httpHandler(rec, req)
		resp := rec.Result()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Host=%s expected 200, got %d", host, resp.StatusCode)
		}
		if resp.Header.Get("X-Organization") != "Nintendo" {
			t.Fatalf("Host=%s bad X-Organization: %q", host, resp.Header.Get("X-Organization"))
		}
		if resp.Header.Get("Content-Type") != "text/plain" {
			t.Fatalf("Host=%s bad Content-Type: %q", host, resp.Header.Get("Content-Type"))
		}
		if resp.Header.Get("Content-Length") != "2" || len(body) != 2 || !bytes.Equal(body, []byte{0x6f, 0x6b}) {
			t.Fatalf("Host=%s body must be exact 2 bytes 6F 6B, got CL=%q body=%X", host, resp.Header.Get("Content-Length"), body)
		}
		if resp.Header.Get("Content-Encoding") != "" || len(resp.TransferEncoding) != 0 {
			t.Fatalf("Host=%s must not compress or chunk", host)
		}
	}

	// 5. 非 GET、非 /、非 :80 端口、未授权客户端、HTTPS 请求一律拒绝且零拨号
	badReqs := []struct {
		remote string
		method string
		host   string
		path   string
	}{
		{"192.168.1.88:55555", http.MethodGet, "ctest.cdn.nintendo.net", "/"},
		{"192.168.1.99:55555", http.MethodPost, "ctest.cdn.nintendo.net", "/"},
		{"192.168.1.99:55555", http.MethodHead, "ctest.cdn.nintendo.net", "/"},
		{"192.168.1.99:55555", http.MethodGet, "ctest.cdn.nintendo.net", "/other"},
		{"192.168.1.99:55555", http.MethodGet, "ctest.cdn.nintendo.net:8080", "/"},
		{"192.168.1.99:55555", http.MethodGet, "other.nintendo.net", "/"},
	}
	for _, br := range badReqs {
		req := httptest.NewRequest(br.method, "http://"+br.host+br.path, nil)
		req.Host = br.host
		req.RemoteAddr = br.remote
		rec := httptest.NewRecorder()
		httpHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %+v, got %d", br, rec.Code)
		}
	}
	if _, allowed, _, _ := gw.BeginHTTPSConnection(&net.TCPAddr{IP: net.ParseIP("192.168.1.99"), Port: 44321}, "ctest.cdn.nintendo.net"); allowed {
		t.Fatal("HTTPS proxy must reject Nintendo local check domain")
	}

	// 6. 上游 DNS、实际拨号次数必须均为 0，且本地检测域名不进入待授权列表
	if upstream.queries.Load() != 0 {
		t.Fatalf("expected 0 upstream DNS queries, got %d", upstream.queries.Load())
	}
	if dialer.count.Load() != 0 {
		t.Fatalf("expected 0 outbound dials, got %d", dialer.count.Load())
	}
	for _, p := range gw.LogStore().PendingDomains("", "", "") {
		if gateway.IsNintendoCheckDomain(p.Domain) {
			t.Fatalf("local probe domain %s leaked into pending list", p.Domain)
		}
	}

	// 7. 内部一键自检必须通过
	stRes := gw.RunConnectivitySelfTest()
	if !stRes.OK || stRes.BodyHex != "6F 6B" || stRes.DNSActual != customGWIP {
		t.Fatalf("self-test failed: %+v", stRes)
	}

	// 8. 关闭功能后恢复原有策略（此时命中 *.nintendo.net 黑名单）
	offCfg := gw.Config()
	offCfg.LocalConnectivityCheck.NintendoSwitch.Enabled = false
	if err := gw.ApplyAndPersist(offCfg); err != nil {
		t.Fatalf("disable connectivity failed: %v", err)
	}
	if _, rc := gw.HandleDNS(swAddr, dns.Question{Name: "ctest.cdn.nintendo.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rc != dns.RcodeNameError {
		t.Fatalf("expected blacklisted NXDOMAIN after disabling local check, got %d", rc)
	}
}

func TestV1_EndToEndBlacklistSubscriptionPendingAndOldConfigUpgrade(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")
	authPath := filepath.Join(dir, "auth.json")

	// 1. 模拟旧版本（无 blacklist / subscriptions / local_connectivity_check 字段）YAML 无损升级启动
	oldYAML := `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:0"
  bind_http: "127.0.0.1:0"
  bind_https: "127.0.0.1:0"
  ip_mode: "ipv4_only"
  upstream_dns: "udp://127.0.0.1:5353"
dns:
  reject_rcode: "NXDOMAIN"
  answer_ttl: 60
logging:
  level: "error"
  max_entries: 500
  retention_days: 7
management:
  enabled: true
  bind: "127.0.0.1:0"
  auth_file: "` + strings.ReplaceAll(authPath, "\\", "/") + `"
  allowed_cidrs:
    - "127.0.0.1/32"
  session_ttl_hours: 12
clients:
  - id: "ps5"
    name: "PS5"
    cidr: "192.168.1.99"
    enabled: true
domains:
  - id: "gh"
    pattern: "github.com"
    match_type: "exact"
    enabled: true
  - id: "conflict-w"
    pattern: "ads.example.com"
    match_type: "exact"
    enabled: true
`
	if err := os.WriteFile(cfgPath, []byte(oldYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	gw, err := gateway.NewFromFile(cfgPath,
		gateway.WithLogger(zerolog.Nop()),
		gateway.WithSubscriptionTestOptions(true, true),
	)
	if err != nil {
		t.Fatalf("old config upgrade load failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// 默认本地检测必须关闭
	if gw.ConnectivityStatus().Enabled {
		t.Fatal("Nintendo connectivity check must default to false on upgraded config")
	}

	// 启动模拟远程黑名单订阅服务
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# Remote community list\n*.example.com\ntracker.test.org\n"))
	}))
	defer subSrv.Close()

	srv, err := management.NewServer(management.Options{Gateway: gw, Logger: zerolog.Nop()})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	do := func(method, path string, cookie *http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, r)
		req.RemoteAddr = "127.0.0.1:50000"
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

	recSetup := do(http.MethodPost, "/api/v1/auth/setup", nil, "", map[string]string{"password": "AdminV1Password#99"})
	if recSetup.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", recSetup.Code, recSetup.Body.String())
	}
	var ck *http.Cookie
	for _, c := range recSetup.Result().Cookies() {
		ck = c
	}
	var setupData map[string]any
	_ = json.Unmarshal(recSetup.Body.Bytes(), &setupData)
	csrf := setupData["csrf_token"].(string)

	// 2. 添加远程订阅并立即拉取（含 URL 凭据脱敏验证）
	recSub := do(http.MethodPost, "/api/v1/subscriptions", ck, csrf, subscription.SourceConfig{
		ID:             "sub-test",
		Name:           "社区测试订阅",
		URL:            subSrv.URL + "/blk.txt?token=SubSecretTok99",
		Enabled:        true,
		UpdateInterval: "24h",
	})
	if recSub.Code != http.StatusCreated {
		t.Fatalf("add subscription failed: %d %s", recSub.Code, recSub.Body.String())
	}
	if strings.Contains(recSub.Body.String(), "SubSecretTok99") {
		t.Fatal("subscription API response leaked secret token")
	}

	// 3. 订阅生效后，已有白名单 ads.example.com 必须立即被黑名单 *.example.com 拦截且仍保留在白名单（标记冲突）
	ps5 := &net.UDPAddr{IP: net.ParseIP("192.168.1.99"), Port: 53000}
	if _, rc := gw.HandleDNS(ps5, dns.Question{Name: "ads.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rc != dns.RcodeNameError {
		t.Fatalf("expected ads.example.com blocked by subscription *.example.com, got rc=%d", rc)
	}
	recDom := do(http.MethodGet, "/api/v1/domains", ck, "", nil)
	if !strings.Contains(recDom.Body.String(), `"overridden_by_blacklist":true`) {
		t.Fatalf("expected whitelist ads.example.com marked overridden_by_blacklist: %s", recDom.Body.String())
	}

	// 4. 后端强制禁止一键加白黑名单域名（409 Conflict）
	recBlockWL := do(http.MethodPost, "/api/v1/logs/whitelist", ck, csrf, map[string]string{"domain": "ads.example.com"})
	if recBlockWL.Code != http.StatusConflict {
		t.Fatalf("expected 409 refusing quick whitelist of blacklisted domain, got %d %s", recBlockWL.Code, recBlockWL.Body.String())
	}

	// 5. 并发刷新订阅期间不得出现临时放行窗口
	var wg sync.WaitGroup
	var leaked atomic.Int32
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if dec := gw.PolicyEngine().Evaluate(netip.MustParseAddr("192.168.1.99"), "ads.example.com"); dec.Allowed {
					leaked.Add(1)
				}
			}
		}
	}()
	for i := 0; i < 5; i++ {
		_, _ = gw.SubscriptionManager().Refresh(context.Background(), "sub-test", false)
	}
	close(stop)
	wg.Wait()
	if leaked.Load() != 0 {
		t.Fatalf("detected %d temporary allow decisions during subscription refresh!", leaked.Load())
	}

	// 6. 未知域名进入待授权列表，一键加白/拉黑后立即移除
	if _, rc := gw.HandleDNS(ps5, dns.Question{Name: "new-site.test.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rc != dns.RcodeNameError {
		t.Fatalf("expected unknown domain denied, got %d", rc)
	}
	recPend := do(http.MethodGet, "/api/v1/pending", ck, "", nil)
	if !strings.Contains(recPend.Body.String(), "new-site.test.net") {
		t.Fatalf("expected new-site.test.net in pending list: %s", recPend.Body.String())
	}
	recPendWL := do(http.MethodPost, "/api/v1/pending/whitelist", ck, csrf, map[string]string{"domain": "new-site.test.net"})
	if recPendWL.Code != http.StatusCreated {
		t.Fatalf("pending whitelist failed: %d %s", recPendWL.Code, recPendWL.Body.String())
	}
	recPendAfter := do(http.MethodGet, "/api/v1/pending", ck, "", nil)
	if strings.Contains(recPendAfter.Body.String(), "new-site.test.net") {
		t.Fatalf("resolved domain must leave pending list immediately: %s", recPendAfter.Body.String())
	}
	// 确认待授权不出现黑名单域名
	if strings.Contains(recPendAfter.Body.String(), "ads.example.com") {
		t.Fatal("blacklisted domain must never appear in pending list")
	}

	// 7. 删除订阅后，已有白名单 ads.example.com 重新生效且提示 reactivated_whitelist
	recDelSub := do(http.MethodDelete, "/api/v1/subscriptions/sub-test", ck, csrf, nil)
	if recDelSub.Code != http.StatusOK || !strings.Contains(recDelSub.Body.String(), "ads.example.com") {
		t.Fatalf("delete subscription should warn about reactivated whitelist ads.example.com: %d %s", recDelSub.Code, recDelSub.Body.String())
	}
	if _, rc := gw.HandleDNS(ps5, dns.Question{Name: "ads.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); rc != dns.RcodeSuccess {
		t.Fatalf("expected ads.example.com allowed again after removing blacklist subscription, got %d", rc)
	}

	// 8. 确认访问日志分类过滤默认隐藏黑名单，显式筛选 category=blacklisted 可见
	recAllLogs := do(http.MethodGet, "/api/v1/logs?category=all&hide_blacklist=true", ck, "", nil)
	if strings.Contains(recAllLogs.Body.String(), `"reason":"blacklisted"`) {
		t.Fatalf("expected blacklist entries hidden when hide_blacklist=true")
	}
	recBlkLogs := do(http.MethodGet, "/api/v1/logs?category=blacklisted", ck, "", nil)
	if !strings.Contains(recBlkLogs.Body.String(), "ads.example.com") {
		t.Fatalf("expected blacklisted entry visible under category=blacklisted: %s", recBlkLogs.Body.String())
	}

	// 9. 验证配置导出脱敏且保留待重启配置跨热更新不被覆盖
	_, err = gw.SaveForRestart(func(cur *gateway.Config) (*gateway.Config, error) {
		cur.Logging.MaxEntries = 4096
		return cur, nil
	})
	if err != nil {
		t.Fatalf("SaveForRestart failed: %v", err)
	}
	recConnOn := do(http.MethodPut, "/api/v1/connectivity", ck, csrf, map[string]bool{"enabled": true})
	if recConnOn.Code != http.StatusOK {
		t.Fatalf("enable connectivity failed: %d", recConnOn.Code)
	}
	diskCfg, err := gateway.LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("reload disk config failed: %v", err)
	}
	if diskCfg.Logging.MaxEntries != 4096 || !diskCfg.LocalConnectivityCheck.NintendoSwitch.Enabled {
		t.Fatalf("pending restart or connectivity toggle lost on disk: max=%d nin=%v", diskCfg.Logging.MaxEntries, diskCfg.LocalConnectivityCheck.NintendoSwitch.Enabled)
	}

	// 避免 unused imports warning
	_ = logging.DefaultMaxEntries
	_ = time.Second
}
