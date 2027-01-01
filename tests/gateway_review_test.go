package tests

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	sniproxy "github.com/mosajjal/sniproxy/v2/pkg"
	"github.com/rs/zerolog"
)

// 1. 合法 TLS ClientHello 但缺少 SNI 扩展：必须拒绝、上游查询为 0、拨号为 0、精准记为策略拒绝。
func TestReview_TLSClientHelloWithoutSNI(t *testing.T) {
	upstream := newMockUpstreamResolver()
	upstream.SetA("github.com", "140.82.121.4")
	dialer := newMappedLocalDialer()

	gw, err := gateway.New(baseStrictConfig(),
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()

	conn, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	// ServerName 为空时，crypto/tls 发送标准合法的 TLS ClientHello，但不包含 SNI (0x0000) 扩展。
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("valid TLS ClientHello without SNI must be rejected")
	}
	_ = tlsConn.Close()

	// 等待服务端 defer 释放连接计数
	waitForActiveZero(t, gw)

	if q := upstream.QueryCount(); q != 0 {
		t.Fatalf("missing SNI must trigger 0 upstream DNS queries, got %d", q)
	}
	if d := dialer.DialCount(); d != 0 {
		t.Fatalf("missing SNI must trigger 0 upstream dials, got %d", d)
	}

	st := gw.StatsSnapshot()
	if st.HTTPSRequests != 1 || st.HTTPSPolicyDenied != 1 || st.HTTPSPolicyAllowed != 0 || st.HTTPSAllowed != 0 || st.HTTPSUpstreamFailed != 0 {
		t.Fatalf("unexpected HTTPS metrics for missing SNI: %+v", st)
	}
	logs := gw.LogStore().Query(logging.Filter{Protocol: "https", Reason: policy.ReasonMissingSNI})
	if len(logs) != 1 {
		t.Fatalf("expected 1 missing_sni log entry, got %d", len(logs))
	}
}

// 2. 未授权客户端访问已授权 HTTPS 域名：必须拒绝、上游查询为 0、拨号为 0、精准记为策略拒绝。
func TestReview_UnauthorizedClientHTTPSAllowedDomain(t *testing.T) {
	upstream := newMockUpstreamResolver()
	upstream.SetA("github.com", "140.82.121.4")
	dialer := newMappedLocalDialer()

	cfg := baseStrictConfig()
	// 仅授权 192.168.1.99，不包含本机 127.0.0.1
	cfg.Clients = []policy.ClientRule{
		{ID: "ps5-only", Name: "PS5", CIDR: "192.168.1.99", Enabled: true},
	}

	gw, err := gateway.New(cfg,
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()

	conn, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         "github.com",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("unauthorized client accessing whitelisted HTTPS domain must be rejected")
	}
	_ = tlsConn.Close()

	waitForActiveZero(t, gw)

	if q := upstream.QueryCount(); q != 0 {
		t.Fatalf("unauthorized HTTPS client must trigger 0 upstream DNS queries, got %d", q)
	}
	if d := dialer.DialCount(); d != 0 {
		t.Fatalf("unauthorized HTTPS client must trigger 0 upstream dials, got %d", d)
	}

	st := gw.StatsSnapshot()
	if st.HTTPSRequests != 1 || st.HTTPSPolicyDenied != 1 || st.HTTPSPolicyAllowed != 0 {
		t.Fatalf("unexpected HTTPS stats for unauthorized client: %+v", st)
	}
	logs := gw.LogStore().Query(logging.Filter{Protocol: "https", Reason: policy.ReasonClientNotAllowed})
	if len(logs) != 1 || logs[0].Domain != "github.com" {
		t.Fatalf("expected 1 client_not_allowed log entry for github.com, got %+v", logs)
	}
}

// 3. 实际自动跟随 302 跳转至允许目标与拒绝目标，验证第二跳放行/阻断及上游查询/拨号为 0。
func TestReview_HTTPFollow302ToAllowedAndBlockedTargets(t *testing.T) {
	allowedContent := "release-artifact-ok"
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(allowedContent))
	}))
	defer cdnSrv.Close()

	evilHits := atomic.Int64{}
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("should-never-reach"))
	}))
	defer evilSrv.Close()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-allow":
			http.Redirect(w, r, "http://objects.githubusercontent.com/artifact.bin", http.StatusFound)
		case "/redirect-deny":
			http.Redirect(w, r, "http://evil.example.org/payload.bin", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	upstream := newMockUpstreamResolver()
	upstream.SetA("github.com", "140.82.121.4")
	upstream.SetA("objects.githubusercontent.com", "185.199.108.133")
	upstream.SetA("evil.example.org", "93.184.216.34")

	dialer := newMappedLocalDialer()
	dialer.Map("140.82.121.4", strings.TrimPrefix(ghSrv.URL, "http://"))
	dialer.Map("185.199.108.133", strings.TrimPrefix(cdnSrv.URL, "http://"))
	dialer.Map("93.184.216.34", strings.TrimPrefix(evilSrv.URL, "http://"))

	gw, err := gateway.New(baseStrictConfig(),
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()

	// 默认自动跟随 302 重定向的 HTTP 客户端（不拦截跳转）
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
	}

	// 场景 A：302 跳转至白名单目标 -> 自动跟随并成功获取最终内容
	respOK, err := client.Get("http://github.com/redirect-allow")
	if err != nil {
		t.Fatalf("follow 302 to allowed target failed: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || string(bodyOK) != allowedContent {
		t.Fatalf("expected 200 %q after following 302, got status=%d body=%q", allowedContent, respOK.StatusCode, string(bodyOK))
	}

	// 场景 B：302 跳转至非白名单目标 -> 第一跳 302 放行，第二跳必须返回 403 且绝不查询/拨号非白名单
	queriesBeforeDeniedRedirect := upstream.QueryCount()
	dialsBeforeDeniedRedirect := dialer.DialCount()

	respDenied, err := client.Get("http://github.com/redirect-deny")
	if err != nil {
		t.Fatalf("follow 302 to denied target transport error: %v", err)
	}
	_ = respDenied.Body.Close()
	if respDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected second hop to evil.example.org to be rejected with 403, got %d", respDenied.StatusCode)
	}
	// 第一跳 github.com 最多 1 次查询 + 1 次拨号；第二跳 evil.example.org 必须 0 次查询 + 0 次拨号
	if deltaQ := upstream.QueryCount() - queriesBeforeDeniedRedirect; deltaQ != 1 {
		t.Fatalf("expected exactly 1 upstream query (first hop only), got %d", deltaQ)
	}
	if deltaD := dialer.DialCount() - dialsBeforeDeniedRedirect; deltaD != 1 {
		t.Fatalf("expected exactly 1 dial (first hop only), got %d", deltaD)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("non-whitelisted redirect target must never be reached, got %d hits", evilHits.Load())
	}

	// 总共 4 个 HTTP 请求（场景 A 2 跳放行 + 场景 B 1 跳放行 1 跳策略拒绝）
	st := gw.StatsSnapshot()
	if st.HTTPRequests != 4 || st.HTTPAllowed != 3 || st.HTTPPolicyDenied != 1 || st.HTTPUpstreamFailed != 0 {
		t.Fatalf("unexpected HTTP stats after 302 redirect tests: %+v", st)
	}
}

// 4. 两个真实独立本地 UDP 上游 DNS 并发切换，同时存在允许和拒绝请求，验证无竞态、真实切换、拒绝请求 0 泄漏。
func TestReview_DualIndependentUpstreamDNSConcurrentSwitch(t *testing.T) {
	backendA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("from-upstream-A"))
	}))
	defer backendA.Close()

	backendB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("from-upstream-B"))
	}))
	defer backendB.Close()

	var nonWhitelistQueriesA, nonWhitelistQueriesB atomic.Int64
	var allowedQueriesA, allowedQueriesB atomic.Int64

	startLocalUDPDNS := func(answerIP string, allowedCounter, nonWLCounter *atomic.Int64) (string, func()) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket failed: %v", err)
		}
		mux := dns.NewServeMux()
		mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
				if name == "app.example.com" {
					allowedCounter.Add(1)
					if q.Qtype == dns.TypeA {
						m.Answer = append(m.Answer, &dns.A{
							Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
							A:   net.ParseIP(answerIP).To4(),
						})
					}
				} else {
					nonWLCounter.Add(1)
					m.SetRcode(r, dns.RcodeNameError)
				}
			}
			_ = w.WriteMsg(m)
		})
		srv := &dns.Server{PacketConn: pc, Handler: mux}
		go func() { _ = srv.ActivateAndServe() }()
		return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
	}

	addrA, stopA := startLocalUDPDNS("140.82.121.10", &allowedQueriesA, &nonWhitelistQueriesA)
	defer stopA()
	addrB, stopB := startLocalUDPDNS("140.82.121.20", &allowedQueriesB, &nonWhitelistQueriesB)
	defer stopB()

	dialer := newMappedLocalDialer()
	dialer.Map("140.82.121.10", strings.TrimPrefix(backendA.URL, "http://"))
	dialer.Map("140.82.121.20", strings.TrimPrefix(backendB.URL, "http://"))

	makeCfg := func(upstreamAddr string) *gateway.Config {
		c := baseStrictConfig()
		c.Network.UpstreamDNS = "udp://" + upstreamAddr
		c.Domains = []policy.DomainRule{
			{ID: "app", Pattern: "app.example.com", MatchType: policy.MatchExact, Enabled: true},
		}
		return c
	}

	// 注意：此处不传 WithUpstreamResolverOverride，走真实 sniproxy.NewDNSClient UDP 解析与热切换！
	gw, err := gateway.New(makeCfg(addrA), gateway.WithDialerOverride(dialer))
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()
	dnsHandler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())

	var hitsA, hitsB, allowErrs, denyViolations atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// 并发允许请求（DisableKeepAlives 确保每次都经当前原子快照的独立上游 DNS 解析）
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli := &http.Client{
				Timeout: 3 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
					},
				},
			}
			for {
				select {
				case <-stop:
					return
				default:
					resp, err := cli.Get("http://app.example.com/")
					if err != nil {
						allowErrs.Add(1)
						continue
					}
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						allowErrs.Add(1)
						continue
					}
					switch string(body) {
					case "from-upstream-A":
						hitsA.Add(1)
					case "from-upstream-B":
						hitsB.Add(1)
					default:
						allowErrs.Add(1)
					}
				}
			}
		}()
	}

	// 并发拒绝请求（DNS + HTTP）
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli := &http.Client{
				Timeout: 3 * time.Second,
				Transport: &http.Transport{
					DisableKeepAlives: true,
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
					},
				},
			}
			for {
				select {
				case <-stop:
					return
				default:
					r := queryDNSWithClient(dnsHandler, "192.168.1.99", "blocked.example.org", dns.TypeA)
					if r.Rcode != dns.RcodeNameError || len(r.Answer) != 0 {
						denyViolations.Add(1)
					}
					resp, err := cli.Get("http://blocked.example.org/")
					if err != nil || resp.StatusCode != http.StatusForbidden {
						denyViolations.Add(1)
					}
					if resp != nil {
						_ = resp.Body.Close()
					}
				}
			}
		}()
	}

	// 并发在两个独立上游 DNS 之间反复热切换
	for i := 0; i < 24; i++ {
		target := addrA
		if i%2 == 1 {
			target = addrB
		}
		if err := gw.ApplyConfig(makeCfg(target)); err != nil {
			t.Errorf("ApplyConfig switch to %s failed: %v", target, err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	close(stop)
	wg.Wait()

	if allowErrs.Load() != 0 {
		t.Fatalf("expected 0 errors on allowed requests during dual upstream switch, got %d", allowErrs.Load())
	}
	if denyViolations.Load() != 0 {
		t.Fatalf("expected 0 deny violations during dual upstream switch, got %d", denyViolations.Load())
	}
	if hitsA.Load() == 0 || hitsB.Load() == 0 {
		t.Fatalf("expected both upstreams to serve traffic during switch, got hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}
	if nonWhitelistQueriesA.Load() != 0 || nonWhitelistQueriesB.Load() != 0 {
		t.Fatalf("non-whitelisted DNS leaked to upstream: A=%d B=%d", nonWhitelistQueriesA.Load(), nonWhitelistQueriesB.Load())
	}
}

// 5. SOCKS5 故障及无效组合配置 + 必须重启字段热更新拒绝校验（严禁静默降级直连）。
func TestReview_SOCKS5FailureInvalidCombosAndRestartGuard(t *testing.T) {
	// A. 无效组合配置必须在初始化阶段报错
	badConfigs := []func(*gateway.Config){
		func(c *gateway.Config) {
			c.Network.UpstreamDNSOverSOCKS5 = true
			c.Network.UpstreamSOCKS5 = ""
			c.Network.UpstreamDNS = "tcp://1.1.1.1:53"
		},
		func(c *gateway.Config) {
			c.Network.UpstreamDNSOverSOCKS5 = true
			c.Network.UpstreamSOCKS5 = "socks5://127.0.0.1:1080"
			c.Network.UpstreamDNS = "udp://1.1.1.1:53"
		},
		func(c *gateway.Config) {
			c.Network.UpstreamDNSOverSOCKS5 = true
			c.Network.UpstreamSOCKS5 = "socks5://127.0.0.1:1080"
			c.Network.UpstreamDNS = "quic://dns.adguard.com:8853"
		},
		func(c *gateway.Config) {
			c.Network.UpstreamSOCKS5 = "http://127.0.0.1:8080"
		},
		func(c *gateway.Config) {
			c.Network.UpstreamSOCKS5 = "socks5://127.0.0.1"
		},
	}
	for i, mutate := range badConfigs {
		cfg := baseStrictConfig()
		mutate(cfg)
		if _, err := gateway.New(cfg); err == nil {
			t.Fatalf("invalid SOCKS5 config #%d must be rejected", i)
		}
	}

	// B. 指向不可达/已关闭本地端口的无密码 SOCKS5（验证无 nil-panic，且故障绝不静默降级为直连！）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadSOCKSAddr := ln.Addr().String()
	_ = ln.Close()

	upstream := newMockUpstreamResolver()
	upstream.SetA("github.com", "140.82.121.4")

	cfg := baseStrictConfig()
	cfg.Network.UpstreamSOCKS5 = "socks5://" + deadSOCKSAddr
	cfg.Network.UpstreamDNSOverSOCKS5 = false

	// 注意：不注入 overrideDialer，走真实 socks5.Client！
	gw, err := gateway.New(cfg, gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("gateway.New with valid dead SOCKS5 endpoint should initialize dialer without nil-panic: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// HTTP 经故障 SOCKS5 必须返回 502 并计入 HTTPUpstreamFailed，绝不降级直连
	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()
	cli := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
	}
	resp, err := cli.Get("http://github.com/")
	if err != nil {
		t.Fatalf("HTTP proxy transport error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("broken SOCKS5 HTTP expected 502, got %d", resp.StatusCode)
	}

	// HTTPS 经故障 SOCKS5 必须断开并计入 HTTPSUpstreamFailed，绝不降级直连
	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()
	rawConn, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{ServerName: "github.com", InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("broken SOCKS5 HTTPS must fail, never direct fallback")
	}
	_ = tlsConn.Close()
	waitForActiveZero(t, gw)

	st := gw.StatsSnapshot()
	if st.HTTPUpstreamFailed != 1 || st.HTTPAllowed != 0 || st.HTTPPolicyDenied != 0 {
		t.Fatalf("expected HTTPUpstreamFailed=1, got %+v", st)
	}
	if st.HTTPSUpstreamFailed != 1 || st.HTTPSAllowed != 0 || st.HTTPSPolicyDenied != 0 {
		t.Fatalf("expected HTTPSUpstreamFailed=1, got %+v", st)
	}

	// C. 热更新修改必须重启字段 -> 返回 *gateway.RestartRequiredError，旧配置保持不变；
	// 且未实际调用 SaveForRestart 落盘时，RestartRequired 必须保持 false（区分试探取消与实际已保存待重启）
	restartCfg := gw.Config()
	restartCfg.Network.BindHTTP = "127.0.0.1:18080"
	restartCfg.Logging.MaxEntries = 50000
	reloadErr := gw.ApplyConfig(restartCfg)
	var restartErr *gateway.RestartRequiredError
	if !errors.As(reloadErr, &restartErr) {
		t.Fatalf("expected *gateway.RestartRequiredError, got %v", reloadErr)
	}
	if len(restartErr.Fields) != 2 {
		t.Fatalf("expected 2 restart-required fields, got %v", restartErr.Fields)
	}
	if gw.Config().Network.BindHTTP != cfg.Network.BindHTTP {
		t.Fatalf("active config must remain unchanged after restart-required rejection")
	}
	stAfter := gw.StatsSnapshot()
	if stAfter.RestartRequired || len(stAfter.PendingRestartFields) != 0 {
		t.Fatalf("rejected hot-reload without SaveForRestart must not mark RestartRequired=true, got %+v", stAfter)
	}
}

// 6. 分别验证 HTTPS (Type65) 与 SVCB (Type64) 两种 DNS 记录（白名单抑制、非白名单拒答、关闭抑制仍零外泄）。
func TestReview_DNSHttpsAndSvcbRecords(t *testing.T) {
	upstream := newMockUpstreamResolver()
	gw, err := gateway.New(baseStrictConfig(), gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	handler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())

	// 白名单域名：分别测试 HTTPS(65) 和 SVCB(64) -> NODATA + quic_suppressed
	for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		resp := queryDNSWithClient(handler, "192.168.1.99", "github.com", qt)
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
			t.Fatalf("whitelisted %s expected NODATA, got rcode=%s answers=%d", dns.TypeToString[qt], dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
	}
	quicLogs := gw.LogStore().Query(logging.Filter{Protocol: "dns", Reason: policy.ReasonQUICSuppressed})
	if len(quicLogs) != 2 {
		t.Fatalf("expected 2 quic_suppressed log entries (HTTPS + SVCB), got %d", len(quicLogs))
	}

	// 非白名单域名：分别测试 HTTPS(65) 和 SVCB(64) -> NXDOMAIN + domain_not_whitelisted
	for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		resp := queryDNSWithClient(handler, "192.168.1.99", "blocked.example.org", qt)
		if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
			t.Fatalf("non-whitelisted %s expected NXDOMAIN, got rcode=%s answers=%d", dns.TypeToString[qt], dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
	}

	// 热更新关闭 suppress_quic_dns：严格模式仍禁止外泄至上游（返回 NODATA + unsupported_dns_qtype）
	nextCfg := gw.Config()
	suppressOff := false
	nextCfg.DNS.SuppressQUICDNS = &suppressOff
	if err := gw.ApplyConfig(nextCfg); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		resp := queryDNSWithClient(handler, "192.168.1.99", "github.com", qt)
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
			t.Fatalf("suppress_quic_dns=false %s expected NODATA without upstream leak, got %+v", dns.TypeToString[qt], resp)
		}
	}
	unsupportedLogs := gw.LogStore().Query(logging.Filter{Protocol: "dns", Reason: policy.ReasonUnsupportedDNSQType})
	if len(unsupportedLogs) != 2 {
		t.Fatalf("expected 2 unsupported_dns_qtype entries for HTTPS/SVCB, got %d", len(unsupportedLogs))
	}

	if q := upstream.QueryCount(); q != 0 {
		t.Fatalf("HTTPS/SVCB queries leaked to upstream: count=%d", q)
	}
}

// 7. 验证 HTTP 长连接复用（Keep-Alive）与 HTTPS 连接失败的统计准确性（零漏记、零重复计数、区分策略放行/拒绝/上游失败）。
func TestReview_HTTPKeepAliveAndHTTPSFailureMetricsAccuracy(t *testing.T) {
	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer httpOrigin.Close()

	tlsCert, certPool := generateSelfSignedCertForHosts(t, "github.com")
	httpsOrigin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	httpsOrigin.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	httpsOrigin.StartTLS()
	defer httpsOrigin.Close()

	upstream := newMockUpstreamResolver()
	upstream.SetA("github.com", "140.82.121.4")
	upstream.SetA("private-target.github.com", "192.168.1.1")
	upstream.SetA("down.github.com", "140.82.121.99") // 未在 dialer 映射，模拟上游 TCP 连接失败

	dialer := newMappedLocalDialer()
	dialer.Map("140.82.121.4", strings.TrimPrefix(httpOrigin.URL, "http://"))

	gw, err := gateway.New(baseStrictConfig(),
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// --- Part A: HTTP Keep-Alive 复用（5 次请求复用 1 条连接）+ 策略拒绝 + 上游失败 ---
	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()

	keepAliveClient := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 10,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
	}

	// 1) 连续 5 次白名单 HTTP 请求（复用同一条上游 TCP 连接）
	for i := 0; i < 5; i++ {
		resp, err := keepAliveClient.Get(fmt.Sprintf("http://github.com/item/%d", i))
		if err != nil {
			t.Fatalf("HTTP keep-alive request #%d failed: %v", i, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTP keep-alive request #%d expected 200, got %d", i, resp.StatusCode)
		}
	}
	if d := dialer.DialCount(); d != 1 {
		t.Fatalf("expected HTTP upstream connection reuse (dial count = 1), got %d", d)
	}

	// 2) 2 次非白名单 HTTP 策略拒绝 + 1 次非公网目标策略拒绝（均不得拨号）
	for _, u := range []string{"http://evil1.example.org/", "http://evil2.example.org/"} {
		r, err := keepAliveClient.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s expected 403, got %d", u, r.StatusCode)
		}
	}
	rPriv, err := keepAliveClient.Get("http://private-target.github.com/")
	if err != nil {
		t.Fatal(err)
	}
	_ = rPriv.Body.Close()
	if rPriv.StatusCode != http.StatusBadGateway {
		t.Fatalf("private target expected 502, got %d", rPriv.StatusCode)
	}
	if d := dialer.DialCount(); d != 1 {
		t.Fatalf("denied/private HTTP requests must not dial upstream, dial count=%d", d)
	}

	// 3) 2 次白名单域名但上游连接失败
	for i := 0; i < 2; i++ {
		rDown, err := keepAliveClient.Get("http://down.github.com/")
		if err != nil {
			t.Fatal(err)
		}
		_ = rDown.Body.Close()
		if rDown.StatusCode != http.StatusBadGateway {
			t.Fatalf("down upstream expected 502, got %d", rDown.StatusCode)
		}
	}
	keepAliveClient.CloseIdleConnections()

	// 验证 HTTP 精确统计不变式：
	// HTTPRequests(10) == HTTPPolicyAllowed(7) + HTTPPolicyDenied(3)
	// HTTPPolicyAllowed(7) == HTTPAllowed(5) + HTTPUpstreamFailed(2)
	st := gw.StatsSnapshot()
	if st.HTTPRequests != 10 || st.HTTPPolicyAllowed != 7 || st.HTTPAllowed != 5 || st.HTTPPolicyDenied != 3 || st.HTTPUpstreamFailed != 2 {
		t.Fatalf("inaccurate HTTP metrics: %+v", st)
	}
	httpAllowLogs := gw.LogStore().Query(logging.Filter{Protocol: "http", Action: policy.ActionAllow})
	if len(httpAllowLogs) != 5 {
		t.Fatalf("expected 5 HTTP allow audit logs (including keep-alive reused requests), got %d", len(httpAllowLogs))
	}

	// --- Part B: HTTPS 精确单连接统计（1 成功 + 3 上游连接失败 + 2 策略拒绝 = 6 连接）---
	dialer.Map("140.82.121.4", strings.TrimPrefix(httpsOrigin.URL, "https://"))
	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()

	// 1) 3 次白名单 HTTPS 但上游建连失败
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(c, &tls.Config{ServerName: "down.github.com", InsecureSkipVerify: true})
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatal("expected HTTPS dial failure for down.github.com")
		}
		_ = tc.Close()
	}

	// 2) 2 次非白名单 HTTPS 策略拒绝
	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(c, &tls.Config{ServerName: "blocked.example.org", InsecureSkipVerify: true})
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatal("expected HTTPS policy deny for blocked.example.org")
		}
		_ = tc.Close()
	}

	// 3) 1 次白名单 HTTPS 正常连接成功
	httpsClient := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: certPool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, httpsProxyAddr)
			},
		},
	}
	rTLS, err := httpsClient.Get("https://github.com/")
	if err != nil {
		t.Fatalf("whitelisted HTTPS request failed: %v", err)
	}
	_, _ = io.ReadAll(rTLS.Body)
	_ = rTLS.Body.Close()

	waitForActiveZero(t, gw)

	// 验证 HTTPS 精确统计不变式：
	// HTTPSRequests(6) == HTTPSPolicyAllowed(4) + HTTPSPolicyDenied(2)
	// HTTPSPolicyAllowed(4) == HTTPSAllowed(1) + HTTPSUpstreamFailed(3)
	stFinal := gw.StatsSnapshot()
	if stFinal.HTTPSRequests != 6 || stFinal.HTTPSPolicyAllowed != 4 || stFinal.HTTPSAllowed != 1 || stFinal.HTTPSPolicyDenied != 2 || stFinal.HTTPSUpstreamFailed != 3 {
		t.Fatalf("inaccurate HTTPS metrics (possible double count or misclassification): %+v", stFinal)
	}
	if stFinal.ActiveTotalConns != 0 {
		t.Fatalf("expected ActiveTotalConns=0, got %d", stFinal.ActiveTotalConns)
	}
}

// 8. 验证 HTTP 连接池严格按配置版本隔离：同版本允许 Keep-Alive 复用，
//    配置热更新后必须切换到新版本 Transport，绝不跨版本复用旧上游或绕过新策略/私网拦截。
func TestReview_HTTPPoolIsolatedAcrossConfigVersions(t *testing.T) {
	backendA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pool-v1-backend-A"))
	}))
	defer backendA.Close()

	backendB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pool-v2-backend-B"))
	}))
	defer backendB.Close()

	startDNS := func(ip string) (string, func()) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket failed: %v", err)
		}
		mux := dns.NewServeMux()
		mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg).SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
					A:   net.ParseIP(ip).To4(),
				})
			}
			_ = w.WriteMsg(m)
		})
		srv := &dns.Server{PacketConn: pc, Handler: mux}
		go func() { _ = srv.ActivateAndServe() }()
		return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
	}

	dnsA, stopA := startDNS("140.82.121.31")
	defer stopA()
	dnsB, stopB := startDNS("140.82.121.32")
	defer stopB()
	dnsPrivate, stopPriv := startDNS("192.168.1.1")
	defer stopPriv()

	dialer := newMappedLocalDialer()
	dialer.Map("140.82.121.31", strings.TrimPrefix(backendA.URL, "http://"))
	dialer.Map("140.82.121.32", strings.TrimPrefix(backendB.URL, "http://"))

	makeCfg := func(dnsAddr string) *gateway.Config {
		c := baseStrictConfig()
		c.Network.UpstreamDNS = "udp://" + dnsAddr
		c.Domains = []policy.DomainRule{
			{ID: "app", Pattern: "app.example.com", MatchType: policy.MatchExact, Enabled: true},
		}
		return c
	}

	gw, err := gateway.New(makeCfg(dnsA), gateway.WithDialerOverride(dialer))
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()

	// 保持 Keep-Alive 开启的同一客户端，模拟真实长连接场景
	cli := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 10,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
	}
	defer cli.CloseIdleConnections()

	// 版本 v1：连续两次请求命中 backendA，且同版本内复用 1 条连接（DialCount == 1）
	for i := 0; i < 2; i++ {
		resp, err := cli.Get("http://app.example.com/")
		if err != nil {
			t.Fatalf("v1 req #%d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "pool-v1-backend-A" {
			t.Fatalf("v1 req #%d unexpected response: status=%d body=%q", i, resp.StatusCode, string(body))
		}
	}
	if d := dialer.DialCount(); d != 1 {
		t.Fatalf("within v1 expected 1 dial (keep-alive reuse), got %d", d)
	}

	// 热更新到版本 v2（切换上游 DNS -> backendB）：绝不能复用 v1 连往 backendA 的空闲连接！
	if err := gw.ApplyConfig(makeCfg(dnsB)); err != nil {
		t.Fatalf("ApplyConfig v2 failed: %v", err)
	}
	respV2, err := cli.Get("http://app.example.com/")
	if err != nil {
		t.Fatalf("v2 req failed: %v", err)
	}
	bodyV2, _ := io.ReadAll(respV2.Body)
	_ = respV2.Body.Close()
	if respV2.StatusCode != http.StatusOK || string(bodyV2) != "pool-v2-backend-B" {
		t.Fatalf("after v2 reload expected pool-v2-backend-B (no cross-version pool reuse), got status=%d body=%q", respV2.StatusCode, string(bodyV2))
	}
	if d := dialer.DialCount(); d != 2 {
		t.Fatalf("v2 reload must create a fresh dial (count=2), got %d", d)
	}

	// 热更新到版本 v3（上游返回私网 192.168.1.1）：绝不能复用 v2 连接绕过私网拦截！
	if err := gw.ApplyConfig(makeCfg(dnsPrivate)); err != nil {
		t.Fatalf("ApplyConfig v3 failed: %v", err)
	}
	respV3, err := cli.Get("http://app.example.com/")
	if err != nil {
		t.Fatalf("v3 req transport error: %v", err)
	}
	_ = respV3.Body.Close()
	if respV3.StatusCode != http.StatusBadGateway {
		t.Fatalf("v3 private target must be blocked with 502 (no cross-version pool reuse), got %d", respV3.StatusCode)
	}
	if d := dialer.DialCount(); d != 2 {
		t.Fatalf("v3 private target must not dial upstream (dial count must stay 2), got %d", d)
	}
	privLogs := gw.LogStore().Query(logging.Filter{Protocol: "http", Reason: policy.ReasonPrivateTargetBlocked})
	if len(privLogs) == 0 {
		t.Fatalf("expected private_target_blocked log entry in v3")
	}
}

func waitForActiveZero(t *testing.T, gw *gateway.Gateway) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if gw.StatsSnapshot().ActiveTotalConns == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("ActiveTotalConns did not drain to 0, got %d", gw.StatsSnapshot().ActiveTotalConns)
}
