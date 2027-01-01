package tests

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	sniproxy "github.com/mosajjal/sniproxy/v2/pkg"
	"github.com/rs/zerolog"
)

// mockUpstreamResolver 是完全本地可控的上游 DNS 解析器，用于精确计数与注入故障/私网测试 IP。
type mockUpstreamResolver struct {
	mu       sync.RWMutex
	records  map[string]net.IP
	records6 map[string]net.IP
	failAll  bool
	queries  atomic.Int64
}

func newMockUpstreamResolver() *mockUpstreamResolver {
	return &mockUpstreamResolver{
		records:  make(map[string]net.IP),
		records6: make(map[string]net.IP),
	}
}

func (m *mockUpstreamResolver) String() string { return "mock-local-upstream" }

func (m *mockUpstreamResolver) SetA(domain string, ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[strings.ToLower(strings.TrimSuffix(domain, "."))] = net.ParseIP(ip).To4()
}

func (m *mockUpstreamResolver) SetAAAA(domain string, ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records6[strings.ToLower(strings.TrimSuffix(domain, "."))] = net.ParseIP(ip).To16()
}

func (m *mockUpstreamResolver) SetFailAll(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failAll = v
}

func (m *mockUpstreamResolver) QueryCount() int64 {
	return m.queries.Load()
}

func (m *mockUpstreamResolver) ResetCount() {
	m.queries.Store(0)
}

func (m *mockUpstreamResolver) Resolve(q *dns.Msg, _ rdns.ClientInfo) (*dns.Msg, error) {
	m.queries.Add(1)
	m.mu.RLock()
	fail := m.failAll
	name := strings.ToLower(strings.TrimSuffix(q.Question[0].Name, "."))
	ip4 := m.records[name]
	ip6 := m.records6[name]
	m.mu.RUnlock()

	if fail {
		return nil, errors.New("simulated upstream DNS outage")
	}

	reply := new(dns.Msg).SetReply(q)
	switch q.Question[0].Qtype {
	case dns.TypeA:
		if ip4 != nil {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   ip4,
			})
		}
	case dns.TypeAAAA:
		if ip6 != nil {
			reply.Answer = append(reply.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: ip6,
			})
		}
	}
	return reply, nil
}

// mappedLocalDialer 将测试用公网 IP 路由到受控本地测试服务端。
// 注意：策略引擎与目标非公网 IP 拦截在调用此 Dialer 之前已完整执行，不绕过任何安全检查。
type mappedLocalDialer struct {
	mu       sync.RWMutex
	routes   map[string]string // "publicIP" -> "127.0.0.1:port"
	dialHits atomic.Int64
}

func newMappedLocalDialer() *mappedLocalDialer {
	return &mappedLocalDialer{routes: make(map[string]string)}
}

func (d *mappedLocalDialer) Map(publicIP, localAddr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.routes[publicIP] = localAddr
}

func (d *mappedLocalDialer) Dial(network, addr string) (net.Conn, error) {
	d.dialHits.Add(1)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d.mu.RLock()
	target, ok := d.routes[host]
	d.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("test dialer refused unmapped address %s", addr)
	}
	return net.DialTimeout(network, target, 3*time.Second)
}

func (d *mappedLocalDialer) DialCount() int64 {
	return d.dialHits.Load()
}

// fakeDNSResponseWriter 用于测试任意来源 IP（如 192.168.1.99、192.168.1.200）的 DNS 行为。
type fakeDNSResponseWriter struct {
	remote net.Addr
	msg    *dns.Msg
}

func (f *fakeDNSResponseWriter) LocalAddr() net.Addr       { return &net.UDPAddr{IP: net.ParseIP("192.168.1.53"), Port: 53} }
func (f *fakeDNSResponseWriter) RemoteAddr() net.Addr      { return f.remote }
func (f *fakeDNSResponseWriter) WriteMsg(m *dns.Msg) error { f.msg = m.Copy(); return nil }
func (f *fakeDNSResponseWriter) Write(b []byte) (int, error) {
	return len(b), nil
}
func (f *fakeDNSResponseWriter) Close() error        { return nil }
func (f *fakeDNSResponseWriter) TsigStatus() error   { return nil }
func (f *fakeDNSResponseWriter) TsigTimersOnly(bool) {}
func (f *fakeDNSResponseWriter) Hijack()             {}

func queryDNSWithClient(handler dns.HandlerFunc, clientIP, domain string, qtype uint16) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(domain), qtype)
	w := &fakeDNSResponseWriter{
		remote: &net.UDPAddr{IP: net.ParseIP(clientIP), Port: 54321},
	}
	handler(w, req)
	return w.msg
}

func baseStrictConfig() *gateway.Config {
	suppress := true
	return &gateway.Config{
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
			RejectRcode:     gateway.RejectNXDOMAIN,
			AnswerTTL:       60,
			SuppressQUICDNS: &suppress,
		},
		Logging: gateway.LoggingConfig{
			Level:      "error",
			MaxEntries: 2000,
		},
		Clients: []policy.ClientRule{
			{ID: "ps5", Name: "PS5", CIDR: "192.168.1.99", Enabled: true},
			{ID: "local", Name: "LocalTest", CIDR: "127.0.0.1", Enabled: true},
		},
		Domains: []policy.DomainRule{
			{ID: "gh-apex", Pattern: "github.com", MatchType: policy.MatchExact, Enabled: true},
			{ID: "gh-sub", Pattern: "*.github.com", MatchType: policy.MatchWildcard, Enabled: true},
			{ID: "gh-cdn", Pattern: "*.githubusercontent.com", MatchType: policy.MatchWildcard, Enabled: true},
		},
	}
}

func generateSelfSignedCertForHosts(t *testing.T, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     hosts,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return cert, pool
}

// startLocalHTTPSProxy 启动绑定本机随机端口的真实 HTTPS SNI 透传监听器。
func startLocalHTTPSProxy(t *testing.T, cfg *sniproxy.Config) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = sniproxy.HandleTLSConn(cfg, c, zerolog.Nop())
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// 场景 1~4：白名单正常解析、非白名单拒答、非白名单上游 DNS 查询为 0、通配符边界匹配、IPv6/QUIC 抑制、未授权客户端拒答。
func TestStrictGateway_DNSWhitelistZeroLeakAndBoundaries(t *testing.T) {
	upstream := newMockUpstreamResolver()
	cfg := baseStrictConfig()
	gw, err := gateway.New(cfg, gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	handler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())

	// 1. 白名单精确匹配与通配符匹配 -> 返回网关 LAN IP 192.168.1.53
	for _, domain := range []string{"github.com", "api.github.com", "a.b.github.com", "objects.githubusercontent.com"} {
		resp := queryDNSWithClient(handler, "192.168.1.99", domain, dns.TypeA)
		if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("domain %s: expected A answer, got %+v", domain, resp)
		}
		aRec, ok := resp.Answer[0].(*dns.A)
		if !ok || aRec.A.String() != "192.168.1.53" {
			t.Fatalf("domain %s: expected 192.168.1.53, got %v", domain, resp.Answer[0])
		}
	}

	// 2. ipv4_only 模式下 AAAA 返回 NODATA（不外泄）；HTTPS/SVCB 抑制 QUIC 返回 NODATA
	aaaaResp := queryDNSWithClient(handler, "192.168.1.99", "github.com", dns.TypeAAAA)
	if aaaaResp.Rcode != dns.RcodeSuccess || len(aaaaResp.Answer) != 0 {
		t.Fatalf("expected NODATA for AAAA in ipv4_only mode, got %+v", aaaaResp)
	}
	quicResp := queryDNSWithClient(handler, "192.168.1.99", "github.com", dns.TypeHTTPS)
	if quicResp.Rcode != dns.RcodeSuccess || len(quicResp.Answer) != 0 {
		t.Fatalf("expected NODATA for HTTPS(Type65) QUIC suppression, got %+v", quicResp)
	}

	// 3. 非白名单及通配符边界绕过尝试 -> 返回 NXDOMAIN 且 0 Answer
	deniedDomains := []string{
		"google.com",
		"evil-github.com",
		"notgithub.com",
		"github.com.evil.org",
		"githubusercontent.com", // include_apex=false，不匹配根域
	}
	for _, domain := range deniedDomains {
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeTXT} {
			resp := queryDNSWithClient(handler, "192.168.1.99", domain, qt)
			if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
				t.Fatalf("domain %s qtype %d: expected NXDOMAIN with 0 answers, got rcode=%s answers=%d",
					domain, qt, dns.RcodeToString[resp.Rcode], len(resp.Answer))
			}
		}
	}

	// 4. 未授权客户端查询白名单域名 -> 固定返回 REFUSED
	unauthResp := queryDNSWithClient(handler, "192.168.1.200", "github.com", dns.TypeA)
	if unauthResp.Rcode != dns.RcodeRefused || len(unauthResp.Answer) != 0 {
		t.Fatalf("unauthorized client expected REFUSED, got %s", dns.RcodeToString[unauthResp.Rcode])
	}

	// 5. 切换拒答码为 REFUSED 验证
	cfgRefused := baseStrictConfig()
	cfgRefused.DNS.RejectRcode = gateway.RejectREFUSED
	if err := gw.ApplyConfig(cfgRefused); err != nil {
		t.Fatalf("ApplyConfig failed: %v", err)
	}
	refusedResp := queryDNSWithClient(handler, "192.168.1.99", "blocked.example.org", dns.TypeA)
	if refusedResp.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED when configured, got %s", dns.RcodeToString[refusedResp.Rcode])
	}

	// 核心断言：上述全部 DNS 请求，上游 DNS 查询次数严格为 0！
	if got := upstream.QueryCount(); got != 0 {
		t.Fatalf("DNS LEAK DETECTED: expected 0 upstream DNS queries, got %d", got)
	}

	// 验证真实 UDP Socket 端到端 DNS 查询（127.0.0.1 在客户端白名单内）
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	dnsSrv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	defer func() { _ = dnsSrv.Shutdown() }()

	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion("github.com.", dns.TypeA)
	r, _, err := c.Exchange(m, pc.LocalAddr().String())
	if err != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("live UDP DNS query failed: resp=%+v err=%v", r, err)
	}
	if upstream.QueryCount() != 0 {
		t.Fatalf("live UDP DNS leaked to upstream: count=%d", upstream.QueryCount())
	}
}

// 场景 5 & 6 & 14：HTTP 与 HTTPS 白名单校验一致、未授权客户端拦截、保留端到端 TLS、文件下载、302 重定向及 Range 断点续传。
func TestStrictGateway_HTTPAndHTTPSConsistencyAndResumableDownload(t *testing.T) {
	// 构造 256 KiB 测试二进制载荷，验证完整下载与断点续传
	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 17) % 251)
	}
	expectedSum := sha256.Sum256(payload)

	// 1. 模拟 GitHub Release -> CDN 302 重定向源站与文件内容源站（HTTP）
	cdnHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "firmware.bin", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
	defer cdnHTTP.Close()

	ghHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-allowed" {
			http.Redirect(w, r, "http://objects.githubusercontent.com/firmware.bin", http.StatusFound)
			return
		}
		if r.URL.Path == "/redirect-blocked" {
			http.Redirect(w, r, "http://evil.example.org/malware.bin", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("github-http-ok"))
	}))
	defer ghHTTP.Close()

	// 2. 模拟真实 HTTPS 目标源站（自签证书签发给 github.com 与 objects.githubusercontent.com）
	tlsCert, certPool := generateSelfSignedCertForHosts(t, "github.com", "objects.githubusercontent.com")
	httpsOrigin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/download" {
			http.ServeContent(w, r, "release.bin", time.Unix(1700000000, 0), bytes.NewReader(payload))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("github-https-ok:" + r.Host))
	}))
	httpsOrigin.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	httpsOrigin.StartTLS()
	defer httpsOrigin.Close()

	// 上游解析为真实公网例证 IP，再由测试 Dialer 映射到本地测试源站（不绕过非公网 IP 拦截）
	upstream := newMockUpstreamResolver()
	upstream.SetA("github.com", "140.82.121.4")
	upstream.SetA("objects.githubusercontent.com", "185.199.108.133")
	upstream.SetA("evil.example.org", "93.184.216.34")

	dialer := newMappedLocalDialer()
	dialer.Map("140.82.121.4", strings.TrimPrefix(ghHTTP.URL, "http://"))
	dialer.Map("185.199.108.133", strings.TrimPrefix(cdnHTTP.URL, "http://"))

	cfg := baseStrictConfig()
	gw, err := gateway.New(cfg,
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// --- HTTP 代理一致性 + 重定向 + Range 断点续传验证 ---
	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 白名单 HTTP 放行 + 302 Location 透传
	resp, err := httpClient.Get("http://github.com/redirect-allowed")
	if err != nil {
		t.Fatalf("HTTP allowed request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://objects.githubusercontent.com/firmware.bin" {
		t.Fatalf("expected 302 redirect preserved, got status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 跟随重定向下载：验证两段 Range 断点续传拼接后 SHA256 与源文件一致
	var combined bytes.Buffer
	ranges := []string{"bytes=0-131071", "bytes=131072-262143"}
	for _, rg := range ranges {
		req, _ := http.NewRequest(http.MethodGet, "http://objects.githubusercontent.com/firmware.bin", nil)
		req.Header.Set("Range", rg)
		r, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("Range request %s failed: %v", rg, err)
		}
		chunk, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusPartialContent {
			t.Fatalf("Range %s expected 206 Partial Content, got %d", rg, r.StatusCode)
		}
		if r.Header.Get("Content-Range") == "" || r.Header.Get("Accept-Ranges") != "bytes" {
			t.Fatalf("missing resumable download headers: Content-Range=%q Accept-Ranges=%q",
				r.Header.Get("Content-Range"), r.Header.Get("Accept-Ranges"))
		}
		combined.Write(chunk)
	}
	if sum := sha256.Sum256(combined.Bytes()); sum != expectedSum {
		t.Fatalf("resumable download checksum mismatch")
	}

	// 非白名单 HTTP 拒绝（403）且不得触发上游解析
	beforeQueries := upstream.QueryCount()
	respBlocked, err := httpClient.Get("http://evil.example.org/malware.bin")
	if err != nil {
		t.Fatalf("HTTP blocked request transport error: %v", err)
	}
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("non-whitelisted HTTP expected 403, got %d", respBlocked.StatusCode)
	}
	if upstream.QueryCount() != beforeQueries {
		t.Fatalf("non-whitelisted HTTP must not trigger upstream DNS lookup")
	}

	// 未授权客户端 HTTP 拒绝（通过 handler 直接传入未授权源 IP）
	httpHandler := sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil)
	unauthReq := httptest.NewRequest(http.MethodGet, "http://github.com/", nil)
	unauthReq.RemoteAddr = "192.168.1.200:45678"
	unauthRec := httptest.NewRecorder()
	httpHandler(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized client HTTP expected 403, got %d", unauthRec.Code)
	}

	// --- HTTPS SNI 透传一致性 + 断点续传验证（保持端到端原始 TLS 加密） ---
	dialer.Map("140.82.121.4", strings.TrimPrefix(httpsOrigin.URL, "https://"))
	dialer.Map("185.199.108.133", strings.TrimPrefix(httpsOrigin.URL, "https://"))
	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: certPool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, httpsProxyAddr)
			},
		},
	}

	// 白名单 HTTPS SNI 正常端到端握手并支持 Range 断点续传
	reqTLS, _ := http.NewRequest(http.MethodGet, "https://objects.githubusercontent.com/download", nil)
	reqTLS.Header.Set("Range", "bytes=0-1023")
	tlsResp, err := httpsClient.Do(reqTLS)
	if err != nil {
		t.Fatalf("whitelisted HTTPS SNI request failed: %v", err)
	}
	tlsBody, _ := io.ReadAll(tlsResp.Body)
	_ = tlsResp.Body.Close()
	if tlsResp.StatusCode != http.StatusPartialContent || !bytes.Equal(tlsBody, payload[:1024]) {
		t.Fatalf("whitelisted HTTPS Range download mismatch: status=%d len=%d", tlsResp.StatusCode, len(tlsBody))
	}

	// 非白名单 HTTPS SNI 直接被网关断开，且不查询上游 DNS
	beforeHTTPSQueries := upstream.QueryCount()
	if _, err := httpsClient.Get("https://evil.example.org/"); err == nil {
		t.Fatalf("non-whitelisted HTTPS SNI must fail, but succeeded")
	}
	if upstream.QueryCount() != beforeHTTPSQueries {
		t.Fatalf("non-whitelisted HTTPS must not query upstream DNS")
	}

	// 无法识别域名/非 TLS 原始数据默认拒绝
	rawConn, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw https proxy failed: %v", err)
	}
	_, _ = rawConn.Write([]byte("NOT_TLS_TRAFFIC_AT_ALL"))
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	tmp := make([]byte, 16)
	_, readErr := rawConn.Read(tmp)
	_ = rawConn.Close()
	if readErr == nil {
		t.Fatalf("expected non-TLS connection to be closed by gateway")
	}

	// 检查 Keep-Alive 长连接期间活动 HTTPS 连接计数真实可见，关闭空闲连接后精确归零
	if st := gw.StatsSnapshot(); st.ActiveHTTPSConns < 1 {
		t.Fatalf("expected ActiveHTTPSConns >= 1 while TLS keep-alive is open, got %d", st.ActiveHTTPSConns)
	}
	httpsClient.CloseIdleConnections()
	httpClient.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if gw.StatsSnapshot().ActiveTotalConns == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := gw.StatsSnapshot(); st.ActiveTotalConns != 0 {
		t.Fatalf("expected ActiveTotalConns=0 after connections closed, got %d", st.ActiveTotalConns)
	}
}

// 场景补强：验证 IPv4 / IPv6 协议行为控制（ipv4_only、dual-stack ipv4_preferred、ipv6_only）。
func TestStrictGateway_IPVersionBehaviorControl(t *testing.T) {
	upstream := newMockUpstreamResolver()
	cfg := baseStrictConfig()
	cfg.Network.GatewayIPv6 = "fd00:1::53"
	cfg.Network.IPMode = gateway.IPModeIPv4Preferred

	gw, err := gateway.New(cfg, gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	handler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())

	// 双栈模式：白名单域名同时返回 A 与 AAAA
	aResp := queryDNSWithClient(handler, "192.168.1.99", "github.com", dns.TypeA)
	if aResp.Rcode != dns.RcodeSuccess || len(aResp.Answer) != 1 {
		t.Fatalf("dual-stack expected A record, got %+v", aResp)
	}
	aaaaResp := queryDNSWithClient(handler, "192.168.1.99", "github.com", dns.TypeAAAA)
	if aaaaResp.Rcode != dns.RcodeSuccess || len(aaaaResp.Answer) != 1 {
		t.Fatalf("dual-stack expected AAAA record, got %+v", aaaaResp)
	}
	if rec, ok := aaaaResp.Answer[0].(*dns.AAAA); !ok || rec.AAAA.String() != "fd00:1::53" {
		t.Fatalf("unexpected AAAA answer: %v", aaaaResp.Answer[0])
	}

	// 热切换为 ipv6_only：A 返回 NODATA，AAAA 返回网关 IPv6
	cfgV6Only := cfg.Clone()
	cfgV6Only.Network.IPMode = gateway.IPModeIPv6Only
	if err := gw.ApplyConfig(cfgV6Only); err != nil {
		t.Fatalf("ApplyConfig ipv6_only failed: %v", err)
	}
	aOnly := queryDNSWithClient(handler, "192.168.1.99", "github.com", dns.TypeA)
	if aOnly.Rcode != dns.RcodeSuccess || len(aOnly.Answer) != 0 {
		t.Fatalf("ipv6_only expected NODATA for A, got %+v", aOnly)
	}
	aaaaOnly := queryDNSWithClient(handler, "192.168.1.99", "github.com", dns.TypeAAAA)
	if aaaaOnly.Rcode != dns.RcodeSuccess || len(aaaaOnly.Answer) != 1 {
		t.Fatalf("ipv6_only expected AAAA answer, got %+v", aaaaOnly)
	}
	if upstream.QueryCount() != 0 {
		t.Fatalf("IPv4/IPv6 DNS control leaked %d queries to upstream", upstream.QueryCount())
	}
}

// 场景 7：禁止访问本机及其他非公网目标地址（即便域名在白名单内，也必须拦截）。
func TestStrictGateway_BlockNonPublicDestinations(t *testing.T) {
	nonPublicTargets := []string{
		"127.0.0.1",
		"192.168.1.1",
		"192.168.1.53", // 网关自身 LAN IP
		"10.0.0.1",
		"172.16.0.1",
		"169.254.169.254",
		"100.64.0.1",
	}

	upstream := newMockUpstreamResolver()
	dialer := newMappedLocalDialer()
	cfg := baseStrictConfig()
	gw, err := gateway.New(cfg,
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()
	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
	}

	for _, targetIP := range nonPublicTargets {
		upstream.SetA("github.com", targetIP)

		// HTTP 代理必须拦截且不得拨号
		resp, err := httpClient.Get("http://github.com/secret")
		if err != nil {
			t.Fatalf("HTTP test for %s transport error: %v", targetIP, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("non-public HTTP target %s expected 502 (blocked before dial), got %d", targetIP, resp.StatusCode)
		}

		// HTTPS 代理必须拦截并断连且不得拨号
		tlsConn, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial https proxy failed: %v", err)
		}
		clientTLS := tls.Client(tlsConn, &tls.Config{ServerName: "github.com", InsecureSkipVerify: true})
		_ = clientTLS.SetDeadline(time.Now().Add(2 * time.Second))
		if err := clientTLS.Handshake(); err == nil {
			t.Fatalf("non-public HTTPS target %s must not complete handshake", targetIP)
		}
		_ = clientTLS.Close()
	}

	// 关键断言：任何非公网目标都绝不能到达底层 Dialer！
	if hits := dialer.DialCount(); hits != 0 {
		t.Fatalf("SSRF PROTECTION BREACH: dialer was invoked %d times for non-public targets", hits)
	}

	// 验证审计日志记录了 private_target_blocked / self_target_blocked
	blockedLogs := gw.LogStore().Query(logging.Filter{Action: policy.ActionDeny})
	foundPrivate := false
	foundSelf := false
	for _, entry := range blockedLogs {
		if entry.Reason == policy.ReasonPrivateTargetBlocked {
			foundPrivate = true
		}
		if entry.Reason == policy.ReasonSelfTargetBlocked {
			foundSelf = true
		}
	}
	if !foundPrivate || !foundSelf {
		t.Fatalf("expected both private_target_blocked (%v) and self_target_blocked (%v) in access logs", foundPrivate, foundSelf)
	}
}

// 场景 8：配置缺失时拒绝启动，严禁回退原版开放代理。
func TestStrictGateway_MissingConfigRefusesToStartOpenProxy(t *testing.T) {
	// 1. API 层验证
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	if _, err := gateway.NewFromFile(missingPath); err == nil {
		t.Fatal("NewFromFile must fail when config file does not exist")
	}

	// 2. CLI 子进程实测验证：--strict-gateway 缺失配置必须非零退出
	binPath := filepath.Join(t.TempDir(), "sniproxy-test.exe")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/sniproxy")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build sniproxy binary: %v\n%s", err, string(out))
	}

	for _, args := range [][]string{
		{"--strict-gateway"},
		{"--strict-gateway", "--gateway-config", missingPath},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, binPath, args...)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			t.Fatalf("sniproxy %v must exit with error on missing config, output:\n%s", args, string(out))
		}
		if !strings.Contains(string(out), "refusing") && !strings.Contains(string(out), "strict gateway") {
			t.Fatalf("expected explicit fail-closed message for %v, got:\n%s", args, string(out))
		}
	}
}

// 场景 9：空白名单时拒绝全部 DNS、HTTP、HTTPS 请求。
func TestStrictGateway_EmptyWhitelistDeniesAll(t *testing.T) {
	upstream := newMockUpstreamResolver()
	cfg := baseStrictConfig()
	cfg.Domains = nil // 空白名单

	gw, err := gateway.New(cfg, gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("gateway.New with empty whitelist should succeed in fail-closed state: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// DNS 拒绝且上游查询为 0
	dnsHandler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())
	resp := queryDNSWithClient(dnsHandler, "192.168.1.99", "github.com", dns.TypeA)
	if resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
		t.Fatalf("empty whitelist DNS expected NXDOMAIN, got %+v", resp)
	}
	if upstream.QueryCount() != 0 {
		t.Fatalf("empty whitelist DNS leaked to upstream")
	}

	// HTTP 拒绝
	httpHandler := sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil)
	req := httptest.NewRequest(http.MethodGet, "http://github.com/", nil)
	req.RemoteAddr = "192.168.1.99:12345"
	rec := httptest.NewRecorder()
	httpHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty whitelist HTTP expected 403, got %d", rec.Code)
	}

	// HTTPS 拒绝
	httpsProxyAddr, stopHTTPS := startLocalHTTPSProxy(t, gw.SNIProxyConfig())
	defer stopHTTPS()
	c, err := net.DialTimeout("tcp", httpsProxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	tc := tls.Client(c, &tls.Config{ServerName: "github.com", InsecureSkipVerify: true})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tc.Handshake(); err == nil {
		t.Fatalf("empty whitelist HTTPS must be rejected")
	}
	_ = tc.Close()

	// 日志原因应为 domain_whitelist_empty
	logs := gw.LogStore().Query(logging.Filter{Reason: policy.ReasonEmptyWhitelist})
	if len(logs) < 3 {
		t.Fatalf("expected at least 3 domain_whitelist_empty log entries (DNS/HTTP/HTTPS), got %d", len(logs))
	}
}

// 场景 10：配置热加载失败时不得扩大访问权限，保留原有生效规则。
func TestStrictGateway_FailedReloadNeverExpandsAccess(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.yaml")

	validYAML := `
mode: strict
network:
  gateway_ipv4: "192.168.1.53"
  bind_dns_udp: "127.0.0.1:0"
  bind_http: "127.0.0.1:0"
  bind_https: "127.0.0.1:0"
  ip_mode: "ipv4_only"
  upstream_dns: "udp://127.0.0.1:5353"
clients:
  - id: "ps5"
    cidr: "192.168.1.99"
    enabled: true
domains:
  - id: "ok"
    pattern: "allowed.example.com"
    match_type: "exact"
    enabled: true
`
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	upstream := newMockUpstreamResolver()
	gw, err := gateway.NewFromFile(cfgPath, gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("NewFromFile failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// 破坏配置文件内容并尝试热加载
	for _, broken := range []string{
		":::broken_yaml:::[",
		"mode: open\nnetwork:\n  gateway_ipv4: 192.168.1.53\n",
		"mode: strict\nnetwork:\n  gateway_ipv4: 192.168.1.53\n  bind_dns_udp: 127.0.0.1:0\n  bind_https: 127.0.0.1:0\n  upstream_dns: udp://127.0.0.1:5353\ndomains:\n  - pattern: '*bad*.com'\n    match_type: wildcard\n    enabled: true\n",
	} {
		if err := os.WriteFile(cfgPath, []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gw.ReloadFromFile(); err == nil {
			t.Fatalf("ReloadFromFile must fail for broken config")
		}
	}

	dnsHandler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())
	if r := queryDNSWithClient(dnsHandler, "192.168.1.99", "allowed.example.com", dns.TypeA); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("existing allowed domain should remain allowed after failed reload, got %+v", r)
	}
	if r := queryDNSWithClient(dnsHandler, "192.168.1.99", "forbidden.example.com", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("forbidden domain must remain denied after failed reload, got %+v", r)
	}
	if st := gw.StatsSnapshot(); st.LastReloadError == "" {
		t.Fatalf("expected LastReloadError to be recorded")
	}
}

// 场景 11：上游 DNS 故障时不得解除限制或降级放行。
func TestStrictGateway_UpstreamDNSFailureMaintainsIsolation(t *testing.T) {
	upstream := newMockUpstreamResolver()
	upstream.SetFailAll(true) // 模拟上游 DNS 完全故障

	dialer := newMappedLocalDialer()
	cfg := baseStrictConfig()
	gw, err := gateway.New(cfg,
		gateway.WithUpstreamResolverOverride(upstream),
		gateway.WithDialerOverride(dialer),
	)
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// 非白名单域名依然在本地直接拒答且不发往上游
	dnsHandler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())
	if r := queryDNSWithClient(dnsHandler, "192.168.1.99", "blocked.example.org", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN during upstream outage, got %+v", r)
	}
	if upstream.QueryCount() != 0 {
		t.Fatalf("non-whitelisted DNS queried upstream during outage")
	}

	// 白名单域名在代理层因上游 DNS 故障返回 502/断连，绝不降级放行或直连
	httpProxy := httptest.NewServer(sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil))
	defer httpProxy.Close()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(httpProxy.URL, "http://"))
			},
		},
	}
	resp, err := client.Get("http://github.com/")
	if err != nil {
		t.Fatalf("HTTP error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 during upstream DNS outage, got %d", resp.StatusCode)
	}
	if dialer.DialCount() != 0 {
		t.Fatalf("dialer must not be invoked when upstream DNS fails")
	}

	failLogs := gw.LogStore().Query(logging.Filter{Reason: policy.ReasonUpstreamDNSFailed})
	if len(failLogs) == 0 {
		t.Fatalf("expected upstream_dns_failed log entry")
	}
}

// 场景 12 & 13：热更新过程零临时放行 + 多客户端高并发稳定性与活动连接准确归零。
func TestStrictGateway_ConcurrentClientsAndHotReloadStability(t *testing.T) {
	upstream := newMockUpstreamResolver()
	cfgA := baseStrictConfig()
	cfgB := baseStrictConfig()
	cfgB.Domains = []policy.DomainRule{
		{ID: "alt", Pattern: "alt.example.net", MatchType: policy.MatchExact, Enabled: true},
	}

	gw, err := gateway.New(cfgA, gateway.WithUpstreamResolverOverride(upstream))
	if err != nil {
		t.Fatalf("gateway.New failed: %v", err)
	}
	defer func() { _ = gw.Close() }()

	dnsHandler := sniproxy.NewDNSHandler(gw.SNIProxyConfig(), zerolog.Nop())
	httpHandler := sniproxy.NewHTTPHandler(gw.SNIProxyConfig(), zerolog.Nop(), nil)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	var violations atomic.Int64

	// 8 个并发客户端（4 个授权客户端、4 个未授权客户端）持续混合请求
	for i := 0; i < 8; i++ {
		wg.Add(1)
		clientIP := "192.168.1.99"
		authorized := i < 4
		if !authorized {
			clientIP = fmt.Sprintf("192.168.1.%d", 150+i)
		}
		go func(ip string, isAuth bool) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					// 1. 永远禁止的域名在任何热更新瞬间都不得放行
					r := queryDNSWithClient(dnsHandler, ip, "never-allowed.example.org", dns.TypeA)
					if r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
						violations.Add(1)
					}
					// 2. 未授权客户端查询任何域名在任何瞬间都不得放行
					if !isAuth {
						r2 := queryDNSWithClient(dnsHandler, ip, "github.com", dns.TypeA)
						if r2.Rcode != dns.RcodeRefused {
							violations.Add(1)
						}
					}
					// 3. 并发 HTTP 拒绝路径稳定性与连接计数校验
					req := httptest.NewRequest(http.MethodGet, "http://never-allowed.example.org/", nil)
					req.RemoteAddr = ip + ":40000"
					rec := httptest.NewRecorder()
					httpHandler(rec, req)
					if rec.Code != http.StatusForbidden {
						violations.Add(1)
					}
				}
			}
		}(clientIP, authorized)
	}

	// 连续 120 次热更新（交替有效切换与非法配置）
	for i := 0; i < 120; i++ {
		switch i % 3 {
		case 0:
			if err := gw.ApplyConfig(cfgA); err != nil {
				t.Errorf("ApplyConfig cfgA failed: %v", err)
			}
		case 1:
			if err := gw.ApplyConfig(cfgB); err != nil {
				t.Errorf("ApplyConfig cfgB failed: %v", err)
			}
		case 2:
			bad := baseStrictConfig()
			bad.Mode = "open"
			_ = gw.ApplyConfig(bad)
		}
	}

	close(stop)
	wg.Wait()

	if v := violations.Load(); v != 0 {
		t.Fatalf("detected %d temporary allow / authorization violations during concurrent hot reload", v)
	}
	if upstream.QueryCount() != 0 {
		t.Fatalf("concurrent denied requests leaked %d queries to upstream DNS", upstream.QueryCount())
	}
	st := gw.StatsSnapshot()
	if st.ActiveTotalConns != 0 {
		t.Fatalf("expected ActiveTotalConns=0 after concurrent stress test, got %d", st.ActiveTotalConns)
	}
	if st.ReloadCount != 80 {
		t.Fatalf("expected 80 successful reloads (out of 120 attempts with 40 invalid), got %d", st.ReloadCount)
	}
}
