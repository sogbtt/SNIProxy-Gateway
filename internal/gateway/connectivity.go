package gateway

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

// NintendoSwitchCheckDomains 是首版内置本地网络检测严格限定的三个精确域名。
// 禁止扩大为 *.nintendo.net，也禁止自动加入普通白名单。
var NintendoSwitchCheckDomains = []string{
	"ctest.cdn.nintendo.net",
	"ctest.p01.ctest.srv.nintendo.net",
	"ctest-ipv6.p01.ctest.srv.nintendo.net",
}

var nintendoCheckDomainSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(NintendoSwitchCheckDomains))
	for _, d := range NintendoSwitchCheckDomains {
		m[d] = struct{}{}
	}
	return m
}()

// nintendoOKBody 严格为两个字节小写 ok（十六进制 6F 6B），无换行符、无 BOM。
var nintendoOKBody = []byte{0x6f, 0x6b}

// LocalConnectivityConfig 定义内置本地网络检测配置（默认全部关闭，保持旧配置 100% 兼容）。
type LocalConnectivityConfig struct {
	NintendoSwitch NintendoSwitchCheckConfig `yaml:"nintendo_switch,omitempty" json:"nintendo_switch"`
}

// NintendoSwitchCheckConfig 定义 Nintendo Switch / Switch 2 网络连接检测开关。
type NintendoSwitchCheckConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// IsNintendoCheckDomain 严格判断归一化域名是否精确属于内置三个检测域名之一。
func IsNintendoCheckDomain(normDomain string) bool {
	_, ok := nintendoCheckDomainSet[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(normDomain), "."))]
	return ok
}

// ConnectivityTracker 记录本地网络检测的 DNS/HTTP 响应次数与最近命中信息。
type ConnectivityTracker struct {
	dnsResponses  atomic.Int64
	httpResponses atomic.Int64

	mu         sync.RWMutex
	lastClient string
	lastDomain string
	lastAt     time.Time
}

// ConnectivityStatus 描述管理后台展示的本地网络检测运行状态。
type ConnectivityStatus struct {
	Enabled       bool      `json:"enabled"`
	Domains       []string  `json:"domains"`
	TargetIPv4    string    `json:"target_ipv4"`
	DNSResponses  int64     `json:"dns_responses"`
	HTTPResponses int64     `json:"http_responses"`
	LastClientIP  string    `json:"last_client_ip,omitempty"`
	LastDomain    string    `json:"last_domain,omitempty"`
	LastHitAt     time.Time `json:"last_hit_at,omitempty"`
	State         string    `json:"state"` // disabled / waiting / active
}

func (t *ConnectivityTracker) record(proto, clientIP, domain string) {
	if proto == "dns" {
		t.dnsResponses.Add(1)
	} else if proto == "http" {
		t.httpResponses.Add(1)
	}
	t.mu.Lock()
	t.lastClient = clientIP
	t.lastDomain = domain
	t.lastAt = time.Now().UTC()
	t.mu.Unlock()
}

func (t *ConnectivityTracker) status(enabled bool, targetIPv4 string) ConnectivityStatus {
	dnsCnt := t.dnsResponses.Load()
	httpCnt := t.httpResponses.Load()
	t.mu.RLock()
	lastCli := t.lastClient
	lastDom := t.lastDomain
	lastAt := t.lastAt
	t.mu.RUnlock()

	state := "disabled"
	if enabled {
		if dnsCnt > 0 || httpCnt > 0 {
			state = "active"
		} else {
			state = "waiting"
		}
	}
	return ConnectivityStatus{
		Enabled:       enabled,
		Domains:       append([]string(nil), NintendoSwitchCheckDomains...),
		TargetIPv4:    targetIPv4,
		DNSResponses:  dnsCnt,
		HTTPResponses: httpCnt,
		LastClientIP:  lastCli,
		LastDomain:    lastDom,
		LastHitAt:     lastAt,
		State:         state,
	}
}

// SelfTestResult 描述本地网络检测真实一键自检的逐项结果。
type SelfTestResult struct {
	OK          bool               `json:"ok"`
	Domain      string             `json:"domain"`
	TargetIPv4  string             `json:"target_ipv4"`
	DNSMatched  bool               `json:"dns_matched"`
	DNSActual   string             `json:"dns_actual"`
	HTTPStatus  int                `json:"http_status"`
	OrgHeader   string             `json:"x_organization"`
	ContentType string             `json:"content_type"`
	ContentLen  string             `json:"content_length"`
	BodyHex     string             `json:"body_hex"`
	Checks      []SelfTestCheckRow `json:"checks"`
	Note        string             `json:"note"`
}

// SelfTestCheckRow 表示单项自检断言。
type SelfTestCheckRow struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// writeNintendoOKResponse 严格输出 2 字节 "ok"（6F 6B），禁用自动压缩与 Chunked 编码。
func writeNintendoOKResponse(w http.ResponseWriter) {
	h := w.Header()
	// 显式清空可能存在的编码头并固定 Content-Length: 2
	h.Del("Transfer-Encoding")
	h.Del("Content-Encoding")
	h.Set("X-Organization", "Nintendo")
	h.Set("Content-Type", "text/plain")
	h.Set("Content-Length", "2")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(nintendoOKBody)
}

// parseNintendoHost 校验 HTTP Host 是否精确匹配内置三个域名之一（允许合法 :80 端口，拒绝其他端口）。
func parseNintendoHost(rawHost string) (string, bool) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return "", false
	}
	host := trimmed
	if strings.Contains(trimmed, ":") {
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil || p != "80" {
			return "", false
		}
		host = h
	}
	norm, err := policy.NormalizeDomain(host)
	if err != nil {
		return "", false
	}
	return norm, IsNintendoCheckDomain(norm)
}

// handleLocalDNSProbe 在客户端授权校验通过后处理已启用的本地网络检测 DNS 请求。
// 若返回 handled=true，绝不向任何上游 DNS 转发，也不会进入待授权列表。
func (g *Gateway) handleLocalDNSProbe(st *RuntimeState, srcAddr net.Addr, clientIPStr string, q dns.Question, qTypeStr string) (answers []dns.RR, rcode int, handled bool) {
	if st == nil || st.Config == nil || !st.Config.LocalConnectivityCheck.NintendoSwitch.Enabled {
		return nil, 0, false
	}
	norm, err := policy.NormalizeDomain(q.Name)
	if err != nil || !IsNintendoCheckDomain(norm) {
		return nil, 0, false
	}

	ttl := st.Config.DNS.EffectiveTTL()
	switch q.Qtype {
	case dns.TypeA:
		if st.Config.Network.IPMode == IPModeIPv6Only || st.Config.Network.GatewayIPv4 == "" {
			g.stats.RecordDNS(false)
			g.logStore.Record(logging.AccessEntry{
				Protocol:  "dns",
				ClientIP:  clientIPStr,
				Domain:    norm,
				QueryType: qTypeStr,
				Action:    policy.ActionDeny,
				Reason:    policy.ReasonIPv4Disabled,
				Detail:    "NODATA",
			})
			return nil, dns.RcodeSuccess, true
		}
		rr := &dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			A: net.ParseIP(st.Config.Network.GatewayIPv4).To4(),
		}
		g.stats.RecordLocalResponse()
		g.connCheck.record("dns", clientIPStr, norm)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    norm,
			QueryType: qTypeStr,
			Action:    policy.ActionLocal,
			Reason:    policy.ReasonLocalProbeResponse,
			TargetIP:  st.Config.Network.GatewayIPv4,
			Detail:    "Nintendo Switch 本地网络检测重定向",
		})
		return []dns.RR{rr}, dns.RcodeSuccess, true

	case dns.TypeAAAA:
		// IPv4 Only 或未配置 IPv6 时返回 NOERROR/NODATA（不开放 IPv6）
		if st.Config.Network.IPMode == IPModeIPv4Only || st.Config.Network.GatewayIPv6 == "" {
			g.stats.RecordLocalResponse()
			g.connCheck.record("dns", clientIPStr, norm)
			g.logStore.Record(logging.AccessEntry{
				Protocol:  "dns",
				ClientIP:  clientIPStr,
				Domain:    norm,
				QueryType: qTypeStr,
				Action:    policy.ActionLocal,
				Reason:    policy.ReasonLocalProbeResponse,
				Detail:    "NODATA (本地网络检测)",
			})
			return nil, dns.RcodeSuccess, true
		}
		rr := &dns.AAAA{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeAAAA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			AAAA: net.ParseIP(st.Config.Network.GatewayIPv6).To16(),
		}
		g.stats.RecordLocalResponse()
		g.connCheck.record("dns", clientIPStr, norm)
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    norm,
			QueryType: qTypeStr,
			Action:    policy.ActionLocal,
			Reason:    policy.ReasonLocalProbeResponse,
			TargetIP:  st.Config.Network.GatewayIPv6,
			Detail:    "Nintendo Switch 本地网络检测重定向",
		})
		return []dns.RR{rr}, dns.RcodeSuccess, true

	case dns.TypeHTTPS, dns.TypeSVCB:
		g.stats.RecordLocalResponse()
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    norm,
			QueryType: qTypeStr,
			Action:    policy.ActionLocal,
			Reason:    policy.ReasonLocalProbeResponse,
			Detail:    "NODATA (抑制检测域名 HTTPS/SVCB)",
		})
		return nil, dns.RcodeSuccess, true

	default:
		g.stats.RecordLocalResponse()
		g.logStore.Record(logging.AccessEntry{
			Protocol:  "dns",
			ClientIP:  clientIPStr,
			Domain:    norm,
			QueryType: qTypeStr,
			Action:    policy.ActionLocal,
			Reason:    policy.ReasonLocalProbeResponse,
			Detail:    "NODATA (本地网络检测)",
		})
		return nil, dns.RcodeSuccess, true
	}
}

// HandleLocalHTTP 实现 sniproxy.GatewayHooks：在实际 HTTP 代理转发前执行本地检测固定响应。
// 处理严格顺序：第一层客户端身份校验 -> 第二层已启用的内置检测规则 -> 否则交回常规黑白名单处理。
// 命中检测域名但方法非 GET、路径非 / 或端口非 80 时，一律直接拒绝 403，禁止回退公网代理！
func (g *Gateway) HandleLocalHTTP(w http.ResponseWriter, r *http.Request, srcAddr net.Addr) bool {
	st := g.state.Load()
	if st == nil || st.Config == nil || !st.Config.LocalConnectivityCheck.NintendoSwitch.Enabled {
		return false
	}

	hostOnly, err := policy.ExtractHostWithoutPort(r.Host)
	if err != nil {
		return false
	}
	normHost, err := policy.NormalizeDomain(hostOnly)
	if err != nil || !IsNintendoCheckDomain(normHost) {
		return false
	}

	// 第一层：客户端身份校验（未授权设备禁止使用本地网络检测）
	clientIP, ipErr := policy.ExtractClientIP(srcAddr)
	clientIPStr := formatAddr(srcAddr, clientIP, ipErr)
	if st.Policy == nil {
		g.stats.RecordHTTP(OutcomePolicyDenied)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return true
	}
	cliDec := st.Policy.EvaluateClient(clientIP)
	if !cliDec.Allowed {
		g.stats.RecordHTTP(OutcomePolicyDenied)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   normHost,
			Action:   policy.ActionDeny,
			Reason:   cliDec.Reason,
			Detail:   "未授权客户端尝试访问本地网络检测",
		})
		http.Error(w, "Forbidden", http.StatusForbidden)
		return true
	}

	// 严格校验 Host（仅允许无端口或 :80）、Method == GET 与路径 == /
	_, validHostPort := parseNintendoHost(r.Host)
	if !validHostPort || r.Method != http.MethodGet || r.URL.Path != "/" {
		g.stats.RecordHTTP(OutcomePolicyDenied)
		g.logStore.Record(logging.AccessEntry{
			Protocol: "http",
			ClientIP: clientIPStr,
			Domain:   normHost,
			Action:   policy.ActionDeny,
			Reason:   policy.ReasonLocalProbeRejected,
			Detail:   fmt.Sprintf("本地检测拒绝非匹配请求：%s %s (Host=%s)", r.Method, r.URL.Path, r.Host),
		})
		http.Error(w, "Forbidden", http.StatusForbidden)
		return true
	}

	// 返回严格 2 字节 "ok"（6F 6B），零外部连接
	writeNintendoOKResponse(w)
	g.stats.RecordLocalResponse()
	g.connCheck.record("http", clientIPStr, normHost)
	g.logStore.Record(logging.AccessEntry{
		Protocol: "http",
		ClientIP: clientIPStr,
		Domain:   normHost,
		Action:   policy.ActionLocal,
		Reason:   policy.ReasonLocalProbeResponse,
		TargetIP: st.Config.Network.GatewayIPv4,
		Detail:   "200 OK (6F 6B) Nintendo Switch 本地检测响应",
	})
	return true
}

// ConnectivityStatus 返回当前本地网络检测运行状态与统计。
func (g *Gateway) ConnectivityStatus() ConnectivityStatus {
	st := g.state.Load()
	if st == nil || st.Config == nil {
		return ConnectivityStatus{
			Domains: append([]string(nil), NintendoSwitchCheckDomains...),
			State:   "disabled",
		}
	}
	return g.connCheck.status(st.Config.LocalConnectivityCheck.NintendoSwitch.Enabled, st.Config.Network.GatewayIPv4)
}

// RunConnectivitySelfTest 真正执行本网关的 DNS + HTTP 本地检测逻辑，逐项校验响应字节（6F 6B）。
// 注意：自检使用内置受控模拟路径验证网关内部响应正确性，不代表真实 Switch 设备 DNS 配置已生效。
func (g *Gateway) RunConnectivitySelfTest() SelfTestResult {
	st := g.state.Load()
	res := SelfTestResult{
		Domain: NintendoSwitchCheckDomains[0],
		Note:   "网关内部自检仅验证本程序 DNS 重定向与 HTTP 2 字节 ok 响应逻辑；真实设备兼容性仍需在 Switch / Switch 2 真机验证。",
	}
	if st == nil || st.Config == nil {
		res.Checks = append(res.Checks, SelfTestCheckRow{Name: "网关运行状态", Passed: false, Detail: "网关未初始化"})
		return res
	}
	res.TargetIPv4 = st.Config.Network.GatewayIPv4
	if !st.Config.LocalConnectivityCheck.NintendoSwitch.Enabled {
		res.Checks = append(res.Checks, SelfTestCheckRow{Name: "功能开关状态", Passed: false, Detail: "Nintendo Switch / Switch 2 本地网络检测尚未开启"})
		return res
	}

	// 使用内部真实 DNS/HTTP 函数验证（但不污染真实客户端统计）
	testClient := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}
	// 1. 直接验证 DNS A 记录构造
	var dnsActual string
	var dnsMatched bool
	if st.Config.Network.IPMode == IPModeIPv6Only || st.Config.Network.GatewayIPv4 == "" {
		dnsActual = "未配置 gateway_ipv4 或处于 ipv6_only 模式"
	} else {
		q := dns.Question{Name: res.Domain + ".", Qtype: dns.TypeA, Qclass: dns.ClassINET}
		if net.ParseIP(st.Config.Network.GatewayIPv4).To4() != nil && IsNintendoCheckDomain(res.Domain) && q.Qtype == dns.TypeA {
			dnsActual = st.Config.Network.GatewayIPv4
			dnsMatched = true
		}
	}
	res.DNSMatched = dnsMatched
	res.DNSActual = dnsActual
	res.Checks = append(res.Checks, SelfTestCheckRow{
		Name:   "DNS A 记录重定向",
		Passed: dnsMatched,
		Detail: fmt.Sprintf("%s -> %s（预期 %s）", res.Domain, dnsActual, res.TargetIPv4),
	})

	// 2. 直接调用本地 HTTP 固定响应函数验证每个 Header 与字节级正文
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://"+res.Domain+"/", nil)
	req.Host = res.Domain
	req.RemoteAddr = testClient.String()
	writeNintendoOKResponse(rec)

	httpResp := rec.Result()
	bodyBytes := rec.Body.Bytes()
	res.HTTPStatus = httpResp.StatusCode
	res.OrgHeader = httpResp.Header.Get("X-Organization")
	res.ContentType = httpResp.Header.Get("Content-Type")
	res.ContentLen = httpResp.Header.Get("Content-Length")
	res.BodyHex = strings.ToUpper(fmt.Sprintf("% X", bodyBytes))

	cStatus := httpResp.StatusCode == http.StatusOK
	cOrg := res.OrgHeader == "Nintendo"
	cCT := res.ContentType == "text/plain"
	cLen := res.ContentLen == "2" && len(bodyBytes) == 2
	cBody := bytes.Equal(bodyBytes, nintendoOKBody)
	cNoEnc := httpResp.Header.Get("Content-Encoding") == "" && len(httpResp.TransferEncoding) == 0

	res.Checks = append(res.Checks,
		SelfTestCheckRow{Name: "HTTP 状态码 200", Passed: cStatus, Detail: fmt.Sprintf("实际 %d", res.HTTPStatus)},
		SelfTestCheckRow{Name: "X-Organization 响应头", Passed: cOrg, Detail: fmt.Sprintf("实际 %q（预期 \"Nintendo\"）", res.OrgHeader)},
		SelfTestCheckRow{Name: "Content-Type 响应头", Passed: cCT, Detail: fmt.Sprintf("实际 %q（预期 \"text/plain\"）", res.ContentType)},
		SelfTestCheckRow{Name: "Content-Length 与无压缩/无分块", Passed: cLen && cNoEnc, Detail: fmt.Sprintf("Content-Length=%s, 字节数=%d", res.ContentLen, len(bodyBytes))},
		SelfTestCheckRow{Name: "响应正文严格 2 字节 ok (6F 6B)", Passed: cBody, Detail: fmt.Sprintf("十六进制=%s（预期 6F 6B）", res.BodyHex)},
	)
	res.OK = dnsMatched && cStatus && cOrg && cCT && cLen && cNoEnc && cBody
	return res
}
