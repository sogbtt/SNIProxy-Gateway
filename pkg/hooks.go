package sniproxy

import (
	"context"
	"net"
	"net/http"

	"github.com/miekg/dns"
)

// GatewayHooks 定义严格白名单隔离网关与原版核心之间的低侵入扩展接口。
// 当 Config.GatewayHooks 为 nil 时，sniproxy 完全保持上游原版行为不变。
//
// 同一条请求或连接在 Begin* 阶段绑定单一不可变 RuntimeState 快照并存入 context，
// 后续解析、目标 IP 校验、拨号与完成统计全部复用该同版本快照，杜绝热更新期间混用新旧配置。
type GatewayHooks interface {
	// StrictMode 返回是否启用严格白名单隔离模式。
	StrictMode() bool

	// HandleDNS 在严格模式下完全接管 DNS 查询决策与响应构造，
	// 禁止未命中白名单的查询转发至任何上游 DNS。
	HandleDNS(srcAddr net.Addr, q dns.Question) (answers []dns.RR, rcode int)

	// HandleLocalHTTP 在 HTTP 代理转发前处理已启用的内置本地网络检测请求（例如 Nintendo ctest）。
	// 若已直接完成本地响应（含允许的 200 ok 或拒绝非 GET/非根路径的 403），返回 true，绝不进入上游代理。
	HandleLocalHTTP(w http.ResponseWriter, r *http.Request, srcAddr net.Addr) (handled bool)

	// BeginHTTPRequest 在 HTTP 请求入口加载单一快照并执行来源 IP 与 Host 二次校验。
	// 若允许，返回绑定该快照与追踪元数据的 reqCtx；若拒绝，已记录拒绝统计与日志。
	BeginHTTPRequest(ctx context.Context, srcAddr net.Addr, hostHeader string) (reqCtx context.Context, allowed bool, normalizedHost string, reason string)

	// RoundTripHTTP 使用 reqCtx 绑定的同版本 RuntimeState 专属 HTTP Transport 执行转发，
	// 确保不同配置版本之间绝不复用旧版本的 Keep-Alive 连接池，且始终使用同版本上游 DNS/SOCKS5/策略。
	RoundTripHTTP(reqCtx context.Context, req *http.Request) (*http.Response, error)

	// DialHTTPUpstream 在严格模式下接管 HTTP 出站拨号：
	// 使用 reqCtx 绑定的同版本上游 DNS 解析、校验非公网目标并经同版本 Dialer 建连。
	DialHTTPUpstream(ctx context.Context, network, addr string) (net.Conn, error)

	// CompleteHTTPRequest 在单次 HTTP RoundTrip 结束时（含 Keep-Alive 复用场景）精确完成一次请求统计与日志。
	CompleteHTTPRequest(ctx context.Context, err error)

	// RecordHTTPSPreAuthDeny 记录 HTTPS 握手前阶段的策略拒绝（例如 ClientHello 读取失败、缺少 SNI）。
	RecordHTTPSPreAuthDeny(srcAddr net.Addr, reason string, detail string)

	// BeginHTTPSConnection 在提取 SNI 后加载单一快照并执行来源 IP 与 SNI 二次校验。
	// 若允许，返回绑定该快照的 connCtx；若拒绝，已记录拒绝统计与日志。
	BeginHTTPSConnection(srcAddr net.Addr, sni string) (connCtx context.Context, allowed bool, normalizedSNI string, reason string)

	// ResolveAndDialHTTPS 使用 connCtx 绑定的同版本快照完成上游解析、非公网目标拦截与出站拨号，
	// 并在最终结果确定时记录恰好一次连接统计与审计日志。
	ResolveAndDialHTTPS(connCtx context.Context, lookupDomain string, port int) (conn net.Conn, targetIP string, err error)

	// TrackConnection 跟踪当前活动连接数，返回的 release 函数在连接结束时调用。
	TrackConnection(proto string) (release func())
}
