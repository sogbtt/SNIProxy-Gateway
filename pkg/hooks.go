package sniproxy

import (
	"context"
	"net"
	"net/netip"

	"github.com/miekg/dns"
)

// GatewayHooks 定义严格白名单隔离网关与原版核心之间的低侵入扩展接口。
// 当 Config.GatewayHooks 为 nil 时，sniproxy 完全保持上游原版行为不变。
type GatewayHooks interface {
	// StrictMode 返回是否启用严格白名单隔离模式。
	StrictMode() bool

	// HandleDNS 在严格模式下完全接管 DNS 查询决策与响应构造，
	// 禁止未命中白名单的查询转发至任何上游 DNS。
	HandleDNS(srcAddr net.Addr, q dns.Question) (answers []dns.RR, rcode int)

	// AuthorizeHTTP 对 HTTP 代理请求执行来源客户端与 Host 域名二次校验。
	AuthorizeHTTP(srcAddr net.Addr, hostHeader string) (allowed bool, normalizedHost string, reason string)

	// DialHTTPUpstream 在严格模式下接管 HTTP 上游连接建立：
	// 强制通过网关独立上游 DNS 解析并对解析结果进行非公网地址拦截后拨号。
	DialHTTPUpstream(ctx context.Context, network, addr string, srcAddr net.Addr, hostHeader string) (net.Conn, error)

	// AuthorizeHTTPS 对 HTTPS/TLS 代理连接执行来源客户端与 SNI 二次校验。
	AuthorizeHTTPS(srcAddr net.Addr, sni string) (allowed bool, normalizedSNI string, reason string)

	// ResolveUpstreamIP 使用网关独立且支持热更新的上游 DNS 解析目标域名。
	ResolveUpstreamIP(domain string) (netip.Addr, error)

	// ValidateDestinationIP 校验上游解析出的目标 IP 是否允许访问（拦截本机、私网及网关自身地址）。
	ValidateDestinationIP(srcAddr net.Addr, proto, domain string, dstIP netip.Addr) error

	// RecordAccess 记录协议层的放行或拒绝审计日志。
	RecordAccess(proto string, srcAddr net.Addr, domain string, allowed bool, reason string, targetIP string, detail string)

	// TrackConnection 跟踪当前活动连接数，返回的 release 函数在连接结束时调用。
	TrackConnection(proto string) (release func())
}

type gatewayHTTPContextKey struct{}

type gatewayHTTPRequestMeta struct {
	srcAddr    net.Addr
	hostHeader string
}

func withGatewayHTTPMeta(ctx context.Context, srcAddr net.Addr, hostHeader string) context.Context {
	return context.WithValue(ctx, gatewayHTTPContextKey{}, gatewayHTTPRequestMeta{
		srcAddr:    srcAddr,
		hostHeader: hostHeader,
	})
}

func gatewayHTTPMetaFromContext(ctx context.Context) (net.Addr, string) {
	if ctx == nil {
		return nil, ""
	}
	if meta, ok := ctx.Value(gatewayHTTPContextKey{}).(gatewayHTTPRequestMeta); ok {
		return meta.srcAddr, meta.hostHeader
	}
	return nil, ""
}
