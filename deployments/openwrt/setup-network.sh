#!/bin/sh
# SNIProxy-Gateway OpenWrt 环境网络前置检查与参考脚本
# 安全原则：默认 --dry-run（仅检查与打印建议命令），绝不擅自修改 OpenWrt 全局网络或防火墙配置。
# 用法：
#   sh setup-network.sh                 # 仅执行只读检查与打印参考方案（默认）
#   sh setup-network.sh --check-only    # 同上

set -eu

LAN_IFACE="${OPENWRT_LAN_IFACE:-br-lan}"
LAN_SUBNET="${LAN_SUBNET:-192.168.1.0/24}"
LAN_ROUTER_IP="${LAN_ROUTER_IP:-192.168.1.1}"
LAN_GATEWAY_IP="${LAN_GATEWAY_IP:-192.168.1.53}"
PS5_IP="${CLIENT_PS5_IP:-192.168.1.99}"
EGRESS_SUBNET="${EGRESS_BRIDGE_SUBNET:-172.28.0.0/24}"
EGRESS_GW="${EGRESS_BRIDGE_GATEWAY:-172.28.0.1}"

echo "=== SNIProxy-Gateway OpenWrt 网络前置检查（只读模式，不修改系统配置）==="
echo "LAN 接口:        ${LAN_IFACE}"
echo "LAN 网段:        ${LAN_SUBNET} (主路由 ${LAN_ROUTER_IP})"
echo "隔离网关 LAN IP: ${LAN_GATEWAY_IP}"
echo "受限客户端 IP:   ${PS5_IP}"
echo "出网 Bridge 段:  ${EGRESS_SUBNET} (网关 ${EGRESS_GW})"
echo ""

echo "[1/4] 检查基础依赖命令..."
for cmd in ip docker nft; do
    if command -v "$cmd" >/dev/null 2>&1; then
        echo "  [OK] 找到命令: $cmd"
    else
        echo "  [WARN] 未找到命令: $cmd"
    fi
done

echo ""
echo "[2/4] 检查父接口 ${LAN_IFACE} 与 IP 冲突..."
if ip link show "$LAN_IFACE" >/dev/null 2>&1; then
    echo "  [OK] 存在父接口 ${LAN_IFACE}"
    ip -4 addr show dev "$LAN_IFACE" | sed 's/^/    /'
else
    echo "  [WARN] 未找到父接口 ${LAN_IFACE}，请确认 OpenWrt LAN 网桥名称"
fi

if ping -c 1 -W 1 "$LAN_GATEWAY_IP" >/dev/null 2>&1; then
    echo "  [WARN] ${LAN_GATEWAY_IP} 当前有主机响应，请确认未与其他局域网设备或 DHCP 冲突！"
else
    echo "  [OK] ${LAN_GATEWAY_IP} 当前无 ICMP 响应（仍需人工确认其不在 DHCP 动态池内）"
fi

echo ""
echo "[3/4] 检查宿主机 53/80/443 现有监听（确认部署后不应受影响）..."
if command -v ss >/dev/null 2>&1; then
    ss -lntup | grep -E ':(53|80|443)\b' || echo "  (无匹配)"
elif command -v netstat >/dev/null 2>&1; then
    netstat -lntup 2>/dev/null | grep -E ':(53|80|443)\b' || echo "  (无匹配)"
fi

echo ""
echo "[4/4] 参考部署与防火墙检查清单（需由管理员审阅后按需执行）："
cat <<EOF

1) 准备持久化目录与严格模式配置：
   mkdir -p /opt/sniproxy-gateway/data/config /opt/sniproxy-gateway/data/logs
   cp configs/gateway.example.yaml /opt/sniproxy-gateway/data/config/gateway.yaml
   # 按需编辑 gateway.yaml，确认：
   #   network.gateway_ipv4: "${LAN_GATEWAY_IP}"
   #   network.bind_dns_udp: "${LAN_GATEWAY_IP}:53"
   #   network.bind_dns_tcp: "${LAN_GATEWAY_IP}:53"
   #   network.bind_http:    "${LAN_GATEWAY_IP}:80"
   #   network.bind_https:   "${LAN_GATEWAY_IP}:443"

2) 启动单容器（Macvlan + Bridge 双网卡）：
   cd /opt/sniproxy-gateway
   docker compose -f deployments/docker/docker-compose.yml up -d

3) OpenWrt firewall4 / nftables 核对要点（保持既有隔离底线）：
   - 确认已禁止 ${PS5_IP} 转发至 WAN（IPv4 及 IPv6 均需限制），仅允许 LAN 内通信。
   - 在 MOMO 透明代理配置中将 ${PS5_IP} 与 ${LAN_GATEWAY_IP} 设为绕过/不劫持 DNS(53)。
   - 若网关采用 MOMO SOCKS5 出网，在 gateway.yaml 设置：
       upstream_socks5: "socks5://${EGRESS_GW}:<MOMO_SOCKS_PORT>"
     并在 firewall4 中仅放行 ${EGRESS_SUBNET} 访问宿主机该端口。

EOF
