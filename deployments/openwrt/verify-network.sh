#!/bin/sh
# SNIProxy-Gateway OpenWrt 真机部署网络与隔离验证脚本
# 当前状态：待在真实 OpenWrt + Docker + MOMO 宿主机上执行验证。
# 用法：sh verify-network.sh

set -eu

CONTAINER="${CONTAINER_NAME:-sniproxy-gateway}"
LAN_GATEWAY_IP="${LAN_GATEWAY_IP:-192.168.1.53}"
EGRESS_GW="${EGRESS_BRIDGE_GATEWAY:-172.28.0.1}"
ALLOWED_DOMAIN="${TEST_ALLOWED_DOMAIN:-github.com}"
BLOCKED_DOMAIN="${TEST_BLOCKED_DOMAIN:-example.invalid}"

echo "=== SNIProxy-Gateway 真机网络与隔离验证 ==="

echo "[1/6] 检查容器运行状态..."
docker ps --filter "name=^/${CONTAINER}$" --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"

echo ""
echo "[2/6] 检查容器双网卡地址与默认路由（预期 default via ${EGRESS_GW}）..."
docker exec "$CONTAINER" sh -c 'ip -o -4 addr show; echo "--- ROUTE ---"; ip route' 2>/dev/null || {
    echo "  [INFO] 若容器为 scratch 精简镜像无 ip/sh，改用 docker inspect 检查网络挂载："
    docker inspect "$CONTAINER" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} -> IP={{$v.IPAddress}} GW={{$v.Gateway}}{{"\n"}}{{end}}'
}

echo ""
echo "[3/6] 验证宿主机原有 dnsmasq(53) / LuCI(80/443) 未被容器抢占..."
if command -v ss >/dev/null 2>&1; then
    ss -lntup | grep -E ':(53|80|443)\b' | sed 's/^/  /' || true
fi

echo ""
echo "[4/6] 提示：从已授权局域网设备（例如 PS5 或白名单测试机）执行以下隔离测试..."
cat <<EOF
  # A. 白名单域名应返回隔离网关 LAN IP (${LAN_GATEWAY_IP})：
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} A +short
  # 预期输出: ${LAN_GATEWAY_IP}

  # B. IPv4-only 模式下 AAAA 应返回空（NODATA），HTTPS(Type65) 应返回空（抑制 QUIC）：
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} AAAA
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} HTTPS

  # C. 非白名单域名应返回 NXDOMAIN / REFUSED（0 Answer，且上游无查询）：
  dig @${LAN_GATEWAY_IP} ${BLOCKED_DOMAIN} A

  # D. 未授权局域网设备查询应返回 REFUSED：
  # (在未加入 clients 白名单的设备上执行 dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} A)

  # E. HTTPS SNI 透传与断点续传测试（在白名单设备上）：
  curl -I --resolve ${ALLOWED_DOMAIN}:443:${LAN_GATEWAY_IP} https://${ALLOWED_DOMAIN}/
EOF

echo ""
echo "[5/6] 检查最近 20 条容器日志（确认来源 IP 为真实局域网 IP，而非 ${EGRESS_GW}）..."
docker logs --tail 20 "$CONTAINER" || true

echo ""
echo "[6/6] Fail-Closed 断网回归提示："
echo "  执行 'docker stop ${CONTAINER}' 后，在受限设备（PS5）上验证无法访问外网且无法解析任何域名，"
echo "  确认完成后再执行 'docker start ${CONTAINER}' 恢复服务。"
