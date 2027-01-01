#!/bin/sh
# SNIProxy-Gateway OpenWrt 真机部署内核路由与隔离验证脚本
# 当前状态：待在真实 OpenWrt + Docker + MOMO 宿主机上执行验证。
# 特性：兼容 scratch 精简镜像（不依赖容器内 sh/ip），直接从 Linux 内核网络命名空间
#       （nsenter 或 /proc/<PID>/net/route）读取并严格校验真实默认路由。
#       绝不将 docker inspect 网络元数据当作默认路由验证成功！
# 用法：sh verify-network.sh

set -eu

CONTAINER="${CONTAINER_NAME:-sniproxy-gateway}"
LAN_GATEWAY_IP="${LAN_GATEWAY_IP:-192.168.1.53}"
EGRESS_GW="${EGRESS_BRIDGE_GATEWAY:-172.28.0.1}"
PS5_IP="${CLIENT_PS5_IP:-192.168.1.99}"
ALLOWED_DOMAIN="${TEST_ALLOWED_DOMAIN:-github.com}"
BLOCKED_DOMAIN="${TEST_BLOCKED_DOMAIN:-example.invalid}"

echo "=== SNIProxy-Gateway 真机内核路由与隔离验证 ==="

echo "[1/6] 检查容器运行状态与宿主 PID..."
RUNNING="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || echo "false")"
if [ "$RUNNING" != "true" ]; then
    echo "  [FAIL] 容器 ${CONTAINER} 未运行"
    exit 1
fi
PID="$(docker inspect -f '{{.State.Pid}}' "$CONTAINER")"
if [ -z "$PID" ] || [ "$PID" = "0" ]; then
    echo "  [FAIL] 无法获取容器 ${CONTAINER} 的有效宿主机 PID"
    exit 1
fi
echo "  [OK] 容器运行中，PID=${PID}"

echo ""
echo "[2/6] 从内核网络命名空间验证真实默认路由（预期 default via ${EGRESS_GW}）..."
ACTUAL_DEFAULT_GW=""
ACTUAL_DEFAULT_DEV=""

if command -v nsenter >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
    echo "  使用 nsenter -t ${PID} -n ip route 读取容器内核路由表："
    ROUTE_TABLE="$(nsenter -t "$PID" -n ip -4 route show)"
    echo "$ROUTE_TABLE" | sed 's/^/    /'
    ACTUAL_DEFAULT_GW="$(echo "$ROUTE_TABLE" | awk '$1=="default" && $2=="via" {print $3; exit}')"
    ACTUAL_DEFAULT_DEV="$(echo "$ROUTE_TABLE" | awk '$1=="default" && $2=="via" {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
    echo "  内核路由决策探测 (ip route get)："
    echo "    出网目标 1.1.1.1       -> $(nsenter -t "$PID" -n ip -4 route get 1.1.1.1 | head -n 1)"
    echo "    局域网客户端 ${PS5_IP} -> $(nsenter -t "$PID" -n ip -4 route get "${PS5_IP}" | head -n 1)"
elif [ -r "/proc/${PID}/net/route" ]; then
    echo "  使用内核文件 /proc/${PID}/net/route 解析容器真实路由表（兼容 scratch 镜像与 OpenWrt BusyBox）："
    # /proc/<pid>/net/route 列：Iface Destination Gateway Flags ...
    # 默认路由 Destination == 00000000，Gateway 为 8 位小端十六进制 IPv4；
    # 避免使用 GNU awk 专有函数 strtonum，改用纯 POSIX shell $((0x...)) 解码以兼容 OpenWrt BusyBox。
    DEFAULT_LINE="$(awk 'NR>1 && $2=="00000000" {print $1, $3; exit}' "/proc/${PID}/net/route")"
    if [ -n "$DEFAULT_LINE" ]; then
        ACTUAL_DEFAULT_DEV="$(echo "$DEFAULT_LINE" | awk '{print $1}')"
        GW_HEX="$(echo "$DEFAULT_LINE" | awk '{print $2}')"
        if [ "${#GW_HEX}" -eq 8 ]; then
            B1=$((0x$(echo "$GW_HEX" | cut -c7-8)))
            B2=$((0x$(echo "$GW_HEX" | cut -c5-6)))
            B3=$((0x$(echo "$GW_HEX" | cut -c3-4)))
            B4=$((0x$(echo "$GW_HEX" | cut -c1-2)))
            ACTUAL_DEFAULT_GW="${B1}.${B2}.${B3}.${B4}"
        fi
    fi
    echo "    解析结果: default via ${ACTUAL_DEFAULT_GW:-NONE} dev ${ACTUAL_DEFAULT_DEV:-NONE}"
else
    echo "  [FAIL] 既无 nsenter+ip，也无法读取 /proc/${PID}/net/route；无法验证容器真实默认路由！"
    echo "         （注意：docker inspect 仅显示静态网络挂载元数据，不能替代内核路由验证）"
    exit 1
fi

if [ "$ACTUAL_DEFAULT_GW" != "$EGRESS_GW" ]; then
    echo "  [FAIL] 容器默认路由异常！实际 default via '${ACTUAL_DEFAULT_GW:-NONE}' (dev=${ACTUAL_DEFAULT_DEV:-NONE})，预期 '${EGRESS_GW}'"
    echo "         若默认路由错误指向了 Macvlan 网关，请启用 docker-compose.gw-priority.yml 或检查网络字典序。"
    exit 1
fi
echo "  [PASS] 容器内核默认路由验证通过：default via ${ACTUAL_DEFAULT_GW} dev ${ACTUAL_DEFAULT_DEV}"

echo ""
echo "[3/6] 辅助展示容器双网卡挂载信息（仅核对双 IP 存在，不替代路由验证）..."
docker inspect "$CONTAINER" --format '{{range $k,$v := .NetworkSettings.Networks}}  {{$k}} -> IP={{$v.IPAddress}} GW={{$v.Gateway}}{{"\n"}}{{end}}'

echo ""
echo "[4/6] 验证宿主机原有 dnsmasq(53) / LuCI(80/443) 未被容器抢占..."
if command -v ss >/dev/null 2>&1; then
    ss -lntup | grep -E ':(53|80|443)\b' | sed 's/^/  /' || true
fi

echo ""
echo "[5/6] 在受限局域网客户端（${PS5_IP} 或白名单测试机）执行的隔离验证命令："
cat <<EOF
  # A. 白名单域名应返回隔离网关 LAN IP (${LAN_GATEWAY_IP})：
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} A +short
  # 预期输出: ${LAN_GATEWAY_IP}

  # B. IPv4-only 下 AAAA、HTTPS(Type65)、SVCB(Type64) 均应返回空（NODATA），且上游查询数为 0：
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} AAAA
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} HTTPS
  dig @${LAN_GATEWAY_IP} ${ALLOWED_DOMAIN} SVCB

  # C. 非白名单域名应返回 NXDOMAIN / REFUSED（0 Answer，且上游无任何查询）：
  dig @${LAN_GATEWAY_IP} ${BLOCKED_DOMAIN} A

  # D. HTTPS SNI 透传与断点续传测试（在白名单设备上）：
  curl -I --resolve ${ALLOWED_DOMAIN}:443:${LAN_GATEWAY_IP} https://${ALLOWED_DOMAIN}/
EOF

echo ""
echo "[6/6] 检查最近 20 条容器日志（确认记录的客户端来源 IP 为真实局域网 IP ${PS5_IP}，而非 ${EGRESS_GW}）..."
docker logs --tail 20 "$CONTAINER" || true
echo ""
echo "Fail-Closed 断网回归提示：执行 'docker stop ${CONTAINER}' 后确认受限设备无法直连外网，再 'docker start ${CONTAINER}' 恢复。"
