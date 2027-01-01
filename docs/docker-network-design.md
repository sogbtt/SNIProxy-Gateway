# OpenWrt + MOMO 环境 Docker 双网卡部署与网络设计方案

> **当前验证状态**：本方案已完成完整拓扑设计、路由推演、Compose 模板与内核路由验证脚本编写；因当前开发机（Windows）无 Docker 及真实 OpenWrt 宿主机，**所有真机网络、路由实测与 MOMO 共存项均标记为「待真机验证」**，且脚本均为只读检查，绝不擅自修改真实 OpenWrt、MOMO、Docker 或防火墙配置。

---

## 1. 部署目标与统一目录规范

- **宿主机环境**：OpenWrt 24.10.0 + Docker + firewall4 (nftables) + MOMO (sing-box) 透明代理长期运行。
- **统一持久化目录规范**（Compose、脚本、文档三处完全一致，支持通过 `GATEWAY_DATA_DIR` 覆盖）：
  - 宿主机配置目录：`/opt/sniproxy-gateway/config` → 容器内 `/etc/sniproxy-gateway`（主配置文件 `/etc/sniproxy-gateway/gateway.yaml`）
  - 宿主机日志目录：`/opt/sniproxy-gateway/logs` → 容器内 `/var/log/sniproxy-gateway`（滚动审计日志 `/var/log/sniproxy-gateway/access.jsonl`）
- **示例网络规划**（全部地址支持自定义）：
  - 主路由（OpenWrt 宿主机）：`192.168.1.1`（LAN 网桥 `br-lan`，`192.168.1.0/24`）
  - 隔离网关容器 LAN 入口 IP（Macvlan）：`192.168.1.53`（单 IP `ip_range: 192.168.1.53/32`，不与 `gateway: 192.168.1.1` 在 `aux_addresses` 重复预留）
  - 隔离网关容器独立出网 IP（Bridge）：`172.28.0.10`（网段 `172.28.0.0/24`，网关 `172.28.0.1` = 宿主机）
  - 受限客户端（PS5）：`192.168.1.99`

---

## 2. 方案对比与选型结论

| 网络模式 | 独立 LAN IP | 不占宿主机 53/80/443 | 保留客户端真实源 IP | 容器可正常经宿主机出网 | 结论 |
|---|---|---|---|---|---|
| `host` | 否 | 否（与 dnsmasq/LuCI 冲突） | 是 | 是 | 淘汰 |
| 单 `bridge` + `-p` 端口映射 | 否 | 否（占用宿主机端口） | 否（NAT 为网关 IP） | 是 | 淘汰 |
| 单 `macvlan` | 是 | 是 | 是 | **否**（内核禁止 Macvlan 与父接口 `br-lan` / `192.168.1.1` 直通） | 淘汰 |
| **Macvlan + Bridge 双网卡** | **是** | **是** | **是** | **是**（默认路由走 Bridge `172.28.0.1`） | **采用** |

---

## 3. Macvlan + Bridge 双网卡拓扑与默认路由保障

```mermaid
flowchart LR
    PS5["受限设备 PS5<br/>192.168.1.99<br/>DNS=192.168.1.53"]
    LAN["OpenWrt br-lan<br/>192.168.1.0/24<br/>(firewall4 禁止 PS5->WAN)"]

    subgraph Container["单容器：SNIProxy-Gateway (Strict Fail-Closed)"]
        ETH_LAN["Macvlan 网卡 (LAN 入口)<br/>192.168.1.53/24<br/>gw_priority=0 / 无默认路由<br/>监听: 53/udp, 53/tcp, 80, 443"]
        ENGINE["统一 RuntimeState 快照<br/>客户端白名单 + 域名白名单<br/>非白名单本地 NXDOMAIN/REFUSED<br/>非公网目标 IP 强制拦截"]
        ETH_OUT["Bridge 网卡 (默认出网)<br/>172.28.0.10/24<br/>gw_priority=100 / default via 172.28.0.1"]
        ETH_LAN --> ENGINE --> ETH_OUT
    end

    HOST_BR["OpenWrt Docker Bridge 网关<br/>172.28.0.1 (宿主机)"]
    MOMO["OpenWrt 出网路径<br/>方式A: WAN NAT 直出<br/>方式B: 经 Bridge 访问 MOMO SOCKS5"]
    INET["真实互联网目标服务器<br/>+ 独立上游 DNS"]

    PS5 -- "1. 二层直达(保留真实源IP 192.168.1.99)<br/>DNS / HTTP / HTTPS(SNI)" --> LAN
    LAN --> ETH_LAN
    ETH_LAN -- "2. 同网段直连回包<br/>(192.168.1.0/24 scope link)" --> PS5
    ETH_OUT -- "3. 仅白名单代理流量与独立上游DNS" --> HOST_BR
    HOST_BR --> MOMO --> INET
```

### 3.1 新旧版本 Docker 默认路由控制策略

1. **Docker Engine >= 28.0.0（API >= 1.48）且 Docker Compose >= v2.33.1（显式 `gw_priority`，推荐）**：
   - 使用 [docker-compose.yml](file:///f:/Codex/Gemini/SNIProxy-Gateway/deployments/docker/docker-compose.yml) 叠加 [docker-compose.gw-priority.yml](file:///f:/Codex/Gemini/SNIProxy-Gateway/deployments/docker/docker-compose.gw-priority.yml)：
     - `00_gw_egress_bridge`：`gw_priority: 100`（明确设为默认出口）
     - `99_gw_lan_macvlan`：`gw_priority: 0`（明确不承担默认出口）
2. **旧版 Docker（OpenWrt 常见版本，不支持 `gw_priority` 字段）**：
   - 仅使用基础 [docker-compose.yml](file:///f:/Codex/Gemini/SNIProxy-Gateway/deployments/docker/docker-compose.yml)，利用网络名字典序（`00_gw_egress_bridge` < `99_gw_lan_macvlan`）优先挂载 Bridge 为默认网关；
   - **不可盲信字典序假设**：启动后必须运行 [verify-network.sh](file:///f:/Codex/Gemini/SNIProxy-Gateway/deployments/openwrt/verify-network.sh) 从内核路由表验证真实 `default via 172.28.0.1`！

### 3.2 `scratch` 精简镜像内核级路由验证方案

`docker inspect` 仅展示每个挂载网络的静态 `Gateway` 元数据，**不能证明容器内核默认路由指向了哪张网卡**。即使运行镜像为 `scratch`（容器内无 `/bin/sh`、`ip` 工具），宿主机仍可通过容器 PID 直接读取容器网络命名空间的真实内核路由表：

1. **方式一（优先，`nsenter` + `ip`）**：
   ```sh
   PID=$(docker inspect -f '{{.State.Pid}}' sniproxy-gateway)
   nsenter -t "$PID" -n ip -4 route show
   nsenter -t "$PID" -n ip -4 route get 1.1.1.1
   nsenter -t "$PID" -n ip -4 route get 192.168.1.99
   ```
2. **方式二（零额外工具，任何精简 OpenWrt 均支持）**：
   直接解析内核虚拟文件 **`/proc/$PID/net/route`** 中 `Destination == 00000000` 行的 32 位小端十六进制 `Gateway` 字段，严格比对解析结果必须等于 `172.28.0.1`。若两者均不可读，验证脚本直接判定 `FAIL` 并退出非 0 状态码。

---

## 4. 与 OpenWrt firewall4 / nftables 及 MOMO 的共存策略

1. **外网隔离底线（Fail-Closed）**：
   - 保持 OpenWrt 既有禁止 PS5 (`192.168.1.99`) 转发至 WAN 的 firewall4 规则（同时覆盖 IPv4 与 IPv6）；
   - 容器停止或异常退出时，PS5 既无法连外网，也无法通过 `192.168.1.53` 获得 DNS 应答。
2. **防止 MOMO 透明代理与 DNS 劫持干扰**：
   - 在 MOMO 客户端绕过列表中将 PS5 (`192.168.1.99`) 与网关 (`192.168.1.53`) 设为不劫持 DNS(53) / 绕过透明代理；
   - 若白名单流量需经 MOMO 出网（例如访问 GitHub / 海外 PSN），推荐采用 **Bridge 网关访问宿主机 MOMO SOCKS5** 模式：
     ```yaml
     network:
       upstream_socks5: "socks5://172.28.0.1:<MOMO_SOCKS_PORT>"
       upstream_dns: "tcp://1.1.1.1:53"   # 或 https://...（强制禁用 UDP/QUIC 防静默直连）
       upstream_dns_over_socks5: true
     ```
     严格模式已强制校验上述组合：SOCKS5 不可用或配置了不支持的 `udp`/`quic` 上游时**直接报错，绝不静默降级直连**。
3. **杜绝代理回环与 DNS 循环**：
   - `network.upstream_dns` 严禁指向 `192.168.1.53`；
   - OpenWrt 宿主机 `dnsmasq` 不将上游指回 `192.168.1.53`；
   - 网关代码层在 HTTP/HTTPS 拨号前均强制拦截本机、RFC1918 私网、Link-Local、CGNAT、ULA 与网关自身 IP。

---

## 5. Go 1.26 与 Go 1.27 构建兼容说明（已实测）

- 本机 Go 1.27.5 实测设置 `GOEXPERIMENT=goroutineleakprofile,jsonv2` 会直接构建失败（`go: unknown GOEXPERIMENT goroutineleakprofile`），不设置时 `goroutineleak` 探测原生内置并通过测试。
- 第四阶段 Dockerfile 与 GitHub Actions 将严格按镜像 Go 版本决定是否设置 `GOEXPERIMENT`。

---

## 6. 真机验证清单（当前状态：待真机验证）

- [ ] **待真机验证**：OpenWrt 宿主机 Docker 拉起 `00_gw_egress_bridge` + `99_gw_lan_macvlan`（无 IPAM 重复预留报错），验证 `gw_priority` 或旧版 Docker 兼容行为
- [ ] **待真机验证**：通过 `verify-network.sh`（`nsenter` 或 `/proc/$PID/net/route`）实测确认内核默认路由 `default via 172.28.0.1` 且 `192.168.1.99` 回包走 Macvlan
- [ ] **待真机验证**：宿主机 `dnsmasq (53)`、`LuCI (80/443)` 零冲突，局域网其他设备与 MOMO 正常分流不受影响
- [ ] **待真机验证**：网关审计日志记录的 PS5 来源 IP 为真实 `192.168.1.99`
- [ ] **待真机验证**：PS5 白名单访问、非白名单阻断、DNS 抓包零外泄、GitHub 下载重定向及停容器断网回归
