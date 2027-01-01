# OpenWrt + MOMO 环境 Docker 双网卡部署与网络设计方案

> **当前验证状态**：本方案已完成完整拓扑设计、路由推演、Compose 模板与 OpenWrt 验证脚本编写；因当前开发机（Windows）无 Docker 及真实 OpenWrt 宿主机，**所有真机网络与 MOMO 共存项均标记为「待真机验证」**，且脚本默认以 `--dry-run` 只读方式运行，绝不擅自修改真实路由器配置。

---

## 1. 部署目标与环境约束

- **宿主机环境**：OpenWrt 24.10.0 + Docker + firewall4 (nftables) + MOMO (sing-box) 透明代理长期运行。
- **示例网络规划**（全部地址支持在配置与环境变量中自定义）：
  - 主路由（OpenWrt 宿主机）：`192.168.1.1`（LAN 网桥 `br-lan`，`192.168.1.0/24`）
  - 隔离网关容器 LAN 入口 IP（Macvlan）：`192.168.1.53`
  - 隔离网关容器独立出网 IP（Bridge）：`172.28.0.10`（网段 `172.28.0.0/24`，网关 `172.28.0.1` = 宿主机）
  - 受限客户端（PS5）：`192.168.1.99`
- **硬性约束**：
  1. 单容器部署，独占局域网 IP `192.168.1.53`；
  2. 不占用 OpenWrt 宿主机 `53`（dnsmasq）、`80`/`443`（LuCI/uhttpd）；
  3. 不影响现有局域网全局 DNS 与其他正常设备的 MOMO 透明代理；
  4. **保留客户端真实来源 IP**（容器内看到的 PS5 源 IP 必须为 `192.168.1.99`，确保客户端白名单有效）；
  5. 解决 **Macvlan 无法直接与宿主机通信** 的 Linux 内核限制；
  6. 容器停止或异常退出后，PS5 仍受 OpenWrt 防火墙外网禁令约束，无法直连公网。

---

## 2. 方案对比与选型结论

| 网络模式 | 独立 LAN IP | 不占宿主机 53/80/443 | 保留客户端真实源 IP | 容器可正常经宿主机出网 | 结论 |
|---|---|---|---|---|---|
| `host` | 否 | 否（与 dnsmasq/LuCI 冲突） | 是 | 是 | 淘汰 |
| 单 `bridge` + `-p` 端口映射 | 否 | 否（占用宿主机端口） | 否（NAT 为网关 IP） | 是 | 淘汰 |
| 单 `macvlan` | 是 | 是 | 是 | **否**（内核禁止 Macvlan 与父接口 `br-lan` / `192.168.1.1` 直通） | 淘汰 |
| **Macvlan + Bridge 双网卡** | **是** | **是** | **是** | **是**（默认路由走 Bridge `172.28.0.1`） | **推荐采用** |

---

## 3. Macvlan + Bridge 双网卡网络拓扑与流量路径

```mermaid
flowchart LR
    PS5["受限设备 PS5<br/>192.168.1.99<br/>DNS=192.168.1.53"]
    LAN["OpenWrt br-lan<br/>192.168.1.0/24<br/>(firewall4 禁止 PS5->WAN)"]

    subgraph Container["单容器：SNIProxy-Gateway (Strict Fail-Closed)"]
        ETH_LAN["Macvlan 网卡 (LAN 入口)<br/>192.168.1.53/24<br/>无默认路由<br/>监听: 53/udp, 53/tcp, 80, 443"]
        ENGINE["统一策略引擎 & 核心代理<br/>客户端白名单 + 域名白名单<br/>非白名单本地 NXDOMAIN/REFUSED<br/>目标非公网 IP 强制拦截"]
        ETH_OUT["Bridge 网卡 (独立出网)<br/>172.28.0.10/24<br/>默认路由 via 172.28.0.1"]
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

### 关键路由机制解析

1. **容器默认路由确定性（兼容新旧版本 Docker）**：
   - Docker 27+ / Compose v2.29+ 可通过 `gw_priority` 指定默认网关优先级；
   - OpenWrt 常见版本 Docker 未支持 `gw_priority` 时，Docker 按**网络名称字典序**把第一个网络的网关设为容器默认路由。
   - 因此本方案在 [docker-compose.yml](file:///f:/Codex/Gemini/SNIProxy-Gateway/deployments/docker/docker-compose.yml) 中将网络命名为：
     - `00_gw_egress_bridge`（Bridge，排第一，承载 `default via 172.28.0.1`）
     - `99_gw_lan_macvlan`（Macvlan，排最后，仅承担 `192.168.1.0/24` 二层直连）
   - 容器内核路由表预期如下（真机执行 `verify-network.sh` 校验）：
     ```text
     default via 172.28.0.1 dev eth0
     172.28.0.0/24 dev eth0 proto kernel scope link src 172.28.0.10
     192.168.1.0/24 dev eth1 proto kernel scope link src 192.168.1.53
     ```
2. **回包对称性与真实源 IP 保留**：
   - PS5 (`192.168.1.99`) 发往 `192.168.1.53` 的包经 Macvlan 网卡进入容器，源 IP 原样保持 `192.168.1.99`；
   - 容器回包发往 `192.168.1.99` 命中 `192.168.1.0/24 dev eth1 scope link`，直接从 Macvlan 原路返回 PS5，不经过默认网关 `172.28.0.1`，无非对称路由问题。
3. **业务监听与出站隔离**：
   - `gateway.yaml` 中将 `bind_dns_udp` / `bind_dns_tcp` / `bind_http` / `bind_https` 显式绑定到 `192.168.1.53:<port>`（避免无意暴露在 Bridge 侧）；
   - 如需进一步显式固定出站源 IP，可在 `gateway.yaml` 配置 `network.outbound_interface: "eth0"`（具体网卡名以容器内 `ip -o -4 addr` 为准）。
4. **宿主机通信关系**：
   - 容器访问宿主机（如访问宿主机 MOMO SOCKS5 端口或宿主机时间同步）：**走 Bridge 网关 `172.28.0.1`**，畅通无阻；
   - 宿主机直接访问容器（如调试、后续访问管理后台）：**直接访问容器 Bridge IP `172.28.0.10`**，无需改动宿主机 `br-lan` 添加 macvlan-shim；局域网电脑/手机则直接访问 `192.168.1.53`。

---

## 4. 与 OpenWrt firewall4 / nftables 及 MOMO 的共存策略

### 4.1 现有外网隔离防火墙（Fail-Closed 底线）
- 保持 OpenWrt 现有禁止 PS5 (`192.168.1.99`) 访问 WAN 的 `firewall4` 规则：
  - `src: lan (192.168.1.99)` → `dest: wan` → **`DROP` / `REJECT`**（同时覆盖 IPv4 与 IPv6，防止 IPv6 绕过！）。
  - 保留 LAN 内部通信（PS5 → `192.168.1.53` 属于 LAN 内部二层交换，无需经过路由器三层转发）。
- **效果保证**：即便 SNIProxy-Gateway 容器停止、崩溃或重启，PS5 依然被 firewall4 阻断外网访问。

### 4.2 防止 MOMO 透明代理与 DNS 劫持干扰（关键排查点）
MOMO / sing-box 在 OpenWrt 上通常会通过 nftables 对 LAN 流量做 DNS 劫持（UDP/TCP 53）与透明代理（TPROXY / REDIRECT）。必须核查并确认两点：

1. **PS5 的 DNS 不可被 MOMO 劫持回 OpenWrt 全局 DNS**：
   - 如果 MOMO 开启了全局拦截 LAN UDP/TCP 53，PS5 发往 `192.168.1.53:53` 的流量虽为同网段二层单播（多数情况下不走路由器 `PREROUTING`），但若 PS5 接在 OpenWrt 多口软路由自带的软桥 `br-lan` 上且开启了 `bridge-nf-call-iptables` 或路由策略，存在被 nftables 钩子捕获的风险。
   - **安全配置**：在 MOMO 的客户端豁免/绕过列表中将 PS5 (`192.168.1.99`) 与网关 (`192.168.1.53`) 设为 **不劫持 / 绕过透明代理**。
2. **网关容器出网如何与 MOMO 协同（二选一，零回环）**：
   - **模式 A（最简洁，推荐优先验证）**：网关容器通过 Bridge (`172.28.0.0/24`) 直接经 OpenWrt NAT 出网，并在 `gateway.yaml` 配置独立公网加密上游 DNS（如 `https://dns.alidns.com/dns-query` 或 `udp://223.5.5.5:53`）。若白名单站点均国内直连可达，则无需经过 MOMO。
   - **模式 B（需借助 MOMO 访问 GitHub / 海外 PSN）**：
     - 在 `gateway.yaml` 配置 `network.upstream_socks5: "socks5://172.28.0.1:<MOMO_MIXED_PORT>"`（以及 `upstream_dns_over_socks5: true` + `upstream_dns: "tcp://1.1.1.1:53"` 或 DoH）；
     - 在 OpenWrt 防火墙仅放行 `172.28.0.10` 访问宿主机 `172.28.0.1:<MOMO_MIXED_PORT>`；
     - **优势**：完全不依赖 nftables 透明劫持 Docker 网段，无 DNS 循环、无 TPROXY 路由环路，且只对白名单已放行流量走 MOMO！

### 4.3 避免 DNS 循环解析与代理回环
- 网关 `network.upstream_dns` **严禁**指向 `192.168.1.53` 或被重定向回 `192.168.1.53` 的地址；
- OpenWrt 宿主机的 `dnsmasq` 绝不将上游指向 `192.168.1.53`；
- 代码层已硬性防护：
  - HTTP `DialContext` 与 HTTPS 拨号前均执行 `policy.CheckDestinationIP()`，拦截 `192.168.1.53`（网关自身）、`172.28.0.10`（出站接口自身）、`127.0.0.0/8`、全部 RFC1918 私网、Link-Local、CGNAT、ULA 地址，从代码层面彻底杜绝代理回环与内网横向 SSRF。

---

## 5. Go 1.26 与 Go 1.27 构建兼容说明（已实测）

- 本机实测 Go 1.27.5 执行 `GOEXPERIMENT=goroutineleakprofile,jsonv2 go build` 会直接报错退出：
  `go: unknown GOEXPERIMENT goroutineleakprofile`
- 原因：`goroutineleakprofile` 在 Go 1.26 为实验开关，在 Go 1.27 已转为默认内置且移除该开关。
- **构建兼容约定**：
  - 使用 `golang:1.26-alpine` 镜像时：保留 `GOEXPERIMENT=goroutineleakprofile,jsonv2`；
  - 使用 `golang:1.27-alpine` 镜像或本机 Go 1.27+ 构建时：**移除** `GOEXPERIMENT=goroutineleakprofile,jsonv2`，`goroutineleak` 探测功能仍默认完整生效。

---

## 6. 真机验证清单（当前状态：待真机验证）

在真实 OpenWrt 24.10.0 设备部署后，执行 [deployments/openwrt/verify-network.sh](file:///f:/Codex/Gemini/SNIProxy-Gateway/deployments/openwrt/verify-network.sh) 并逐项勾选：

- [ ] **待真机验证**：Docker 成功创建 `00_gw_egress_bridge` 与 `99_gw_lan_macvlan`（`parent=br-lan`）且不影响宿主机原有网络与 DHCP 地址池（确保 `192.168.1.53` 不在 DHCP 动态分配区间内）
- [ ] **待真机验证**：容器内 `ip route` 默认路由严格指向 `172.28.0.1`（Bridge），`192.168.1.0/24` 直连走 Macvlan
- [ ] **待真机验证**：OpenWrt 原有 `dnsmasq (53)`、`LuCI (80/443)` 端口零冲突，局域网其他设备上网及 MOMO 分流不受任何影响
- [ ] **待真机验证**：网关访问日志记录的 PS5 来源 IP 为真实 `192.168.1.99`（非 `172.28.0.1`）
- [ ] **待真机验证**：PS5 查询白名单域名返回 `192.168.1.53`，查询非白名单域名返回 `NXDOMAIN` 且宿主机抓包确认上游无外泄查询
- [ ] **待真机验证**：PS5 经 MOMO 豁免后可正常通过网关下载 GitHub/白名单 HTTPS 资源与断点续传，停止容器后 PS5 依然完全无法直连外网
