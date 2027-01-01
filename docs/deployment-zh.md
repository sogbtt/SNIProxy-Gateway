# SNIProxy-Gateway 中文部署与测试说明（OpenWrt + Docker 测试版 `v0.1.0-test`）

本文档用于指导将交付的 Docker 镜像 `.tar` 文件实际部署至 OpenWrt 24.10.0（Docker + firewall4 + MOMO）环境进行真实联调测试。所有地址均可在配置文件与环境变量中按您的局域网规划自定义。

---

## 一、交付产物清单

| 文件 | 说明 |
|---|---|
| `dist/sniproxy-gateway-v0.1.0-test-linux-amd64.tar` | x86_64 软路由专用离线 Docker 镜像（`docker load` 导入） |
| `dist/sniproxy-gateway-v0.1.0-test-linux-arm64.tar` | ARM64 路由器/开发板专用离线 Docker 镜像（`docker load` 导入） |
| `dist/SHA256SUMS.txt` | 镜像 tar 文件 SHA-256 校验值 |
| `deployments/docker/gateway.minimal.yaml` | 最简可运行严格白名单配置（单容器、默认拒绝） |
| `deployments/docker/docker-compose.yml` | Macvlan + Bridge 双网卡基础 Compose 模板 |
| `deployments/docker/docker-compose.gw-priority.yml` | Docker >= 28.0 & Compose >= v2.33.1 显式 `gw_priority` 覆盖模板 |
| `deployments/openwrt/setup-network.sh` | 只读前置检查脚本（不修改任何路由器配置） |
| `deployments/openwrt/verify-network.sh` | 兼容 `scratch` 镜像的内核路由与隔离验证脚本 |

---

## 二、OpenWrt 端部署步骤

> **重要安全前提**：请先确认您规划的隔离网关 LAN IP（示例 `192.168.1.53`）**不在 OpenWrt DHCP 动态分配地址池内**，且未与其他设备冲突。

### 1. 确认路由器架构并上传镜像

在 OpenWrt SSH 终端查看 CPU 架构：

```sh
uname -m
# 输出 x86_64 -> 上传 sniproxy-gateway-v0.1.0-test-linux-amd64.tar
# 输出 aarch64 -> 上传 sniproxy-gateway-v0.1.0-test-linux-arm64.tar
```

将对应架构的 `.tar`、`SHA256SUMS.txt` 以及仓库中的 `deployments/` 目录上传到 OpenWrt（例如 `/opt/sniproxy-gateway/`）。

### 2. 校验并导入离线镜像

```sh
cd /opt/sniproxy-gateway
# 核对对应架构文件的 SHA256
sha256sum sniproxy-gateway-v0.1.0-test-linux-*.tar

# 导入镜像（以 amd64 为例；arm64 替换为 linux-arm64.tar）
docker load -i sniproxy-gateway-v0.1.0-test-linux-amd64.tar

# 确认已加载标签 sniproxy-gateway:v0.1.0-test
docker images sniproxy-gateway
```

### 3. 准备统一持久化目录与最简配置

```sh
mkdir -p /opt/sniproxy-gateway/config /opt/sniproxy-gateway/logs
cp deployments/docker/gateway.minimal.yaml /opt/sniproxy-gateway/config/gateway.yaml
```

编辑 `/opt/sniproxy-gateway/config/gateway.yaml`，至少核对 5 处：
1. `network.gateway_ipv4` 与 `bind_*`：改为您的隔离网关局域网 IP（默认 `192.168.1.53`）；
2. `management.bind` 与 `management.allowed_cidrs`：管理后台默认监听 `192.168.1.53:8088`，请将您的管理电脑/手机 IP 加入 `allowed_cidrs`（**不要**将受限设备 PS5 加入管理白名单）；
3. `clients`：填入受限设备（如 PS5 `192.168.1.99`）及临时测试机 IP；
4. `domains`：按需增减白名单域名（`exact` 精确匹配，`wildcard` 严格子域名通配符如 `*.github.com`）；
5. `network.upstream_dns`（以及可选的 `upstream_socks5`）：
   - **直连出网**：保持 `https://dns.alidns.com/dns-query` 或 `udp://223.5.5.5:53`；
   - **经宿主机 MOMO SOCKS5 出网**：填写 `upstream_socks5: "socks5://172.28.0.1:<MOMO端口>"`、`upstream_dns: "tcp://1.1.1.1:53"`（或 DoH `https://...`）与 `upstream_dns_over_socks5: true`（注意：开启代理 DNS 时禁止 `udp`/`quic`，故障直接报错绝不降级直连）。

### 4. 运行前置只读检查（不修改系统配置）

```sh
sh deployments/openwrt/setup-network.sh
```

查看 Docker Engine 与 Compose 版本，确认 `br-lan` 存在且 `192.168.1.53` 无冲突。

### 5. 启动单容器（Macvlan + Bridge 双网卡）

- **情况 A：Docker Engine >= 28.0.0 且 Docker Compose >= v2.33.1**（支持 `gw_priority`，推荐）：
  ```sh
  GATEWAY_DATA_DIR=/opt/sniproxy-gateway docker compose \
    -f deployments/docker/docker-compose.yml \
    -f deployments/docker/docker-compose.gw-priority.yml up -d
  ```
- **情况 B：旧版 Docker（不支持 `gw_priority`）**：
  ```sh
  GATEWAY_DATA_DIR=/opt/sniproxy-gateway docker compose \
    -f deployments/docker/docker-compose.yml up -d
  ```
- 若您的局域网网段或父接口不是默认值，可在命令前通过环境变量覆盖：
  ```sh
  OPENWRT_LAN_IFACE=br-lan \
  LAN_SUBNET=192.168.1.0/24 \
  LAN_ROUTER_IP=192.168.1.1 \
  LAN_GATEWAY_IP=192.168.1.53 \
  EGRESS_BRIDGE_SUBNET=172.28.0.0/24 \
  EGRESS_BRIDGE_GATEWAY=172.28.0.1 \
  EGRESS_BRIDGE_IP=172.28.0.10 \
  GATEWAY_DATA_DIR=/opt/sniproxy-gateway \
  docker compose -f deployments/docker/docker-compose.yml up -d
  ```

---

## 三、启动后必做验证

### 1. 内核默认路由与端口无冲突验证

```sh
sh deployments/openwrt/verify-network.sh
```

- 必须看到：`[PASS] 容器内核默认路由验证通过：default via 172.28.0.1 ...`；
- 确认宿主机 `dnsmasq (53)` 和 `LuCI (80/443)` 监听完好无冲突。

### 2. 登录中文 Web 管理后台

在 `management.allowed_cidrs` 允许的电脑或手机浏览器中打开：

```text
http://192.168.1.53:8088
```

- 首次访问将自动引导设置管理员密码（至少 8 位），密码使用 scrypt 独立保存于 `/opt/sniproxy-gateway/config/auth.json`（也可通过环境变量 `SNIPROXY_MANAGEMENT_INIT_PASSWORD` 在首次启动时预设）；
- 进入后台即可在「运行概览」「域名白名单」「访问日志（支持实时刷新/暂停/合并统计/一键精确加白）」「客户端管理」「系统设置」中进行全中文实时管控，修改即时生效并自动持久化至 `gateway.yaml`。

### 3. 受限设备（PS5 / 白名单测试机）功能与隔离测试

将受限设备的 **主 DNS 设为 `192.168.1.53`**（不要填写备用 DNS）：

1. **白名单解析**：查询 `github.com` 应返回 `192.168.1.53`；
2. **非白名单拒答**：查询 `baidu.com` / `google.com` 应返回 `NXDOMAIN`（0 Answer），容器审计日志 `/opt/sniproxy-gateway/logs/access.jsonl` 应记录 `domain_not_whitelisted` 且客户端 IP 为真实局域网 IP（如 `192.168.1.99`，而非 `172.28.0.1`）；
3. **未授权设备阻断**：未加入 `clients` 白名单的局域网设备查询任何域名均返回 `REFUSED`；
4. **HTTPS 原生加密访问**：受限设备访问 `https://github.com` 无需安装任何证书即可正常建立 TLS 连接；
5. **停容器断网验证**：在 OpenWrt 执行 `docker stop sniproxy-gateway` 后，受限设备受既有 firewall4 外网禁令保护，仍完全无法直连互联网。

---

## 四、日常运维（热重载与排错）

- **修改白名单/客户端/上游 DNS/日志等级后在线热重载（不中断容器）**：
  ```sh
  docker kill -s HUP sniproxy-gateway
  docker logs --tail 20 sniproxy-gateway
  ```
  - 若修改了必须重启字段（监听端口、`outbound_interface`、`access_log_file`/`max_entries`/`max_file_mb`），日志会明确告警拒绝热更新并保留旧快照，需执行 `docker compose restart` 生效。
- **为什么在 OpenWrt 宿主机上 `ping 192.168.1.53` 不通？**
  - 这是 Linux 内核 Macvlan 安全隔离的正常现象：宿主机与自己的 Macvlan 子接口不直通。请从**局域网内其他设备（PS5/电脑/手机）**测试 `192.168.1.53`，宿主机侧日志与状态请使用 `docker logs` 或 `verify-network.sh` 查看。
- **与 MOMO 共存要点**：
  - 请在 MOMO 客户端绕过列表中将 PS5 (`192.168.1.99`) 与隔离网关 (`192.168.1.53`) 排除 DNS(53) 劫持与透明代理，防止 PS5 的 DNS 请求被 MOMO 劫持回路由器全局 DNS。
