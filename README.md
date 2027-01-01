<div align="center">

# SNIProxy-Gateway

**轻量级局域网域名白名单与 HTTPS 透明代理网关**

让受控设备保留局域网通信能力的同时，只允许访问你指定的网站；无需安装任何证书，自带中文网页管理后台。

[English](README.en.md) · [中文部署说明](docs/deployment-zh.md) · [下载离线包 (Releases)](https://github.com/sogbtt/SNIProxy-Gateway/releases) · [反馈问题](https://github.com/sogbtt/SNIProxy-Gateway/issues)

</div>

> 本项目基于开源项目 [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy)（基线版本 `v2.5.0`）二次开发，完整保留上游提交历史与 `BSD-3-Clause` 开源许可证。

---

## 一、这是什么项目？

简单来说：**让一台设备在保留局域网通信能力的同时，只能通过这个网关访问你允许的网站。**

例如，你希望客厅的游戏主机无法自由访问互联网，却仍然能够访问 GitHub、下载指定资源，或者只使用指定的在线服务；又或者你想限制某台智能设备只连接必要的服务器。

使用 **SNIProxy-Gateway**，你可以在 Docker 中运行一个**拥有独立局域网 IP** 的轻量网关，通过网页管理允许访问的域名，并实时查看设备尝试访问了哪些网站、哪些请求被拦截。

> **重要提醒**：完整的外网隔离**必须配合路由器防火墙**。你需要先在路由器上禁止受控设备直接访问互联网，再把它的 DNS 指向本网关。仅靠修改 DNS 无法阻止设备绕过域名直接连接公网 IP。

---

## 二、功能特性

| 功能 | 说明 |
|---|---|
| **域名分级管控** | 优先级 **黑名单 > 白名单 > 默认拒绝**，命中黑名单强制拦截且禁止直接加白，支持冲突覆盖提示 |
| **域名黑名单与远程订阅** | 本地规则支持批量增删/导入导出/命中统计；远程订阅支持开放纯文本 `https://` 格式、定时更新、缓存兜底与缩水保护 |
| **待授权域名** | 自动集中展示已授权设备请求的未知域名，一键精确加白或拉黑，处理后立即移出且不被历史日志复活 |
| **日志降噪与分类筛选** | 默认隐藏重复黑名单记录（有界聚合不挤占磁盘），支持按全部/已放行/待授权/黑名单/客户端拒绝/本地响应筛选 |
| **本地网络检测（可选）** | 默认关闭；开启后可为 Nintendo Switch / Switch 2 三个精确检测域名提供本地 DNS 重定向与固定 `200 ok` 响应 |
| **HTTPS SNI 透明透传** | 读取 TLS 握手的域名并代为连接真实服务器，保持原始加密 |
| **无需客户端安装根证书** | 不解密 HTTPS 流量，游戏机、IoT 等无法装证书的设备也能直接用 |
| **HTTP 代理** | 按 HTTP `Host` 请求头执行同样的白名单校验并转发 |
| **独立局域网 IP** | 通过 Docker Macvlan 拥有独立 IP，不抢占路由器 `53/80/443` 端口，保留真实客户端 IP |
| **客户端设备管理** | 按设备 IP / CIDR 控制谁可以使用代理，查看每台设备的最近活动与放行/拦截统计 |
| **实时访问日志** | 实时刷新/暂停、仅看拦截、按设备/域名/协议筛选、同域名合并统计 |
| **日志一键加白** | 在被拦截的日志上一键按**精确匹配**加入白名单，不会自动放大成通配符 |
| **通配符域名** | 支持精确匹配（如 `github.com`）与子域名通配符（如 `*.github.com`） |
| **配置热更新** | 修改白名单、客户端、上游 DNS 等即时生效，也支持发送 `SIGHUP` 热重载 |
| **上游 DNS 设置** | 支持独立配置 `udp://`、`tcp://`、`tls://`、`https://`、`quic://` 上游 DNS |
| **SOCKS5 上游代理** | 可选将白名单出站流量及上游 DNS 经宿主机或局域网 SOCKS5 代理转发 |
| **配置备份与恢复** | 支持导出与导入 YAML 备份，敏感密码自动脱敏且恢复时不误删原有凭据 |
| **中文响应式管理后台** | 简洁现代的中文网页界面，同时适配电脑与手机浏览器，单容器内置无需外部 CDN |
| **单容器部署** | 所有功能打包在一个轻量静态容器中，默认限制 128 MB 内存，无数据库/Redis 依赖 |
| **AMD64 / ARM64 支持** | 提供 `linux/amd64` 与 `linux/arm64` 双架构镜像及离线包（ARM64 尚未真机验证） |

---

## 三、界面预览

以下均为真实运行截图（使用演示/脱敏数据）：

### 运行概览与待授权域名

| 运行概览（含待授权 / 黑名单 / 本地响应） | 待授权域名 |
| :---: | :---: |
| ![运行概览](docs/screenshots/v1-01-overview-desktop.png) | ![待授权域名](docs/screenshots/v1-02-pending-desktop.png) |

### 域名白名单（冲突标记）与域名黑名单

| 域名白名单（被黑名单覆盖提示） | 域名黑名单 · 本地规则与聚合统计 |
| :---: | :---: |
| ![域名白名单](docs/screenshots/v1-03-whitelist-conflict-desktop.png) | ![域名黑名单本地规则](docs/screenshots/v1-04-blacklist-local-desktop.png) |

### 远程黑名单订阅与访问日志

| 域名黑名单 · 远程订阅 | 访问日志（黑名单禁止加白） |
| :---: | :---: |
| ![远程订阅](docs/screenshots/v1-05-blacklist-subs-desktop.png) | ![访问日志黑名单](docs/screenshots/v1-07-logs-blacklist-desktop.png) |

### 本地网络检测自检与手机端适配

| 本地网络检测 · 内部一键自检 | 手机端待授权域名（卡片视图） |
| :---: | :---: |
| ![本地网络检测自检](docs/screenshots/v1-08-connectivity-selftest-desktop.png) | ![手机端待授权](docs/screenshots/v1-09-pending-mobile.png) |

<details>
<summary>展开更多截图（访问日志本地响应蓝标 / 手机端黑名单 / 客户端管理 / 系统设置）</summary>

| 访问日志（本地响应蓝色标签） | 手机端域名黑名单 |
| :---: | :---: |
| ![访问日志本地响应](docs/screenshots/v1-06-logs-local-desktop.png) | ![手机端黑名单](docs/screenshots/v1-10-blacklist-mobile.png) |

| 客户端管理 | 系统设置 |
| :---: | :---: |
| ![客户端管理](docs/screenshots/04-clients-desktop.png) | ![系统设置](docs/screenshots/05-settings-desktop.png) |

</details>

---

## 四、工作原理

```mermaid
flowchart LR
    DEV["受控设备 (如 PS5)<br/>192.168.1.99<br/>DNS: 192.168.1.53"]
    FW["路由器防火墙<br/>阻止直接访问互联网<br/>(保留局域网通信)"]
    GW["SNIProxy-Gateway<br/>192.168.1.53<br/>(白名单判断 + 代理)"]
    ALLOW["白名单内<br/>(如 github.com)"]
    DENY["白名单外<br/>(如 未授权网站)"]
    INET["互联网真实服务器"]
    DROP["本地直接拦截<br/>返回 NXDOMAIN / REFUSED<br/>不向外发送 DNS 查询"]

    DEV -. "试图绕过网关直连公网" .-> FW
    FW -- "阻断" --> X["✖ 无法直连"]
    DEV -- "1. DNS 查询域名" --> GW
    GW --> ALLOW
    GW --> DENY
    ALLOW -- "2. 返回 192.168.1.53<br/>设备连入后代为访问" --> INET
    DENY --> DROP
```

用两个大白话例子理解完整流程：

1. **访问允许的网站（`github.com`）**
   - 设备向 `192.168.1.53` 查询 `github.com` 的地址；
   - 网关查白名单，发现 `github.com` 被允许，于是回复「`github.com` 的地址就是我（`192.168.1.53`）」；
   - 设备接着连向 `192.168.1.53:443` 发起加密连接，网关读取连接里声明的域名 `github.com`，再次核对白名单和设备身份；
   - 确认没问题后，网关替设备连接真正的 GitHub 服务器并透传加密数据，设备不用装任何证书。
2. **访问未授权的网站（`example-blocked.com`）**
   - 设备向 `192.168.1.53` 查询该域名；
   - 网关查白名单，发现不在列表中，**立刻在本地回复「域名不存在（NXDOMAIN）」**；
   - 这次查询**不会**发给任何外部 DNS，同时访问日志会记录是哪台设备、什么时间、尝试访问了哪个被拦截的域名。

---

## 五、适用场景

- **游戏主机联网管控**：限制主机自由联网，仅放行指定服务或下载域名
- **IoT 智能设备联网限制**：保留智能家居局域网控制，禁止上传数据到不需要的云端
- **指定设备仅访问特定在线服务**：例如办公机、测试机、下载机只允许访问白名单站点
- **家庭网络访问审计**：直观查看某台设备平时都在请求哪些域名
- **保留局域网通信的受限联网环境**：不影响局域网内传文件、投屏或访问 NAS

---

## 六、快速部署（OpenWrt + Docker Compose）

### 统一示例网络规划

本文全部命令均使用以下示例地址，部署时请替换为你自己的局域网参数：

| 角色 | 示例地址 | 是否必须修改 |
|---|---|---|
| 主路由器（OpenWrt） | `192.168.1.1` | 与你的路由器 IP 不同则必须修改 |
| 局域网子网 | `192.168.1.0/24` | 与你的 LAN 网段不同则必须修改 |
| 网关容器独立 IP | `192.168.1.53` | 若被占用或在 DHCP 池内则必须修改 |
| 受控设备（如 PS5） | `192.168.1.99` | 替换为你的实际设备 IP |
| 管理电脑 / 手机 | `192.168.1.100` | 替换为你的管理设备 IP |
| Web 管理后台 | `http://192.168.1.53:8088` | IP 随网关 IP 自动变化，端口一般可保留默认 |

> **极易混淆，请先分清两个权限列表**：
> - **管理后台访问权限（`management.allowed_cidrs`）**：允许打开网页后台 `http://192.168.1.53:8088` 的**管理电脑/手机**（如 `192.168.1.100/32`）。**不要**把受控设备放进来！
> - **客户端代理访问权限（`clients`）**：允许使用本网关 DNS 和代理上网的**受控设备**（如 `192.168.1.99`）。

---

### ① 检查 Docker 环境及 CPU 架构

SSH 登录 OpenWrt 后执行：

```sh
uname -m
docker version --format 'Docker Engine: {{.Server.Version}}'
docker compose version
```

- `uname -m` 输出 `x86_64` 代表 **AMD64**，输出 `aarch64` 代表 **ARM64**。
- 如果没有 `docker compose` 命令，说明需要先安装 Docker Compose 插件。

### ② 确认局域网 IP 和 Docker 网段无冲突

```sh
# 1. 确认 OpenWrt 的 LAN 网桥名（一般为 br-lan）与网段
ip -4 addr show dev br-lan

# 2. 确认示例网关 IP 192.168.1.53 当前无人使用（应 ping 不通）
ping -c 2 -W 1 192.168.1.53

# 3. 检查现有 Docker 网络，确认 172.28.0.0/24 未被占用
docker network ls
docker network inspect $(docker network ls -q) 2>/dev/null | grep -E '"Subnet"|"Name"'
```

> 请同时在 OpenWrt 后台「网络 → 接口 → LAN → DHCP 服务器」确认 `192.168.1.53` **不在** DHCP 动态分配地址池内（如 DHCP 从 `100` 开始分配，则 `53` 非常安全）。如果 `172.28.0.0/24` 已被占用，请在步骤 ⑤ 改为 `172.30.0.0/24` 等空闲网段。

### ③ 创建持久化目录

```sh
mkdir -p /opt/sniproxy-gateway/config /opt/sniproxy-gateway/logs
cd /opt/sniproxy-gateway
```

### ④ 下载配置文件和镜像

```sh
cd /opt/sniproxy-gateway

# 下载部署文件与配置模板
curl -fsSL -o docker-compose.yml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/docker-compose.yml
curl -fsSL -o docker-compose.gw-priority.yml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/docker-compose.gw-priority.yml
curl -fsSL -o .env https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/.env.example
curl -fsSL -o config/gateway.yaml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/gateway.minimal.yaml

# 拉取官方多架构镜像（自动匹配 amd64 / arm64）
docker compose pull
```

<details>
<summary>如果路由器无法直连 ghcr.io，点击展开离线镜像导入方式</summary>

1. 从 [GitHub Releases](https://github.com/sogbtt/SNIProxy-Gateway/releases) 下载对应架构的 `.tar` 文件及 `SHA256SUMS.txt`；
2. 上传至 `/opt/sniproxy-gateway/` 目录；
3. 校验并导入：
   ```sh
   cd /opt/sniproxy-gateway
   sha256sum -c SHA256SUMS.txt --ignore-missing
   docker load -i sniproxy-gateway-v1.0.0-linux-amd64.tar
   # ARM64 设备请替换为：
   # docker load -i sniproxy-gateway-v1.0.0-linux-arm64.tar
   ```
4. 将 `.env` 中的 `GATEWAY_IMAGE` 改为导入的镜像标签（如 `sniproxy-gateway:v1.0.0`）。

</details>

### ⑤ 修改必要参数

编辑 `.env`（用 `vi .env` 或 WinSCP / 网页文件管理器）：

```ini
# 如路由器地址、网段、网关 IP 或 LAN 接口不同，请修改对应项：
GATEWAY_IMAGE=ghcr.io/sogbtt/sniproxy-gateway:v1.0.0
GATEWAY_DATA_DIR=/opt/sniproxy-gateway
OPENWRT_LAN_IFACE=br-lan
LAN_SUBNET=192.168.1.0/24
LAN_ROUTER_IP=192.168.1.1
LAN_GATEWAY_IP=192.168.1.53
EGRESS_BRIDGE_SUBNET=172.28.0.0/24
EGRESS_BRIDGE_GATEWAY=172.28.0.1
EGRESS_BRIDGE_IP=172.28.0.10
```

编辑 `config/gateway.yaml`，核对这 4 处即可（其他可先保持默认）：

1. `network.gateway_ipv4`、`bind_dns_udp`、`bind_dns_tcp`、`bind_http`、`bind_https`：IP 必须与 `.env` 的 `LAN_GATEWAY_IP` 一致（默认 `192.168.1.53`）；
2. `management.bind` 与 `management.allowed_cidrs`：把你的管理电脑/手机 IP 填进 `allowed_cidrs`（默认 `192.168.1.100/32`）；
3. `clients`：填入受控设备 IP（默认 `192.168.1.99`）；
4. `network.upstream_dns`：默认 `https://dns.alidns.com/dns-query`（如需走宿主机 SOCKS5 代理，参考 [docs/deployment-zh.md](docs/deployment-zh.md#四可选经宿主机-momo--sing-box-socks5-出网)）。

### ⑥ 启动容器

根据步骤 ① 查到的 Docker Compose 版本选择一条命令执行：

- **Docker Compose < v2.33.1**（例如 OpenWrt 24.10.0 常见的 Compose 2.30.1）：
  ```sh
  cd /opt/sniproxy-gateway
  docker compose up -d
  ```
- **Docker Engine >= 28.0.0 且 Docker Compose >= v2.33.1**（推荐，显式指定出网网卡）：
  ```sh
  cd /opt/sniproxy-gateway
  docker compose -f docker-compose.yml -f docker-compose.gw-priority.yml up -d
  ```

查看启动日志确认没有报错：

```sh
docker logs --tail 20 sniproxy-gateway
```

看到 `starting SNIProxy-Gateway in STRICT whitelist mode` 和 `starting SNIProxy-Gateway web management server` 即表示启动成功。

### ⑦ 进入管理后台

在步骤 ⑤ 已加入 `management.allowed_cidrs` 的**管理电脑/手机**浏览器中打开：

```text
http://192.168.1.53:8088
```

### ⑧ 初始化管理员密码

首次打开会提示设置管理员密码（至少 8 位）。设置完成后自动进入后台，密码加密保存在 `/opt/sniproxy-gateway/config/auth.json`，不会随配置备份泄露。

### ⑨ 添加受控设备

进入左侧「**客户端管理**」，确认列表中包含你的受控设备（如 `192.168.1.99`），状态开关为开启。如需新增其他设备，点击「**新增设备**」填写名称和 IP / CIDR 即可即时生效。

### ⑩ 添加白名单域名

进入「**域名白名单**」，模板已内置 GitHub 常用域名。如需添加或修改其他网站，可在此新增、编辑或开关，修改后立刻生效。

### ⑪ 配置路由器外网访问限制（⚠️ 必须先于联网测试！）

> **安全顺序提醒**：请先确保路由器防火墙的外网限制已经生效，再让受控设备联网测试，避免在配置期间意外直连外网。

在 OpenWrt 网页后台「网络 → 防火墙 → 通信规则」添加规则（或在现有规则上核对）：
- 名称：限制受控设备直连外网
- 源区域：`lan`，源地址：`192.168.1.99`（替换为你的受控设备 IP）
- 目标区域：`wan`
- 动作：**丢弃（Drop）或拒绝（Reject）**
- 协议：**任意**（同时覆盖 **IPv4 与 IPv6**，确保没有 IPv6 旁路！）
- 保存并应用。

> 如果路由器上同时运行了 **MOMO / sing-box** 等透明代理，请在透明代理的客户端绕过设置中，将受控设备（`192.168.1.99`）与网关容器（`192.168.1.53`）设为绕过/不劫持 `53` 端口 DNS。

### ⑫ 配置受控设备 DNS

在受控设备（如 PS5）的网络设置中改为手动配置：
- **IP 地址 / 子网掩码 / 默认网关**：保持原有局域网设置（如 `192.168.1.99` / `255.255.255.0` / `192.168.1.1`）；
- **主 DNS**：填写 **`192.168.1.53`**；
- **备用 DNS**：**留空**（部分主机强制要求填写时，同样填 `192.168.1.53`，**绝不能**填 `223.5.5.5` 或 `192.168.1.1`！）。

### ⑬ 验证是否正常生效

按下方 [八、验证部署](#八验证部署) 逐项验证，并在管理后台「**访问日志**」确认能看到来自受控设备真实 IP（`192.168.1.99`）的放行与拦截记录。

---

## 七、实际使用教程（以访问 GitHub 为例）

### 1. 理解精确匹配与通配符匹配

GitHub 网页和下载涉及多个域名，通常需要这 4 条规则：

| 规则 | 匹配类型 | 作用 |
|---|---|---|
| `github.com` | 精确匹配（`exact`） | 仅匹配 `github.com` 主域名本身 |
| `*.github.com` | 通配符（`wildcard`） | 匹配 `api.github.com`、`gist.github.com` 等所有子域名（**不包含** `github.com` 本身） |
| `*.githubusercontent.com` | 通配符（`wildcard`） | 匹配文件下载、Release 附件、头像和 raw 内容域名 |
| `*.githubassets.com` | 通配符（`wildcard`） | 匹配网页样式、图标与前端静态资源 |

> **安全边界提示**：`*.github.com` 会严格按点号边界匹配，**不会**误放行 `evil-github.com` 这样的伪造域名；同时通配符不包含根域名本身，所以需要同时添加 `github.com` 和 `*.github.com`。

### 2. 通过访问日志发现并补齐重定向域名

有时你在下载某个文件时，网站会把下载请求跳转（302 重定向）到另一个第三方 CDN 域名，导致下载失败。此时不需要盲猜：

1. 打开管理后台「**访问日志**」；
2. 开启「**仅看拦截**」和「**同域名合并统计**」；
3. 让受控设备再重试一次操作，观察列表中新出现的被拦截域名（状态为「域名未在白名单」）；
4. 确认该域名确实是你需要放行的服务后，点击右侧蓝色「**一键加白**」按钮；
5. 在弹窗中确认放行——**一键加白默认只添加精确匹配规则**，不会自动扩大成通配符，安全可控；
6. 若发现放错了或不再需要，进入「**域名白名单**」关闭该条规则的开关（暂停）或点击「**删除**」（立即生效并断连后续请求）。

### 3. 日常管理：待授权域名

进入「**待授权域名**」页面，这里**只展示**已授权设备请求的未知域名（自动过滤掉黑名单、白名单、未授权设备和本地网络检测请求）：

1. 看到新域名后，点击「**加入白名单**」（严格按精确匹配添加，不扩大为通配符）或「**加入黑名单**」（加入本地黑名单）；
2. 处理后该域名会立刻从待授权列表移出，旧日志不会导致它重新出现；
3. 如果某条域名已命中黑名单，系统会在**后端 API** 同样拒绝一键加白，必须先解除对应黑名单规则。

### 4. 域名黑名单（本地规则 & 远程订阅）

进入「**域名黑名单**」页面，包含两个标签页：

- **本地规则**：支持新增、编辑、删除、单条启停、批量添加/导入、批量删除、导出文本、搜索，以及查看每条规则的命中次数和最近命中时间；下方汇总展示含远程订阅在内的**黑名单聚合拦截统计**。
- **远程订阅**：支持填写 `https://` 纯文本规则地址（如 GitHub Raw），格式见 [docs/subscription-format.md](docs/subscription-format.md) 与示例 [configs/blacklist.example.txt](configs/blacklist.example.txt)。
  - 支持更新周期：手动 / 每 6 小时 / 每 12 小时 / 每 24 小时（默认）/ 每 7 天；
  - 支持直连或勾选经现有 SOCKS5 上游代理拉取；
  - 自动拒绝空文件、HTML 错误页与内网 SSRF 地址；规则数量较上次锐减超 50% 时会自动保留旧规则并等待你人工确认；
  - 若黑名单覆盖了已有白名单，白名单**不会被删除**，而是保留并醒目标记「**被黑名单覆盖**」及冲突来源。

### 5. 本地网络检测（Nintendo Switch / Switch 2）

部分设备联网时会访问固定的连通性检测域名。在「**系统设置 → 本地网络检测 · Nintendo Switch / Switch 2**」中：

1. 功能**默认关闭**，按需手动开启；
2. 开启后仅对 `ctest.cdn.nintendo.net`、`ctest.p01.ctest.srv.nintendo.net`、`ctest-ipv6.p01.ctest.srv.nintendo.net` 这 3 个**精确域名**执行本地 DNS 重定向（返回当前 `gateway_ipv4`）和固定 HTTP `200 ok` 响应（严格 2 字节 `6F 6B`，零外网连接）；
3. 其他路径、非 `GET` 请求和 HTTPS 请求仍会被直接拒绝，不会借此获得外网访问权限；
4. 点击「**一键自检（网关内部逻辑）**」可验证网关自身 DNS 与 HTTP 响应头/正文；外部客户端测试命令及详情见 [docs/nintendo-connectivity-check.md](docs/nintendo-connectivity-check.md)。

---

## 八、验证部署

请在一台**已加入 `clients` 白名单**的电脑上测试以下前 3 项（例如先临时把你的电脑 IP 加入管理后台「客户端管理」）：

### 1. 白名单 DNS 查询（预期返回 `192.168.1.53`）

**Windows PowerShell：**
```powershell
nslookup github.com 192.168.1.53
```

**Linux / macOS：**
```sh
dig @192.168.1.53 github.com A +short
```

- **判断成功**：返回 `192.168.1.53`。

### 2. 非白名单 DNS 查询（预期返回 NXDOMAIN / 不存在）

**Windows PowerShell：**
```powershell
nslookup blocked-test.example.com 192.168.1.53
```

**Linux / macOS：**
```sh
dig @192.168.1.53 blocked-test.example.com A
```

- **判断成功**：PowerShell 提示 `Non-existent domain`，Linux/macOS 输出 `status: NXDOMAIN` 且没有 `ANSWER SECTION`；同时在后台「访问日志」看到 `拦截 / 域名未在白名单`。

### 3. HTTPS 代理访问测试（无需安装证书）

**Windows PowerShell：**
```powershell
curl.exe -I --resolve github.com:443:192.168.1.53 https://github.com/
```

**Linux / macOS：**
```sh
curl -I --resolve github.com:443:192.168.1.53 https://github.com/
```

- **判断成功**：返回 `HTTP/1.1 200 OK` 或 `HTTP/2 200`（无证书报错）。

### 4. 未授权客户端拒绝测试

使用一台**不在 `clients` 列表内**的局域网设备查询任意域名：

**Windows PowerShell：**
```powershell
nslookup github.com 192.168.1.53
```

**Linux / macOS：**
```sh
dig @192.168.1.53 github.com A
```

- **判断成功**：返回 `Query refused`（`status: REFUSED`），后台日志显示「设备未授权」。

### 5. 容器停止后的外网隔离验证

在 OpenWrt SSH 暂停网关容器：

```sh
docker stop sniproxy-gateway
```

此时在受控设备（如 `192.168.1.99`）上尝试访问任意网站或直接 ping 公网 IP（如 `223.5.5.5`）：
- **判断成功**：**完全无法访问互联网**（说明防火墙兜底生效）。
- 测试完成后恢复容器：
  ```sh
  docker start sniproxy-gateway
  ```

---

## 九、常见问题 FAQ

<details>
<summary><b>1. 为什么能打开后台，却无法使用代理？</b></summary>

管理后台权限和代理权限是**分开配置**的。请检查管理后台「客户端管理」页面：确保要使用代理的设备 IP 已经添加并开启开关。
</details>

<details>
<summary><b>2. 为什么 DNS 返回 Query refused？</b></summary>

`REFUSED` 表示**设备本身未授权**：发出查询的设备 IP 不在「客户端管理」白名单中，或者客户端列表为空。请先将该设备 IP 加入「客户端管理」。
</details>

<details>
<summary><b>3. 为什么 DNS 返回 NXDOMAIN？</b></summary>

`NXDOMAIN` 是严格白名单的正常拦截行为，表示设备已授权，但**请求的域名不在白名单内**（或域名白名单为空）。你可以去「访问日志」确认并按需一键加白。
</details>

<details>
<summary><b>4. 为什么白名单域名仍然无法访问？</b></summary>

常见原因有 3 个：
1. 网站还依赖其他子域名或重定向 CDN 域名（请在「访问日志」开「仅看拦截」排查并补齐）；
2. 网关容器自身无法访问上游 DNS 或互联网（执行 `docker logs --tail 50 sniproxy-gateway` 查看是否有上游连接/解析失败）；
3. 路由器上运行了透明代理，把受控设备的 DNS 或流量劫持走了。
</details>

<details>
<summary><b>5. 为什么 OpenWrt 宿主机 ping 不通 192.168.1.53（Macvlan 容器）？</b></summary>

这是 Linux 内核的正常安全特性：Macvlan 子接口默认无法直接与宿主机本机互通。请在**局域网里的其他设备（电脑/手机/PS5）**上访问 `http://192.168.1.53:8088`。在 OpenWrt 宿主机上查看状态请使用 `docker logs sniproxy-gateway`。
</details>

<details>
<summary><b>6. 为什么手机或电脑无法打开后台？</b></summary>

请依次检查：
1. 访问地址是否为 `http://192.168.1.53:8088`（是 `http`，不是 `https`）；
2. 你的手机或电脑 IP 是否在 `config/gateway.yaml` 的 `management.allowed_cidrs` 中（未授权会返回 `403`）；
3. 是否是在 OpenWrt 宿主机浏览器里直接访问（受 Macvlan 隔离限制无法访问）；
4. 手机是否关闭了私有无线局域网地址导致 IP 变更。
</details>

<details>
<summary><b>7. 如何修改管理后台允许访问的 IP？</b></summary>

- **在后台改**：登录「系统设置 → 日志容量、保留周期与管理访问控制 → 受信任管理设备 IP / CIDR」，每行一条（如 `192.168.1.100/32`），保存立即生效。
- **在路由器改**（例如误删了自己 IP 被锁在外面）：编辑 `/opt/sniproxy-gateway/config/gateway.yaml` 的 `management.allowed_cidrs`，保存后执行 `docker kill -s HUP sniproxy-gateway` 热重载。
</details>

<details>
<summary><b>8. 如何与 OpenWrt 的 dnsmasq 共存？</b></summary>

本容器通过 Macvlan 使用独立 IP（如 `192.168.1.53`），**不向宿主机映射任何端口**，因此完全不会与 OpenWrt 原有 `dnsmasq (53)` 或 `LuCI (80/443)` 冲突。其他普通局域网设备继续使用路由器 DNS，互不干扰。
</details>

<details>
<summary><b>9. 如何与 MOMO、sing-box 等透明代理共存？</b></summary>

1. 在透明代理的客户端绕过/直连列表中，排除受控设备（`192.168.1.99`）与本网关（`192.168.1.53`），防止 DNS 被劫持；
2. 如需网关的白名单流量走代理出网，在 `config/gateway.yaml` 填写宿主机 Bridge 地址的 SOCKS5 代理（如 `socks5://172.28.0.1:7890`），并开启 `upstream_dns_over_socks5: true`（此时 `upstream_dns` 必须用 `https://` 或 `tcp://`）。
</details>

<details>
<summary><b>10. 如何处理 Docker 网段冲突？</b></summary>

如果 `docker compose up -d` 提示 `Pool overlaps with other one on this address space`，说明 `172.28.0.0/24` 已被占用。只需把 `.env` 中的 3 行一起改成空闲网段（如 `172.30.0.0/24`、`172.30.0.1`、`172.30.0.10`），再重新启动即可。
</details>

<details>
<summary><b>11. 如何判断容器默认路由是否正确？</b></summary>

本仓库提供了兼容精简 `scratch` 镜像的验证脚本 [deployments/openwrt/verify-network.sh](deployments/openwrt/verify-network.sh)。在 OpenWrt 上下载并运行：
```sh
curl -fsSL -o verify-network.sh https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/openwrt/verify-network.sh
sh verify-network.sh
```
看到 `[PASS] 容器内核默认路由验证通过：default via 172.28.0.1` 即说明出网走 Bridge 网卡正确。
</details>

<details>
<summary><b>12. 为什么设备（如 PS5）联网检测显示失败？</b></summary>

游戏机系统的联网测试通常会自动探测多个官方测速/认证域名或直接测试 ICMP Ping。由于防火墙禁用了直连外网且部分探测域名未加白，系统提示“连接测试失败”属于预期现象；只要你需要的域名已在白名单内，相应服务仍可正常使用（可通过后台「访问日志」确认实际缺少的域名）。
</details>

<details>
<summary><b>13. 是否需要安装 HTTPS 证书？</b></summary>

**不需要。** 网关只读取 TLS 握手时的域名（SNI）来判断是否放行并转发加密流量，不解密、不篡改证书。
</details>

<details>
<summary><b>14. 是否支持 IPv6、QUIC、ECH？</b></summary>

- **IPv6**：支持配置 `ip_mode` 与 `gateway_ipv6`，但默认推荐 `ipv4_only`，避免 IPv6 旁路；防火墙仍需单独禁用受控设备的 IPv6 WAN 转发。
- **QUIC (HTTP/3)**：由于 QUIC 基于 UDP 443，网关无法代理 UDP 443，因此默认开启 `suppress_quic_dns: true`，抑制 `HTTPS (65)` / `SVCB (64)` DNS 记录以促使客户端回退到 TCP 443（HTTPS）。
- **ECH**：加密 ClientHello 会隐藏 SNI 导致网关无法识别域名，因此同样依赖抑制 `HTTPS`/`SVCB` 记录；无法识别域名的 TLS 连接默认拒绝。
</details>

<details>
<summary><b>15. 如何升级、备份、恢复、卸载？</b></summary>

- **备份**：在管理后台「系统设置 → 配置备份与恢复 → 下载配置备份 (.yaml)」导出，或直接备份 `/opt/sniproxy-gateway/config/` 目录。
- **恢复**：在「系统设置 → 配置备份与恢复」上传 YAML 文件或粘贴内容恢复；恢复脱敏备份时会自动保留原有 SOCKS5 密码与上游 DNS 凭据。
- **升级**：更新 `.env` 中的 `GATEWAY_IMAGE` 版本号后执行：
  ```sh
  cd /opt/sniproxy-gateway
  docker compose pull && docker compose up -d
  ```
- **卸载**：
  ```sh
  cd /opt/sniproxy-gateway
  docker compose down
  # 确认不再需要配置和日志后，可手动删除 /opt/sniproxy-gateway
  ```
</details>

<details>
<summary><b>16. 如何重置管理员密码？</b></summary>

在 OpenWrt SSH 中删除密码文件并重启容器即可重新进入首次设置界面：
```sh
rm -f /opt/sniproxy-gateway/config/auth.json
docker restart sniproxy-gateway
```
然后刷新 `http://192.168.1.53:8088` 重新设置管理员密码（白名单和客户端配置不会丢失）。
</details>

---

## 十、安全边界与限制

请务必了解以下边界：

- **单纯修改 DNS 无法实现完整网络隔离**：如果设备绕过 DNS 直接连接公网 IP，或自带 DoH/DoT 硬编码加密 DNS，仍需要路由器防火墙阻断其直连外网。
- **IPv6 需要独立配置防火墙**：关闭或限制 IPv4 的同时，请确保路由器防火墙也限制了受控设备的 IPv6 WAN 转发。
- **不解密 HTTPS 流量**：因此**无法**根据 HTTPS URL 路径（例如只允许 `github.com/userA` 禁止 `github.com/userB`）进行细粒度控制，最小控制粒度是域名。
- **协议层适用范围**：SNI 域名白名单仅适用于携带明文 SNI 的 TLS 流量和携带 `Host` 头的 HTTP 流量；非 HTTP/TLS 私有协议、P2P、UDP 游戏联机或强制 ECH 连接无法通过本网关代理。
- **默认禁止代理内网地址**：为防止变成内网跳板，网关默认拒绝访问本机、局域网 RFC1918、Link-Local、CGNAT 与网关自身 IP。
- **管理后台不要直接暴露到公网**：请仅在受信任的局域网管理设备上访问 `:8088`。
- **当前已知与待验证范围**：见下方 [十一、已验证环境](#十一已验证环境)。

---

## 十一、已验证环境

| 项目 | 状态 |
|---|---|
| OpenWrt 24.10.0 | 已真机验证 |
| Docker Engine 28.0.1 | 已真机验证 |
| Docker Compose 2.30.1 | 已真机验证 |
| Linux AMD64 | 已真机验证 |
| Macvlan + Bridge 双网卡容器启动与独立 LAN IP | 已真机验证 |
| Web 管理后台访问 | 已真机验证 |
| Windows 客户端 GitHub HTTPS 代理访问 | 已真机验证 |
| PS5 真实接入及未授权域名 DNS 拦截 | 已真机验证 |
| 访问日志记录及真实来源 IP 识别 | 已真机验证 |
| Linux ARM64 | 已完成交叉编译与镜像打包，**尚未真机验证** |
| Docker Compose >= v2.33.1（`gw_priority` 覆盖文件） | 已提供模板，**尚未真机验证** |

---

## 十二、v1.0.0 专项使用与升级文档

- [黑名单订阅格式规范与社区维护指南](docs/subscription-format.md) · 示例文件：[configs/blacklist.example.txt](configs/blacklist.example.txt)
- [Nintendo Switch / Switch 2 本地网络检测使用说明](docs/nintendo-connectivity-check.md)
- [从 v0.1.0-beta.2 无损升级至 v1.0.0 与一键回滚说明](docs/upgrade-v1.0.0.md)

---

## 十三、上游致谢与开源协议

- **上游项目**：[mosajjal/sniproxy](https://github.com/mosajjal/sniproxy)（基线版本 `v2.5.0`，commit `c82caf725283a61778db840fe19c0c2938f9e98d`）
- **上游同步说明**：见 [docs/upstream-sync.md](docs/upstream-sync.md)
- **开源许可证**：[BSD-3-Clause](LICENSE)（完整保留原项目版权声明与全部提交历史）
- **更新日志**：[CHANGELOG.md](CHANGELOG.md)
- **安全说明**：[SECURITY.md](SECURITY.md)
