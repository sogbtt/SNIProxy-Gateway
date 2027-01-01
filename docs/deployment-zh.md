# SNIProxy-Gateway 中文部署说明（OpenWrt + Docker）

本文档介绍如何在 OpenWrt 软路由上通过 Docker Compose 部署 **SNIProxy-Gateway**（支持在线拉取 GHCR 镜像或导入 GitHub Release 离线镜像包）。

完整新手教程、工作原理、验证命令与 FAQ 请优先查看项目首页 [README.md](../README.md)。

---

## 一、统一示例网络规划

请按你的实际局域网环境替换以下示例值：

| 角色 | 示例地址 | 说明 |
|---|---|---|
| 主路由器（OpenWrt） | `192.168.1.1` | 负责局域网路由与防火墙外网限制 |
| 局域网子网 | `192.168.1.0/24` | OpenWrt LAN 接口通常为 `br-lan` |
| 隔离网关容器 | `192.168.1.53` | 独立 IP，必须不在 DHCP 动态地址池内 |
| 受控设备（如 PS5） | `192.168.1.99` | 需要限制联网的设备 |
| 管理电脑 / 手机 | `192.168.1.100` | 用于打开网页管理后台 |
| Web 管理后台 | `http://192.168.1.53:8088` | 仅允许 `management.allowed_cidrs` 中的设备访问 |

---

## 二、方式 A：在线拉取镜像部署（推荐）

### 1. 创建目录并下载配置文件

```sh
mkdir -p /opt/sniproxy-gateway/config /opt/sniproxy-gateway/logs
cd /opt/sniproxy-gateway

curl -fsSL -o docker-compose.yml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/docker-compose.yml
curl -fsSL -o docker-compose.gw-priority.yml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/docker-compose.gw-priority.yml
curl -fsSL -o .env https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/.env.example
curl -fsSL -o config/gateway.yaml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/gateway.minimal.yaml
```

### 2. 修改必要参数

编辑 `.env`（如需修改局域网网段、父接口 `br-lan`、网关 IP 或 Bridge 网段）和 `config/gateway.yaml`：
- `network.gateway_ipv4` 与 `bind_*`：与 `.env` 中 `LAN_GATEWAY_IP` 保持一致；
- `management.bind`：与网关 IP 保持一致（默认 `192.168.1.53:8088`）；
- `management.allowed_cidrs`：改为你的管理电脑/手机 IP（默认 `192.168.1.100/32`），**切勿**填受控设备 IP；
- `clients`：填入受控设备 IP（如 `192.168.1.99`）；
- `domains`：按需增减白名单域名；
- `network.upstream_dns`：默认为 `https://dns.alidns.com/dns-query`（如需通过 OpenWrt 宿主机 SOCKS5 代理出网，详见下方说明）。

### 3. 启动容器

- **Docker Compose < v2.33.1**（例如已验证的 OpenWrt 24.10.0 + Docker 28.0.1 + Compose 2.30.1）：
  ```sh
  docker compose up -d
  ```
- **Docker Engine >= 28.0.0 且 Docker Compose >= v2.33.1**（显式指定 Bridge 为默认出口，推荐）：
  ```sh
  docker compose -f docker-compose.yml -f docker-compose.gw-priority.yml up -d
  ```

---

## 三、方式 B：使用 Release 离线镜像包部署

当软路由无法直接访问 `ghcr.io` 时，从 [Releases 页面](https://github.com/sogbtt/SNIProxy-Gateway/releases) 下载对应架构包：

- `x86_64`（AMD64）：`sniproxy-gateway-v0.1.0-beta.1-linux-amd64.tar`
- `aarch64`（ARM64）：`sniproxy-gateway-v0.1.0-beta.1-linux-arm64.tar`

上传到 `/opt/sniproxy-gateway/` 后执行校验与导入：

```sh
cd /opt/sniproxy-gateway
sha256sum -c SHA256SUMS.txt --ignore-missing
docker load -i sniproxy-gateway-v0.1.0-beta.1-linux-amd64.tar
docker images | grep sniproxy-gateway
```

> 如离线镜像标签为本地名 `sniproxy-gateway:v0.1.0-beta.1`，请将 `.env` 中的 `GATEWAY_IMAGE` 改为 `sniproxy-gateway:v0.1.0-beta.1` 后再执行 `docker compose up -d`。

---

## 四、可选：经宿主机 MOMO / sing-box SOCKS5 出网

如果白名单网站需要通过 OpenWrt 宿主机上的代理出网，可在 `config/gateway.yaml` 中配置：

```yaml
network:
  upstream_dns: "https://dns.alidns.com/dns-query" # 或 tcp://1.1.1.1:53（禁 udp/quic）
  upstream_socks5: "socks5://172.28.0.1:7890"       # 替换为实际端口
  upstream_dns_over_socks5: true
```

> 启用 `upstream_dns_over_socks5: true` 时，`upstream_dns` 必须使用 `tcp://`、`tls://` 或 `https://`，配置失败时网关会直接报错而不会静默降级直连。同时确保防火墙放行 `172.28.0.0/24` 访问该 SOCKS5 端口。

---

## 五、已验证环境与限制

- **已真机验证**：OpenWrt 24.10.0、Docker Engine 28.0.1、Docker Compose 2.30.1（Linux AMD64），Macvlan + Bridge 双网卡、独立局域网 IP、Web 管理后台、Windows 客户端 GitHub HTTPS 代理、PS5 真实接入 DNS 拦截与日志源 IP 识别。
- **待真机验证**：ARM64 镜像目前已完成交叉编译与打包，尚未在真机部署验证；`gw_priority` 覆盖模板需在 Docker Compose >= v2.33.1 环境中实测。
- **安全前提**：请先在 OpenWrt firewall4 中限制受控设备直接访问 WAN（含 IPv4 与 IPv6），再将设备 DNS 指向 `192.168.1.53` 开始测试。
