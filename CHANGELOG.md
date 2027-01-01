# Changelog

本项目基于 [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy) `v2.5.0`（commit `c82caf725283a61778db840fe19c0c2938f9e98d`）进行二次开发。版本格式遵循语义化版本规范，与上游 `v2.x.y` 独立编号。

## [v1.0.0-rc.1] - 2027-01-01（候选发布版本，待真机验收）

### 新增功能
- **域名分级管控（黑名单 > 白名单 > 默认拒绝）**：
  - 策略引擎升级为倒序 DNS 标签后缀树（`suffixTrieNode`），大规模规则下匹配复杂度仅为域名标签深度，避免 DNS 热路径线性扫描。
  - 严格防止精确白名单绕过通配符黑名单或通配符白名单绕过精确黑名单；DNS、HTTP、HTTPS SNI 判定逻辑完全一致。
  - 命中黑名单时自动标记冲突白名单（「被黑名单覆盖」/「部分子域被黑名单覆盖」），保留原白名单配置不静默删除；解除黑名单后提示已有白名单可能重新生效。
  - 后端 API 强制拦截对黑名单域名的一键加白请求（`409 Conflict`）。
- **域名黑名单管理页面（本地规则 + 远程订阅）**：
  - 本地规则支持新增、编辑、删除、单条启停、批量添加/导入、批量删除、导出、搜索、精确/通配符、备注、命中次数与最近命中时间。
  - 远程订阅支持开放纯文本 `https://` 格式（`#` 注释、大小写/末尾点规范化、去重、无效行报告）、多订阅源合并保留来源、直连/SOCKS5 拉取、更新周期（手动 / 6h / 12h / 24h / 7d）、本地原子持久化缓存、空文件/HTML 拒收、异常缩水保护（降幅超 50% 保留旧规则待确认）、SSRF/重定向内网拦截与 URL 凭据脱敏。
- **待授权域名与日志降噪**：
  - 新增独立「待授权域名」页面与统计，仅展示通过客户端授权、未命中黑/白名单、非本地检测的未知域名，支持一键精确加白或加入本地黑名单，处理后立即移除且不被历史日志复活。
  - 访问日志新增分类筛选（全部/已放行/待授权/黑名单拦截/客户端拒绝/本地响应/其他异常），默认隐藏重复黑名单记录，高频黑名单请求有界聚合避免写爆磁盘。
- **本地网络检测（Nintendo Switch / Switch 2）**：
  - 整合于「系统设置」，默认关闭；启用后仅对三个精确域名执行本地 DNS 重定向（动态读取 `gateway_ipv4`，绝不硬编码）与固定 HTTP `200 ok` 响应（严格 2 字节 `6F 6B`、`X-Organization: Nintendo`、`Content-Type: text/plain`、`Content-Length: 2`、`Cache-Control: no-store`，无换行/BOM/压缩/分块）。
  - 非 GET、非 `/`、非 `:80` 端口及 HTTPS 请求一律拒绝，绝不回退公网代理；命中远程黑名单时仍仅本地响应不产生外网连接；提供真实网关内部「一键自检」与外部测试命令。
  - **注**：真实 Nintendo Switch / Switch 2 兼容性尚待真机验收，本候选版本暂不标记为真机兼容。
- **文档与升级回滚**：
  - 新增 `configs/blacklist.example.txt`、`docs/subscription-format.md`、`docs/nintendo-connectivity-check.md`、`docs/upgrade-v1.0.0.md`。

## [v0.1.0-beta.2] - 2027-01-01（修复多架构 ARM64 构建与 Release 附件）

### 修复问题
- 修复 `Dockerfile` 中 `ARG TARGETARCH=amd64` 写死默认值导致 BuildKit 未按目标平台自动注入 `arm64` 的问题（此前 `v0.1.0-beta.1` 自动构建的 ARM64 镜像误含 `x86_64` 二进制）。
- 规范 GHCR 镜像标签为 `0.1.0-beta.2`（`docker/metadata-action` 标准 semver 格式，无 `v` 前缀）以及 `beta` 预发布标签。
- 在 `.github/workflows/release.yml` 中新增离线镜像 ELF 架构自动校验（`amd64: 0x3e` / `arm64: 0xb7`），并修复 `.env.example` 隐藏文件未打包上传的问题。

## [v0.1.0-beta.1] - 2027-01-01（首个公开预发布版本）

### 上游基线
- 上游项目：`https://github.com/mosajjal/sniproxy`
- 上游版本：`v2.5.0`（`c82caf725283a61778db840fe19c0c2938f9e98d`）
- 许可证：`BSD-3-Clause`（完整保留上游 `LICENSE` 与提交历史）

### 新增功能
- **严格白名单隔离模式（Fail-Closed）**：
  - 白名单域名 DNS 解析返回网关局域网 IP；非白名单域名在本地直接拒答（`NXDOMAIN` / `REFUSED`），禁止向上游 DNS 转发查询。
  - 配置缺失、解析失败或白名单为空时默认拒绝全部请求，禁止回退为开放代理，禁止自动探测公网 IP。
- **统一策略与协议控制**：
  - DNS、HTTP、HTTPS 共用同一份客户端 IP/CIDR 与域名白名单（支持精确匹配 `exact` 与严格标签边界通配符 `wildcard`）。
  - 保持 HTTPS 原始 TLS 加密透传，无需客户端安装根证书。
  - HTTP Host 与 HTTPS SNI 二次校验，默认拦截无 SNI/非法域名以及指向本机、私网（RFC1918）、Link-Local、CGNAT、ULA 与网关自身 IP 的代理连接。
  - 支持 IPv4/IPv6 模式控制（默认 `ipv4_only`），默认抑制 `HTTPS (65)` / `SVCB (64)` DNS 记录以降低 QUIC/ECH 绕过风险。
- **独立上游与配置一致性**：
  - 支持独立配置上游 DNS（`udp://`、`tcp://`、`tls://`、`https://`、`quic://`）与可选上游 SOCKS5 代理。
  - 严格校验 `upstream_dns_over_socks5` 组合（禁止 `udp`/`quic`，初始化失败直接报错不降级直连）。
  - 采用单一不可变 `RuntimeState` 原子快照热切换与 `HTTPTransport` 按版本隔离；区分热更新字段与需重启字段，避免假生效状态。
  - 支持 `SIGHUP` 热重载及配置原子持久化，且与管理后台保存操作串行化互斥。
- **内置中文 Web 管理后台（单二进制内嵌，零外部 CDN）**：
  - Apple 风格响应式界面，适配电脑与手机浏览器。
  - 五大功能页面：运行概览、域名白名单、访问日志（实时刷新/暂停、仅看拦截、同域名合并统计、一键精确加白、清空）、客户端管理（最近活动与流量统计）、系统设置（上游 DNS/SOCKS5、拒答策略、日志设置、备份与恢复、密码修改、版本信息）。
  - 安全认证：独立 `auth.json`（`scrypt` 哈希、`0600` 权限）、HttpOnly/SameSite=Strict Session、CSRF 令牌、IP 登录限流，以及独立于代理客户端的受信任管理来源 IP 白名单（`management.allowed_cidrs`）。
- **敏感凭据脱敏与安全备份恢复**：
  - 配置导出、设置回显、概览、访问日志与错误提示对 SOCKS5 密码及上游 DNS URL 凭据自动脱敏为 `REDACTED`。
  - 恢复脱敏备份或保存脱敏设置表单时，同端点自动保留原有真实凭据；更换主机时拒绝复用占位符。
- **Docker 与 OpenWrt 部署支持**：
  - 基于 `scratch` 的精简静态镜像，内置 Mozilla CA 根证书与 `Asia/Shanghai` / `UTC` 时区数据，支持 `linux/amd64` 与 `linux/arm64`。
  - 提供 Macvlan + Bridge 双网卡 Docker Compose 模板、`gw_priority` 覆盖文件、`.env.example` 与内核路由验证脚本。

### 已验证环境
- OpenWrt 24.10.0 + Docker Engine 28.0.1 + Docker Compose 2.30.1（Linux AMD64）
- Macvlan + Bridge 双网卡启动及独立局域网 IP
- Web 管理后台访问、Windows 客户端 GitHub HTTPS 代理访问、PS5 接入及未授权域名 DNS 拦截、访问日志记录及真实来源 IP 识别

### 已知限制
- ARM64 镜像已完成交叉编译与打包，尚未在真机环境中完成部署验证。
- 本项目不解密 HTTPS 流量，无法按 URL 路径进行细粒度过滤。
- 完整的网络隔离需配合路由器防火墙阻止受控设备直接访问公网 IP（含 IPv4 / IPv6）。
- 若客户端强制使用 DoH/DoT、ECH 或绕过本地 DNS 直接连接公网 IP，需依赖防火墙规则兜底。
