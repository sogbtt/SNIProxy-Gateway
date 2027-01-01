# PM_REPORT.md — SNIProxy-Gateway 阶段验收与整改追踪报告

本报告按阶段持续更新，客观记录每次开发与整改的 Git 分支、提交哈希、问题整改明细、自动化测试原始结果以及尚未在真实设备/Docker 环境中验证的项目。

---

## 一、项目基线信息

- **上游仓库**：`https://github.com/mosajjal/sniproxy`
- **上游基线版本**：`v2.5.0`（commit `c82caf725283a61778db840fe19c0c2938f9e98d`）
- **开发工具链**：Go `1.27.5 windows/amd64`、Git `2.56.1.windows.2`
- **当前验收分支**：`develop`（已完成发布前最后一次 P0/P1 整改、全量回归与竞态测试、桌面/手机浏览器交互验收及最新双架构 Docker 镜像构建）

---

## 二、发布前最后一次整改（Pre-Release Polish，当前最新交付）

针对 PM 对 `develop` `17fb5cf` 的有条件验收意见，经独立分支 `fix/pre-release-polish` 逐项完成整改、验证并合入 `develop`（零新增功能，不触碰真实路由器）：

### 2.1 提交哈希清单（已全部合入 `develop`）

| 顺序 | 提交哈希 | 类型与范围 | 整改对应项与摘要 |
|---|---|---|---|
| 1 | `01fa51c` | `fix(gateway)` | **P0-1 & P0-2**：修复 `SaveForRestart` 保存的待重启配置被后续 `MutateAndPersist` 热更新覆盖的问题（新增 `pendingRestartCfg` 与 `CopyHotReloadableFields`，落盘前自动合并已保存待重启字段与最新热更新字段）；严格区分「实际已保存待重启」与「仅尝试修改但被拒绝/取消」（`Stats.RecordReload` 仅记录重载错误，不再误标 `RestartRequired=true`，仅在 `SaveForRestart` 真正写盘成功后通过 `SetPendingRestart` 置位）；新增连续操作回归测试 `TestSaveForRestartPreservedAcrossMutationsAndCancelState` |
| 2 | `5c60661` | `fix(security)` | **P0-3**：新增 `internal/gateway/redact.go`（`RedactURL` / `RedactString` / `RedactConfig` / `RestoreRedactedSecrets`），对配置导出（YAML）、设置回显、运行概览、访问日志及错误提示中的 SOCKS5 密码与上游 DNS URL 密码/敏感查询参数（`token`/`key`/`secret`/`pass` 等）全面脱敏为 `REDACTED`；恢复脱敏备份或提交脱敏设置表单时自动保留原主机的真实凭据（更换主机时拒绝复用 `REDACTED` 防跨主机泄露）；新增单元测试 `TestRedactURLAndString`、`TestRestoreRedactedSecretsPreservesCredentials` 与管理 API 测试 `TestManagement_CredentialRedactionAndRestorePreservation` |
| 3 | `038b5fc` | `style(web)` | **P1-1 ~ P1-4**：在保持既有 Apple 风格前提下，将运行概览最近日志表格调整为单列宽卡片彻底消除横向滚动；修复客户端管理备注列中文逐字竖排问题（独立列宽与横向折行策略）；为手机端（`<= 820px`）访问日志新增专属卡片布局（`.mobile-log-list` / `.log-mcard`），域名、拦截原因与一键加白按钮无需横向滑动即可完整查看与操作（同时支持明细与同域名合并模式） |
| 4 | `482d369` | `merge` | 将 `fix/pre-release-polish` 以 `--no-ff` 合入 `develop` 并清理临时分支 |
| 5 | `ca8f8d1` | `docs(web)` | 使用最新 `develop` 二进制重新运行真实桌面（1440×900）与手机（390×844）浏览器交互验证，刷新全部 8 张截图至 `docs/screenshots/` |
| 6 | *本次文档提交* | `docs` | 更新 `PM_REPORT.md` 汇总最新镜像 SHA-256 与全量验收结果 |

### 2.2 最新双架构 Docker 测试镜像交付产物（本地 `dist/` 目录，基于 `develop` `ca8f8d1`）

| 产物文件 | 架构 | 大小 | RepoTags | SHA-256 |
|---|---|---|---|---|
| `dist/sniproxy-gateway-v0.1.0-test-linux-amd64.tar` | `linux/amd64` | 17.42 MiB | `sniproxy-gateway:v0.1.0-test`, `sniproxy-gateway:v0.1.0-test-amd64` | `a0cc5529f8b78a45bb3721f27fa0836cc97f5be43bb5d1d64cc5e543c4b897c8` |
| `dist/sniproxy-gateway-v0.1.0-test-linux-arm64.tar` | `linux/arm64` | 16.25 MiB | `sniproxy-gateway:v0.1.0-test`, `sniproxy-gateway:v0.1.0-test-arm64` | `7746fc440d65c37991850d03f348dd83ffe317855f0bf2005b6a063d16f0f005` |
| `dist/SHA256SUMS.txt` | — | 221 B | 校验清单（与上表完全一致） | — |

本机静态完整性验证全部通过（静态 ELF64 无 `PT_INTERP`、Docker v1.2 `manifest.json` + Layer DiffID 校验、内置 Mozilla CA 根证书与 `Asia/Shanghai` / `UTC` TZif 时区文件、暴露端口 `53/udp`、`53/tcp`、`80/tcp`、`443/tcp`、`8088/tcp`）。

### 2.3 最新自动化测试与 `-race` 竞态检测原始输出

```text
=== 常规全量测试 ===
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	0.120s
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	0.049s
ok  	github.com/mosajjal/sniproxy/v2/internal/management	0.718s
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	0.025s
ok  	github.com/mosajjal/sniproxy/v2/tests	2.156s
ok  	github.com/mosajjal/sniproxy/v2/cmd/sniproxy	0.064s
ok  	github.com/mosajjal/sniproxy/v2/pkg/acl	14.079s
ok  	github.com/mosajjal/sniproxy/v2/pkg/doh	0.020s

=== -race 竞态检测全量测试 ===
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	1.242s
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	1.089s
ok  	github.com/mosajjal/sniproxy/v2/internal/management	5.832s
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	1.048s
ok  	github.com/mosajjal/sniproxy/v2/tests	3.191s
ok  	github.com/mosajjal/sniproxy/v2/cmd/sniproxy	1.078s
EXIT_CODE=0
```

### 2.4 最新桌面端与手机端真实浏览器复测结果（`develop` `482d369`，端口 `127.0.0.1:18088`）

- **P1-1 运行概览表格（1440×900）**：两个 `.table-wrap` 容器宽度 `1115.20px`，内部 `<table>` 宽度均为 `1115.20px`，**0 横向溢出**（详见 `docs/screenshots/01-overview-desktop.png`）。
- **P1-2 客户端管理备注列（1440×900）**：中文备注单元格实测宽度 `273.91px`（高度 `48.80px` / `58.10px`），自然横向排布，彻底消除中文竖排（详见 `docs/screenshots/04-clients-desktop.png`）。
- **P0-2 取消待重启修改状态（1440×900）**：在系统设置页修改 `max_entries` 从 `5000` 为 `6000` → 弹出「需要重启容器后生效」确认框 → 点击「取消」→ `#restart-banner` 保持隐藏且磁盘 `gateway.yaml` 仍为 `max_entries: 5000`。
- **P1-3 手机端访问日志卡片布局（390×844）**：桌面表格 `.logs-desktop-card` 自动隐藏，展示 7 张 `.log-mcard` 卡片；页面宽度 `375.20px <= 390px`（0 横向滚动）；`telemetry.ads.example.com` 与 `cdn.blocked-update.example.net` 卡片内域名、红底「域名未在白名单」原因及蓝色「一键加白」按钮（右边界 `346.40px <= 390px`）均无需滑动即可直接查看与点击（详见 `docs/screenshots/07-logs-mobile.png`）。
- **桌面端与手机端一键加白及磁盘持久化**：桌面端合并视图加白 `store.playstation.com`、手机端卡片加白 `telemetry.ads.example.com`、桌面端新增并删除 `api.github.com` 均即时生效；停止服务后核查磁盘 `gateway.yaml`，确认两项均以 `match_type: exact` 持久化保存，且已删除域名不再残留。

---

## 三、前期阶段三 & 阶段四验收记录（`17fb5cf`）

### 2.1 提交哈希清单（已全部合入 `develop`）

| 顺序 | 提交哈希 | 类型与范围 | 内容摘要 |
|---|---|---|---|
| 1 | `6d93e85` | `fix(deploy)` | 修正 `gw_priority` 最低 Compose 版本为 `v2.33.1`，统一 `setup-network.sh` 引用 `deployments/docker/gateway.minimal.yaml` |
| 2 | `9a2d7fb` | `fix(build)` | 静态二进制内嵌 `time/tzdata` 并在离线 Docker 镜像层补齐 `/usr/share/zoneinfo/Asia/Shanghai`、`/usr/share/zoneinfo/UTC`、`/etc/localtime` 与 TZif 自检 |
| 3 | `3cdae01` / `f9ec8a9` | `fix(gateway)` | 统一 `ReloadFromFile`（SIGHUP）、`MutateAndPersist` 与 `SaveForRestart` 共用 `reloadMu` 串行锁，杜绝并发热加载与后台保存导致旧配置覆盖新配置（含并发测试 `TestSerializedMutateAndReloadNoStaleOverwrite`） |
| 4 | `60705a0` | `feat(gateway)` | 扩展 `ManagementConfig`（默认 `192.168.1.53:8088`，受信任管理来源 `allowed_cidrs` 独立于代理客户端白名单）；在 `internal/logging` 实现同域名合并统计与实时客户端活动追踪 |
| 5 | `b7058a4` | `feat(web)` | 开发零外部 CDN/字体/脚本、单二进制 `go:embed` 内嵌的 Apple 风格响应式中文 Web UI（运行概览、域名白名单、访问日志、客户端管理、系统设置） |
| 6 | `8cc48a8` | `feat(management)` | 实现独立管理 HTTP 服务、scrypt 密码独立存储（`auth.json` 权限 0600）、有界 HttpOnly/SameSite Session、CSRF、IP 登录限流、Linux/Windows 真实 CPU/内存监控及五大模块全部 REST API |
| 7 | `1abc0bc` | `test(management)` | 补充管理后台安全与业务全流程自动化测试（PS5 等非受信任来源 403 拦截、首次初始化、限流 429、CSRF 403、密码修改吊销旧会话、一键精确加白不扩大通配符范围、需重启字段 409 提示、导出配置不含凭据、重启磁盘持久化） |
| 8 | `dd2e54f` / `a879292` | `docs(deploy)` | `Dockerfile`、镜像打包工具、最简配置与 `docs/deployment-zh.md` 全面启用 8088 管理端口与受信任管理白名单说明 |
| 9 | `e40249c` | `style(web)` | 优化中屏表格紧凑间距与溢出截断，并归档 8 张真实浏览器桌面/移动端运行截图至 `docs/screenshots/` |
| 10 | *本次文档提交* | `docs` | 更新 `PM_REPORT.md` 与 `ROADMAP.md` |

### 2.2 含完整中文 Web UI 的 Docker 测试版交付产物（本地 `dist/` 目录，commit `e40249c`）

| 产物文件 | 架构 | 大小 | RepoTags | SHA-256 |
|---|---|---|---|---|
| `dist/sniproxy-gateway-v0.1.0-test-linux-amd64.tar` | `linux/amd64` | 17.40 MiB | `sniproxy-gateway:v0.1.0-test`, `sniproxy-gateway:v0.1.0-test-amd64` | `f9c3c0b7b65ab2fe5b0755455a8a02f685ba3e02e4887ad483cd3dfaeb3c85b8` |
| `dist/sniproxy-gateway-v0.1.0-test-linux-arm64.tar` | `linux/arm64` | 16.25 MiB | `sniproxy-gateway:v0.1.0-test`, `sniproxy-gateway:v0.1.0-test-arm64` | `ecf1fec1b37af1fae2b82a500616fb87f27d0efde3515edac3c1e21aec637d3f` |
| `dist/SHA256SUMS.txt` | — | 221 B | 校验清单 | — |

**已在本机完成的静态完整性自检**：
- 静态 ELF64 校验：`amd64` (`EM_X86_64`) 与 `arm64` (`EM_AARCH64`) 均无 `PT_INTERP` 动态依赖，`/sniproxy` 权限 `0755`，内嵌全部中文前端静态资源与 Go IANA `tzdata`；
- Docker v1.2 `docker save`/`load` 格式校验：`manifest.json`、`repositories`、Config SHA256、`layer.tar` DiffID 一致，暴露端口 `53/udp`、`53/tcp`、`80/tcp`、`443/tcp`、`8088/tcp`；
- 内置证书与时区校验：`etc/ssl/certs/ca-certificates.crt` 有效 PEM 证书包 + `usr/share/zoneinfo/Asia/Shanghai` & `etc/localtime` 有效 TZif 文件。

### 2.3 真实浏览器端到端交互验收与重启持久化实测

在本机编译并启动真实 `sniproxy.exe --strict-gateway`（UDP/TCP DNS `15353`、HTTP `18080`、HTTPS `18443`、管理后台 `18088`），先注入真实 DNS/HTTP/HTTPS 放行与拦截流量，随后使用真实浏览器完成全部交互验证并留存截图：
- **桌面端（1440×900）**：完成首次密码初始化 → 验证运行概览真实指标（CPU/内存/DNS 11 次/拦截 2 次/实时日志）→ 新增域名 `docs.example.org` 即时生效 → 访问日志开启“仅看拦截 + 同域名合并统计”，对 `store.playstation.com`（3 次拦截）执行「一键精确加白」并验证暂停/恢复刷新 → 验证客户端管理真实最近活动与统计 → 验证系统设置全部区块与上游基线 `v2.5.0` → 切回白名单确认 `store.playstation.com`（精确匹配）存在并删除 `docs.example.org`；全程 **0 控制台错误**，全部 API 返回 200/201。
- **移动端（390×844）**：侧边栏自动隐藏，顶部紧凑标题栏 + 底部 5 标签 iOS 风格 Tab Bar 正常切换，无页面级横向溢出破版。
- **真实进程重启持久化验证**：终止并重启 `sniproxy.exe` 进程后实测：
  - `store.playstation.com` → `NOERROR 192.168.1.53`（一键加白已持久化）；
  - `sub.store.playstation.com` → `NXDOMAIN`（严格精确匹配，未扩大授权范围）；
  - `docs.example.org` → `NXDOMAIN`（删除已持久化）；
  - `POST /api/v1/auth/login` 使用已设置密码 → `HTTP 200 authenticated=true`（`auth.json` 持久化正常）。
- **已归档真实运行截图（`docs/screenshots/`）**：
  - `01-overview-desktop.png`、`02-domains-desktop.png`、`03-logs-desktop.png`、`04-clients-desktop.png`、`05-settings-desktop.png`、`05b-settings-desktop-bottom.png`、`06-overview-mobile.png`、`07-logs-mobile.png`

### 2.4 最新全量自动化测试与 `-race` 竞态检测原始结果
```text
=== ALL INTERNAL + MANAGEMENT + E2E + RACE ===
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	1.217s
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	1.078s
ok  	github.com/mosajjal/sniproxy/v2/internal/management	5.480s
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	1.042s
ok  	github.com/mosajjal/sniproxy/v2/tests	3.239s
ok  	github.com/mosajjal/sniproxy/v2/cmd/sniproxy	1.061s
RACE_EXIT=0
```

---

## 三、阶段 2.2（前期核心收尾与首版无 UI 镜像记录）

### 2.2.1 新增提交哈希清单（已全部合入 `develop`）

| 顺序 | 提交哈希 | 类型与范围 | 内容摘要 |
|---|---|---|---|
| 1 | `dad5a52` | `fix(gateway)` | 为每个不可变 `RuntimeState` 绑定专属 `*http.Transport` 并在热更新切换后调用 `CloseIdleConnections()`，彻底修复 HTTP 连接池跨配置版本复用问题；新增 `TestReview_HTTPPoolIsolatedAcrossConfigVersions` |
| 2 | `4398d10` | `fix(deploy)` | 精确修正 `gw_priority` 的版本要求为 **Docker Engine >= 28.0.0（API >= 1.48）且 Docker Compose >= v2.33.0** |
| 3 | `cdd1dec` | `fix(gateway)` | 新增 `ParseLogLevel` 严格校验并在启动与热更新时同步生效 `zerolog.SetGlobalLevel`，修复 `logging.level` 热更新未生效问题；新增 `TestHotReloadLogLevelTakesEffect` |
| 4 | `1babf68` | `merge` | 将 `fix/phase-2-review` 全部整改合并至 `develop` |
| 5 | `bfbb4cb` | `build(docker)` | 更新 `Dockerfile`（兼容 Go 1.27，内置 CA 根证书与时区，默认严格模式入口），新增离线跨平台 Docker v1.2 镜像打包与自检工具 `scripts/build-docker-tar.go` 与 `scripts/build-release-images.ps1` |
| 6 | `7a6c103` | `docs(deploy)` | 新增最简可运行配置 `deployments/docker/gateway.minimal.yaml`（已纳入单测校验）、统一 Compose 默认镜像标签 `sniproxy-gateway:v0.1.0-test`、新增中文部署手册 `docs/deployment-zh.md` |
| 7 | `dd22099` | `merge` | 将 `feature/docker-test-release` 合并至 `develop` |
| 8 | *本次文档提交* | `docs` | 更新 `PM_REPORT.md` 记录 2.2 收尾整改与 Docker 离线镜像 tar 产物信息 |

### 2.2.2 Docker 测试版交付产物（本地 `dist/` 目录，已通过静态完整性与 ELF 自检）

| 产物文件 | 架构 | 大小 | RepoTags | SHA-256 |
|---|---|---|---|---|
| `dist/sniproxy-gateway-v0.1.0-test-linux-amd64.tar` | `linux/amd64` | 16.53 MiB | `sniproxy-gateway:v0.1.0-test`, `sniproxy-gateway:v0.1.0-test-amd64` | `8753e91ef3cb37829d89f952472b629e04dc9552b84ce1d5583af4011bb78913` |
| `dist/sniproxy-gateway-v0.1.0-test-linux-arm64.tar` | `linux/arm64` | 15.43 MiB | `sniproxy-gateway:v0.1.0-test`, `sniproxy-gateway:v0.1.0-test-arm64` | `4a77863cbe51826b5ccf7eaa6d0663042b336f6fb31a23a1e245e3c2df2c7f2a` |
| `dist/SHA256SUMS.txt` | — | 221 B | 校验清单 | — |

**已在本机完成的产物校验**：
- 静态 ELF64 校验：验证 `amd64` (`EM_X86_64`) 与 `arm64` (`EM_AARCH64`) 均无 `PT_INTERP` 动态链接器依赖，且 `/sniproxy` 权限为 `0755`；
- Docker v1.2 `docker save`/`load` 格式校验：验证 `manifest.json`、`repositories`、`<config>.json` 哈希一致、`layer.tar` SHA-256 与 `rootfs.diff_ids[0]` 完全匹配；
- 内嵌 Mozilla 根证书校验：`etc/ssl/certs/ca-certificates.crt` 通过 `x509.CertPool.AppendCertsFromPEM` 解析验证（确保容器内 DoH/DoT 正常工作）；
- 配套部署文件：`deployments/docker/gateway.minimal.yaml`（通过 `TestLoadExampleConfig` 严格校验）、`deployments/docker/docker-compose.yml`、`deployments/docker/docker-compose.gw-priority.yml`、`docs/deployment-zh.md`。

### 2.2.3 2.2 合并前全量回归测试原始摘要
```text
=== UNIT & E2E ===
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	0.041s
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	0.043s
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	0.037s
ok  	github.com/mosajjal/sniproxy/v2/tests	2.081s
ok  	github.com/mosajjal/sniproxy/v2/cmd/sniproxy	0.055s
=== RACE ===
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	1.073s
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	1.057s
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	1.042s
ok  	github.com/mosajjal/sniproxy/v2/tests	3.083s
```

---

## 三、阶段 2.1 整改验收记录（已合入 `develop`）

### 2.1 提交哈希清单（`develop..fix/phase-2-review`）

| 顺序 | 提交哈希 | 类型与范围 | 整改内容摘要 |
|---|---|---|---|
| 1 | `b155e21` | `fix(gateway)` | 引入单一不可变 `RuntimeState` 原子快照（配置 + 策略 + 独立上游 DNS + 拨号器同版本绑定）；新增 `DetectRestartRequiredChanges` 与 `*RestartRequiredError` 明确拦截必须重启字段；自研 `buildStrictDialer` 修复无认证 SOCKS5 空指针风险并严禁 SOCKS5/上游 DNS 组合静默降级为直连 |
| 2 | `e60a7f0` | `fix(stats)` | 重构精准互斥统计口径：区分 `PolicyAllowed`、`Allowed`、`PolicyDenied`、`UpstreamFailed` 与 `PendingRestartFields`；HTTP 严格按请求计数（覆盖 Keep-Alive 复用），HTTPS 严格按连接在最终结果确定时计数 1 次（消除先放行后失败重复计数） |
| 3 | `b061f57` | `fix(deploy)` | 统一 Compose、脚本与文档目录为 `${GATEWAY_DATA_DIR:-/opt/sniproxy-gateway}/{config,logs}`；删除 Macvlan `gateway` 与 `aux_addresses` 重复预留；新增 `docker-compose.gw-priority.yml` 显式指定 Bridge 默认出口；修复 `scratch` 镜像路由验证改用 `nsenter` / `/proc/<PID>/net/route` 纯 POSIX 解码（绝不将 `docker inspect` 当作默认路由验证成功） |
| 4 | `9035aa4` | `test(gateway)` | 补全 7 项独立验收测试（合法 ClientHello 缺 SNI、未授权客户端访问已授权 HTTPS、实际自动跟随 302 允许与拒绝目标、双真实本地 UDP 上游 DNS 并发切换、SOCKS5 故障/非法组合/重启字段拒热更、HTTPS 与 SVCB 分别验证、HTTP Keep-Alive 与 HTTPS 连接失败统计准确性），关键拒绝场景同时断言上游查询次数与实际拨号次数为 0 |
| 5 | `31475be` | `feat(gateway)` | 新增原子配置持久化（`SaveConfigFile` 临时文件 + `fsync` + `rename`、`ApplyAndPersist` 内存磁盘强一致、`ExportConfigYAML`）及第三阶段认证接口设计文档 `docs/phase3-auth-persistence-design.md`（按指令暂缓完整前端 UI 开发） |
| 6 | *本次文档提交* | `docs` | 新增根目录 `PM_REPORT.md`，并更新 `AGENTS.md` 记录 2.1 架构与统计约束 |

### 2.2 PM 审查意见逐项整改核对表

| 优先级 | 审查项 | 整改落点 | 状态 |
|---|---|---|---|
| **P0** | 统一策略、上游解析器、运行配置版本快照，同一请求不混用新旧配置 | `internal/gateway/gateway.go` (`RuntimeState` 单一 `atomic.Pointer`；DNS/HTTP/HTTPS 入口单次加载并绑定到请求/连接上下文)；`internal/policy/engine.go` (`Snapshot` 独立评估) | **已完成并测试通过** |
| **P0** | 明确区分热更新字段与必须重启字段，拒绝假生效 | `internal/gateway/config.go` (`DetectRestartRequiredChanges`、`RestartRequiredError`)；`internal/gateway/stats.go` (`RestartRequired`、`PendingRestartFields`) | **已完成并测试通过** |
| **P0** | 严格校验 SOCKS5 与上游 DNS 组合，失败或协议不支持直接报错，严禁静默降级直连 | `internal/gateway/config.go` (`Validate` 禁止空 SOCKS5 配合 `upstream_dns_over_socks5`、禁止 `udp`/`udp6`/`quic` 走 SOCKS5)；`internal/gateway/gateway.go` (`buildStrictDialer`、`buildStrictUpstreamDNS`、`dialWithState`) | **已完成并测试通过** |
| **P0** | 统一 Compose、部署脚本与文档挂载目录 | `deployments/docker/docker-compose.yml`、`deployments/openwrt/setup-network.sh`、`docs/docker-network-design.md` 统一为 `/opt/sniproxy-gateway/{config,logs}` | **已完成** |
| **P0** | 删除 Macvlan `gateway` 与 `aux_addresses` 重复预留 | `deployments/docker/docker-compose.yml` 删除 `aux_addresses` 重复声明，仅保留 `ip_range: ${LAN_GATEWAY_IP}/32` 与 `gateway` | **已完成** |
| **P0** | 支持 `gw_priority` 显式指定 Bridge 为默认出口；旧版 Docker 提供可靠路由验证 | 新增 `deployments/docker/docker-compose.gw-priority.yml`；旧版使用基础文件 + `verify-network.sh` 内核路由校验 | **已完成（真机待验证）** |
| **P0** | 修复 `scratch` 镜像缺少 `sh/ip` 时的路由验证逻辑，不得把 `docker inspect` 当作验证成功 | `deployments/openwrt/verify-network.sh` 改用 `nsenter -t $PID -n ip route` 或读取 `/proc/$PID/net/route`（纯 POSIX `$((0x...))` 兼容 OpenWrt BusyBox），无法读取内核路由时直接 `exit 1` | **已完成（真机待验证）** |
| **P1** | 补全 7 项独立自动化测试并双断言上游查询数与实际拨号数 | `tests/gateway_review_test.go`（7 项独立测试全部实测通过，无删除或弱化既有测试） | **已完成并测试通过** |
| **P1** | 区分策略放行、策略拒绝、上游连接失败；HTTP 按请求、HTTPS 按连接计数 | `internal/gateway/stats.go`、`internal/gateway/gateway.go`、`pkg/httpproxy.go`、`pkg/https.go`（`httptrace` 追踪 Keep-Alive 复用，单闭环恰好计数 1 次） | **已完成并测试通过** |

### 2.3 2.1 整改后自动化测试与编译原始结果

#### 1) 单元测试与端到端测试（`go test -v -count=1 ./internal/... ./tests/...`）
```text
PASS
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	0.735s
PASS
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	0.229s
PASS
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	0.380s
=== RUN   TestStrictGateway_DNSWhitelistZeroLeakAndBoundaries
--- PASS: TestStrictGateway_DNSWhitelistZeroLeakAndBoundaries (0.00s)
=== RUN   TestStrictGateway_HTTPAndHTTPSConsistencyAndResumableDownload
--- PASS: TestStrictGateway_HTTPAndHTTPSConsistencyAndResumableDownload (0.08s)
=== RUN   TestStrictGateway_IPVersionBehaviorControl
--- PASS: TestStrictGateway_IPVersionBehaviorControl (0.00s)
=== RUN   TestStrictGateway_BlockNonPublicDestinations
--- PASS: TestStrictGateway_BlockNonPublicDestinations (0.01s)
=== RUN   TestStrictGateway_MissingConfigRefusesToStartOpenProxy
--- PASS: TestStrictGateway_MissingConfigRefusesToStartOpenProxy (2.74s)
=== RUN   TestStrictGateway_EmptyWhitelistDeniesAll
--- PASS: TestStrictGateway_EmptyWhitelistDeniesAll (0.00s)
=== RUN   TestStrictGateway_FailedReloadNeverExpandsAccess
--- PASS: TestStrictGateway_FailedReloadNeverExpandsAccess (0.00s)
=== RUN   TestStrictGateway_UpstreamDNSFailureMaintainsIsolation
--- PASS: TestStrictGateway_UpstreamDNSFailureMaintainsIsolation (0.00s)
=== RUN   TestStrictGateway_ConcurrentClientsAndHotReloadStability
--- PASS: TestStrictGateway_ConcurrentClientsAndHotReloadStability (0.00s)
=== RUN   TestReview_TLSClientHelloWithoutSNI
--- PASS: TestReview_TLSClientHelloWithoutSNI (0.00s)
=== RUN   TestReview_UnauthorizedClientHTTPSAllowedDomain
--- PASS: TestReview_UnauthorizedClientHTTPSAllowedDomain (0.00s)
=== RUN   TestReview_HTTPFollow302ToAllowedAndBlockedTargets
--- PASS: TestReview_HTTPFollow302ToAllowedAndBlockedTargets (0.00s)
=== RUN   TestReview_DualIndependentUpstreamDNSConcurrentSwitch
--- PASS: TestReview_DualIndependentUpstreamDNSConcurrentSwitch (0.37s)
=== RUN   TestReview_SOCKS5FailureInvalidCombosAndRestartGuard
--- PASS: TestReview_SOCKS5FailureInvalidCombosAndRestartGuard (0.00s)
=== RUN   TestReview_DNSHttpsAndSvcbRecords
--- PASS: TestReview_DNSHttpsAndSvcbRecords (0.00s)
=== RUN   TestReview_HTTPKeepAliveAndHTTPSFailureMetricsAccuracy
--- PASS: TestReview_HTTPKeepAliveAndHTTPSFailureMetricsAccuracy (0.02s)
PASS
ok  	github.com/mosajjal/sniproxy/v2/tests	4.161s
GATEWAY_UNIT_E2E_EXIT=0
```

#### 2) Go 竞态检测（`go test -race -count=1 ./internal/... ./tests/...`）
```text
ok  	github.com/mosajjal/sniproxy/v2/internal/gateway	1.899s
ok  	github.com/mosajjal/sniproxy/v2/internal/logging	1.284s
ok  	github.com/mosajjal/sniproxy/v2/internal/policy	1.439s
ok  	github.com/mosajjal/sniproxy/v2/tests	4.709s
RACE_EXIT=0
```

#### 3) 上游核心包兼容性回归测试
```text
ok  	github.com/mosajjal/sniproxy/v2/cmd/sniproxy	0.799s
ok  	github.com/mosajjal/sniproxy/v2/pkg/acl	14.542s
ok  	github.com/mosajjal/sniproxy/v2/pkg/doh	0.216s
ok  	github.com/mosajjal/sniproxy/v2/pkg	30.526s   (excluding public-DNS test)
UPSTREAM_OFFLINE_EXIT=0,0
```

#### 4) 上游公网依赖测试（原样保留并如实记录）
```text
=== RUN   TestDNSClient_lookupDomain4
=== RUN   TestDNSClient_lookupDomain4/test1
    dns_test.go:31: DNSClient.lookupDomain4() error = upstream connection closed with request in flight, wantErr false
=== RUN   TestDNSClient_lookupDomain4/test2
    dns_test.go:31: DNSClient.lookupDomain4() error = upstream connection closed with request in flight, wantErr false
--- FAIL: TestDNSClient_lookupDomain4 (0.18s)
UPSTREAM_PUBLIC_EXIT=1
```
说明：原版 `pkg/dns_test.go` 硬编码请求公网 `tcp://1.1.1.1:53`，当前本机网络环境中断明文 TCP 53 连接导致失败；按规范未修改或删除该上游用例。

#### 5) 跨平台静态编译验证
```text
BUILD_EXIT=linux/amd64:0,linux/arm64:0,windows/amd64:0
```

---

## 三、历史阶段摘要

### 阶段 2（初版提交，已合入 `develop` `6950334`）
- `10f043c`：`docs: initialize AGENTS.md and ROADMAP.md for gateway project`
- `a894e02` / `0d02745`：`feat(policy): implement strict fail-closed domain, client, and destination policy engine`
- `1f5d7c2` / `5e93f78`：`feat(logging): add bounded access audit log store with structured reasons`
- `b0f6421` / `956ca85` / `21cc3bd` / `9d4fc96`：`GatewayHooks` 扩展点、严格网关协调器与初版 14 场景 E2E 测试
- `a41dd40` / `47b86db`：初版 OpenWrt + MOMO 双网卡设计文档与脚本
- `6950334`：更新 `ROADMAP.md`

### 阶段 1（源码分析与 Git 初始化，基线 `c82caf7`）
- 完整保留上游 `mosajjal/sniproxy` `v2.5.0` 提交历史与 `LICENSE`（BSD-3-Clause）；
- 建立 `upstream`（`no_push`）、`upstream-sync`、`main`、`develop` 分支体系；
- 实测确认 Go 1.27.5 移除了 Go 1.26 实验开关 `GOEXPERIMENT=goroutineleakprofile`（默认内置启用）。

---

## 五、尚未验证项目（待 Docker / OpenWrt 真机环境验证）

当前开发机为无 Docker 的 Windows 环境，以下项目**均如实标记为「待验证」**：

1. **待验证**：在真实 OpenWrt Docker 宿主机上执行 `docker load -i sniproxy-gateway-v0.1.0-test-linux-<arch>.tar` 实际导入含 Web UI 镜像并拉起容器（本机已完成 Docker v1.2 tar 结构、DiffID、ELF 静态链接头、内置 Mozilla CA 与 `Asia/Shanghai` TZif 的静态校验）。
2. **待验证**：Docker Engine / Compose 在 OpenWrt 24.10.0 实际创建 `00_gw_egress_bridge` 与 `99_gw_lan_macvlan`（确认无 Macvlan IPAM 冲突）及 `gw_priority` 覆盖文件（Docker >= 28.0 / Compose >= v2.33.1）生效情况。
3. **待验证**：在真实 `scratch` 容器运行环境下执行 `deployments/openwrt/verify-network.sh`，通过 `nsenter` 或 `/proc/<PID>/net/route` 实测确认内核默认路由指向 `172.28.0.1` 且 LAN 客户端回包走 Macvlan。
4. **待验证**：OpenWrt 宿主机 `dnsmasq (53)`、`LuCI (80/443)` 零端口冲突，及与 MOMO / sing-box 透明代理长期共存时无 DNS 劫持/代理回环。
5. **待验证**：真实 PS5 设备接入隔离网关后的客户端真实源 IP 识别（`192.168.1.99`）、PS5 访问管理口 `192.168.1.53:8088` 被 403 拒绝、局域网电脑/手机访问 `http://192.168.1.53:8088` 正常管控、白名单放行、非白名单阻断、宿主机抓包 DNS 零外泄、公网 GitHub 下载重定向/断点续传及容器停止后断网回归。
6. **待验证**：Linux 容器内发送 `SIGHUP`（`docker kill -s HUP sniproxy-gateway`）触发热重载及重启字段告警日志实测。
