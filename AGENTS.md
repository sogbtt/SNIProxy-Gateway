# AGENTS.md — SNIProxy-Gateway 项目交接与开发指南

本文档面向参与本项目维护、二次开发或自动化协作的工程师与 AI 助手，记录项目背景、架构约束、Git 工作流、测试规范及关键避坑事项。

---

## 1. 项目背景与定位

- **项目名称**：SNIProxy-Gateway（局域网白名单隔离网关）
- **上游基线**：`https://github.com/mosajjal/sniproxy`
  - 参考基线版本：`v2.5.0`
  - 上游提交 SHA：`c82caf725283a61778db840fe19c0c2938f9e98d`
  - 开源许可证：BSD-3-Clause（原仓库 `LICENSE` 完整保留，严禁删除或破坏上游提交历史）
- **核心使用场景**：
  - 在 OpenWrt 24.10.0（Docker + firewall4/nftables + MOMO/sing-box 透明代理）环境中，将受限设备（如 PS5）通过防火墙限制为仅允许访问局域网。
  - 由单容器独立局域网 IP 的 SNIProxy-Gateway 提供独立 DNS 与 HTTP/HTTPS 透明 SNI 代理。
  - 白名单域名解析为网关自身局域网 IP，由网关代为访问真实公网服务器（保持 HTTPS 原始加密，无需客户端安装证书）；非白名单域名在本地直接拒答（`NXDOMAIN` 或 `REFUSED`），**严禁向上游 DNS 转发**。

---

## 2. 架构设计原则（硬性约束）

1. **最小侵入上游核心**：
   - 上游 `pkg/`（`dns.go`、`httpproxy.go`、`https.go`、`conf.go`）与 `cmd/sniproxy/main.go` 仅引入极简的 `GatewayHooks` 可选回调接口。
   - 未启用严格网关模式时（`GatewayHooks == nil`），100% 保持原版行为及既有单元测试兼容，确保后续 `upstream-sync` 低成本合并。
2. **新增能力高内聚于 `internal/` 与 `web/`**：
   - `internal/policy/`：统一白名单策略引擎（域名精确/安全通配符匹配、客户端来源 IP/CIDR 白名单、目标非公网 IP 拦截、原子快照无锁读与 Fail-Closed 热重载）。
   - `internal/logging/`：结构化访问审计日志（带容量上限的环形缓存、拒绝原因枚举、检索过滤与清理）。
   - `internal/gateway/`：严格网关协调器（配置校验与持久化、独立上游 DNS 原子热切换、活动连接与流量统计、`pkg.GatewayHooks` 实现）。
   - `internal/management/` + `web/`：第三阶段实现的轻量级中文 Web 管理后台（Apple 风格、身份认证、单二进制内嵌）。
3. **Fail-Closed（故障默认拒绝）与单一快照一致性不可违背**：
   - 严格模式必须通过显式入口启动（如 `--strict-gateway`、`--gateway-config <file>` 或环境变量 `SNIPROXY_GATEWAY_STRICT=true` / `SNIPROXY_GATEWAY_CONFIG=<file>`）。
   - 严格模式初始化失败时，**禁止回退到原版开放模式**，必须立即报错退出。
   - 所有安全策略（白名单、客户端列表、目标 IP 拦截器、独立上游 DNS 客户端、严格出站拨号器）必须在对外监听之前**同步初始化完成**，并打包至单一不可变 `RuntimeState` 通过单个 `atomic.Pointer` 切换；单次请求/连接全程复用入口加载的同一快照，绝不混用新旧配置。
   - 明确区分热更新字段与必须重启字段（监听地址、出站网卡、日志路径/上限）：修改必须重启字段时热更新直接返回 `*gateway.RestartRequiredError` 并保留旧快照，绝不制造假生效状态。
   - 明确要求 SOCKS5 出网或 `upstream_dns_over_socks5: true` 时，初始化失败或协议不支持（如 `udp`/`udp6`/`quic` 走 SOCKS5）直接报错，**禁止静默降级为直连**。
   - 统计指标严格区分策略放行（`PolicyAllowed`）、成功转发（`Allowed`）、策略拒绝（`PolicyDenied`）与上游失败（`UpstreamFailed`）；HTTP 按请求计数（覆盖 Keep-Alive 复用），HTTPS 按连接在最终态恰好计数一次。
   - 空白名单拒绝全部请求；配置热更新失败时保留上一份有效快照，绝不清空规则或扩大访问权限；上游 DNS 故障时绝不解除限制。
   - 严格模式**禁止自动探测公网 IP**（不调用 `GetPublicIPv4`/`GetPublicIPv6`）。
   - 每阶段验收及整改记录持续追加维护于根目录 `PM_REPORT.md`。
4. **DNS / HTTP / HTTPS 三面统一鉴权与防 SSRF**：
   - 三者共用同一 `policy.Engine` 实例。
   - HTTP 代理必须在 `http.Transport.DialContext` 中使用网关独立上游 DNS 解析，并对解析后的最终目标 IP 做非公网地址校验（`Unmap` 后拦截 Loopback、RFC1918、Link-Local、CGNAT、ULA、Multicast、Unspecified、网关自身 IP），避免 OS DNS 绕过、DNS 回环与 DNS Rebinding。
   - HTTPS 代理在提取 SNI 后做统一策略校验，并在上游 DNS 解析出目标 IP 后、TCP 拨号前执行同样严格的目标 IP 校验；无 SNI 或非法域名一律拒绝。
   - DNS 严格模式下对 `HTTPS`/`SVCB` 记录默认返回空 NODATA 以抑制 QUIC/ECH 绕过，对 `ipv4_only` 模式的 `AAAA` 返回空 NODATA，对非白名单任意记录类型本地拒答且上游查询数为 0。

---

## 3. Git 仓库与分支规范

- **Remote 配置**：
  - `upstream`：`https://github.com/mosajjal/sniproxy.git`（push 已设为 `no_push`）
  - `origin`：后续绑定二次开发私有/个人远程仓库（当前暂未推送外部）
- **分支模型**：
  - `main`：稳定发布分支
  - `develop`：日常开发与集成分支
  - `upstream-sync`：跟踪 `upstream/master`，用于定期同步原作者更新
  - `feature/*`、`fix/*`、`release/*`：功能开发、缺陷修复与发布准备分支
- **提交规范（Conventional Commits）**：
  - 前缀：`feat`、`fix`、`refactor`、`docs`、`test`、`chore`、`build`
  - 每个独立功能/修复单独提交，禁止多个不相关功能打包一次提交。
  - 禁止未经授权强制推送或改写历史。
- **版本标签**：二次开发使用独立前缀 `gateway-v0.1.0`，避免与上游 `v2.x.y` 冲突。

---

## 4. 工具链与 Go 版本兼容说明（已实测）

- 上游 `go.mod` 声明 `go 1.26.0`，原版 `Dockerfile` 与 `.github/workflows/go.yml` 设置了 `GOEXPERIMENT=goroutineleakprofile,jsonv2`。
- **Go 1.26 vs Go 1.27 实测差异**：
  - 在 **Go 1.27.5** 中，`goroutineleakprofile` 已成为默认内置特性且实验开关被移除；若传入 `GOEXPERIMENT=goroutineleakprofile,jsonv2`，构建会直接失败（`go: unknown GOEXPERIMENT goroutineleakprofile`）。
  - 在 Go 1.27+ 环境下**不要设置** `GOEXPERIMENT=goroutineleakprofile`，`TestGoroutineLeakProfile_DetectsKnownLeak` 等测试无需实验标志即可直接通过。
  - 在 `Dockerfile` 和 CI 中，必须根据实际基础镜像版本（`golang:1.26-alpine` vs `golang:1.27-alpine`）匹配是否设置 `GOEXPERIMENT`。

---

## 5. 测试与验证规范

- **自动化测试命令**（Windows PowerShell / Linux）：
  ```powershell
  # 全部二次开发核心测试（完全本地可控，不依赖公网 DNS）
  go test -v ./internal/... ./tests/...

  # 上游核心包测试（注意 TestDNSClient_lookupDomain4 依赖公网 tcp://1.1.1.1:53）
  go test -v ./cmd/... ./pkg/acl/... ./pkg/doh/...
  go test -v ./pkg/...
  ```
- **测试真实性原则**：
  - 所有新增自动化测试必须使用本地可控的 Mock DNS / 本地 TCP/HTTP/TLS 服务端，不依赖公网。
  - 不得删除、篡改或伪造原版 `pkg/dns_test.go` 中依赖公网的测试用例结果，环境导致失败须如实单独说明。
  - 严禁将“编译通过”等同于“功能验证通过”。
  - Docker / OpenWrt / MOMO / PS5 真实联调在无真实环境时须明确标记为“待真机验证”。

---

## 6. OpenWrt + MOMO 部署关键约束

- 严禁擅自修改真实 OpenWrt 宿主机全局网络配置。
- 首选 **Macvlan（LAN 独立 IP 入口，保留客户端真实源 IP）+ Bridge（容器独立默认出网路由，规避 Macvlan 无法直连宿主机限制）** 双网卡方案。
- 详细网络拓扑、路由表、firewall4/nftables 规则及 MOMO 共存策略见 `docs/docker-network-design.md`。
