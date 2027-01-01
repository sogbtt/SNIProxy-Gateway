# PM_REPORT.md — SNIProxy-Gateway 阶段验收与整改追踪报告

本报告按阶段持续更新，客观记录每次开发与整改的 Git 分支、提交哈希、问题整改明细、自动化测试原始结果以及尚未在真实设备/Docker 环境中验证的项目。

---

## 一、项目基线信息

- **上游仓库**：`https://github.com/mosajjal/sniproxy`
- **上游基线版本**：`v2.5.0`（commit `c82caf725283a61778db840fe19c0c2938f9e98d`）
- **开发工具链**：Go `1.27.5 windows/amd64`、Git `2.56.1.windows.2`
- **当前验收分支**：`fix/phase-2-review`（基于 `develop` `6950334` 切出）

---

## 二、阶段 2.1 整改验收记录（当前提交）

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

## 四、尚未验证项目（待 Docker / OpenWrt 真机环境验证）

当前开发机为无 Docker 的 Windows 环境，以下项目**均如实标记为「待验证」**：

1. **待验证**：Docker Engine / Compose 在 OpenWrt 24.10.0 实际创建 `00_gw_egress_bridge` 与 `99_gw_lan_macvlan`（确认无 Macvlan IPAM 冲突）及 `gw_priority` 覆盖文件生效情况。
2. **待验证**：在真实 `scratch` 容器运行环境下执行 `deployments/openwrt/verify-network.sh`，通过 `nsenter` 或 `/proc/<PID>/net/route` 实测确认内核默认路由指向 `172.28.0.1` 且 LAN 客户端回包走 Macvlan。
3. **待验证**：OpenWrt 宿主机 `dnsmasq (53)`、`LuCI (80/443)` 零端口冲突，及与 MOMO / sing-box 透明代理长期共存时无 DNS 劫持/代理回环。
4. **待验证**：真实 PS5 设备接入隔离网关后的客户端真实源 IP 识别（`192.168.1.99`）、白名单放行、非白名单阻断、宿主机抓包 DNS 零外泄、公网 GitHub 下载重定向/断点续传及容器停止后断网回归。
5. **待验证**：Linux 容器内发送 `SIGHUP` 信号触发热重载及重启字段告警日志实测。
