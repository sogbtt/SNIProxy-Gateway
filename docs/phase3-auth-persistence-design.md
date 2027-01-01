# 第三阶段前置设计：配置持久化与管理认证接口规范

> 本文档为 2.1 阶段同步沉淀的第三阶段底座设计，仅完成核心持久化能力（`internal/gateway/store.go`）与认证接口契约设计，完整中文 Web 前端 UI 暂缓至第三阶段正式开发。

---

## 1. 配置持久化边界与一致性保证

1. **原子落盘流程（已实现于 `internal/gateway/store.go`）**：
   - `SaveConfigFile(path, cfg)`：强制先执行 `cfg.Validate()` → 序列化规范 YAML → 同目录 `CreateTemp`（权限 `0600`）→ `Write` + `Sync` → `os.Rename` 原子替换；任何环节失败均自动清理临时文件，原文件保持完整。
   - `Gateway.ApplyAndPersist(nextCfg)`：
     1. 串行加锁并执行 `Validate()` + `DetectRestartRequiredChanges()`；
     2. 预编译全新不可变 `RuntimeState`（策略快照 + 上游 DNS + 严格 Dialer）；
     3. 先原子落盘，落盘成功后再单次 `g.state.Store(nextState)` 原子切换内存态，保证磁盘与运行态强一致。
2. **热更新字段 vs 必须重启字段交互约定**：
   - 修改热更新字段（域名、客户端、上游 DNS、SOCKS5、IP 模式、DNS 拒答码、日志保留天数）：后端直接调用 `ApplyAndPersist`，即时生效；
   - 修改必须重启字段（监听端口、出站网卡、日志文件路径/上限）：接口明确返回 `409 Conflict`（带 `restart_required: true` 与 `fields: [...]`），或在用户明确确认「仅保存待重启」时走显式落盘路径并保持 `StatsSnapshot.RestartRequired = true` 提示用户重启容器，绝不制造假生效状态。
3. **凭据隔离**：
   - 管理员密码哈希与会话密钥保存在独立认证文件（如 `/etc/sniproxy-gateway/auth.json`，权限 `0600`），与主规则配置 `gateway.yaml` 分离，确保配置导出/备份不会泄露凭据。

---

## 2. 管理后台身份认证与安全接口契约（待第三阶段实现 `internal/management`）

1. **独立监听端口**：
   - 管理接口监听在独立配置端口（如 `192.168.1.53:8088` 或 `127.0.0.1:8088`），严禁与代理 `80`/`443` 端口混用；代理目标拦截器同时阻断代理流量访问管理端口。
2. **口令存储与首次初始化**：
   - 密码哈希采用 `golang.org/x/crypto/scrypt`（或 Argon2id，零 CGO、已在 `go.mod` 间接依赖中存在）+ 随机 16 字节盐 + 恒定时间比对（`subtle.ConstantTimeCompare`）。
   - 首次启动支持通过环境变量初始化管理员密码，或在首次访问引导页强制设置强密码（≥ 8 位），未完成认证前拒绝所有业务管理 API。
3. **会话与防护**：
   - 登录后签发 32 字节加密随机 Session Token，存入内存有界会话表（默认滑动过期 12 小时，退出登录/修改密码立即全量吊销）；
   - Cookie 属性：`HttpOnly; SameSite=Strict; Path=/`（HTTPS 反代场景可选 `Secure`）；
   - 所有写操作（`POST`/`PUT`/`PATCH`/`DELETE`）强制校验自定义 CSRF Header（`X-CSRF-Token` 匹配会话绑定随机令牌）；
   - 登录接口按来源 IP 实施令牌桶/滑动窗口限流（例如 5 分钟连续失败 10 次触发锁定），防局域网暴力破解。
4. **核心 REST API 契约预览**：
   - `POST /api/v1/auth/login`、`POST /api/v1/auth/logout`、`GET /api/v1/auth/me`、`PUT /api/v1/auth/password`
   - `GET /api/v1/overview`（服务状态、精确统计快照、活动连接、待重启状态、CPU/内存占用、版本与上游基线）
   - `GET/POST/PUT/DELETE /api/v1/domains`、`POST /api/v1/domains/import`、`GET /api/v1/domains/export`
   - `GET/POST/PUT/DELETE /api/v1/clients`
   - `GET /api/v1/logs`、`DELETE /api/v1/logs`、`POST /api/v1/logs/{id}/whitelist`（从日志一键加白）
   - `GET/PUT /api/v1/settings`、`GET /api/v1/backup/export`、`POST /api/v1/backup/restore`
