# ROADMAP — SNIProxy-Gateway 开发路线图

基于 `mosajjal/sniproxy` `v2.5.0`（`c82caf7`）的局域网白名单隔离网关分阶段建设计划。

---

## 第一阶段：源码分析与 Git 初始化（已完成）

- [x] 完整克隆上游仓库并保留提交历史与 `LICENSE`
- [x] 核查最新稳定版本（确认 `v2.5.0` 为当前最新稳定版）
- [x] 建立 `upstream`、`upstream-sync`、`main`、`develop` 分支体系（禁用误推 `upstream`）
- [x] 完整梳理原版 DNS、HTTP/HTTPS 代理、SNI 解析、ACL、配置与网络处理逻辑
- [x] 完成本机编译、`linux/amd64` 与 `linux/arm64` 交叉编译、原版单元测试与 DNS 冒烟验证

---

## 第二阶段：核心安全功能与 Docker 网络方案设计（已完成，待 PM 验收）

### P0（核心安全与隔离）
- [x] 建立工程交接文档（`AGENTS.md`、`ROADMAP.md`）与仓库局部 Git 规范
- [x] 统一白名单策略引擎（`internal/policy`）：精确匹配、严格标签边界通配符、客户端 IP/CIDR 白名单、原子快照热更新
- [x] 目标地址安全防护：禁止访问本机、私网、Link-Local、CGNAT、ULA 及网关自身 IP（含 IPv4-mapped IPv6 `Unmap` 处理）
- [x] 严格模式显式启动入口与 Fail-Closed 保护（配置缺失拒启、空白名单全拒绝、配置错误不扩大权限、禁止自动探测公网 IP）
- [x] 上游核心低侵入 `GatewayHooks` 接入（DNS 本地拒答 `NXDOMAIN`/`REFUSED` 与零外泄、HTTP/HTTPS 二次校验与安全上游拨号）

### P1（可观测性、协议控制与部署前置设计）
- [x] 基础结构化访问日志与标准化拒绝原因（`internal/logging`，带容量上限防爆盘）
- [x] 实时活动连接数与 DNS/HTTP/HTTPS 放行/拦截统计
- [x] IPv4/IPv6 行为控制与 QUIC DNS (`HTTPS`/`SVCB`) 抑制策略
- [x] 独立上游 DNS 配置与热切换
- [x] 最小可运行配置示例（`configs/gateway.example.yaml`）
- [x] 全场景本地可控自动化测试套件（覆盖 14 项验收用例及 `-race` 竞态检测）
- [x] 提前完成 OpenWrt + MOMO 环境 Docker Macvlan + Bridge 双网卡可行性设计、Compose 配置与验证脚本（真机实测标明待真机验证）

---

## 第三阶段：中文 Web 管理后台（待第二阶段验收后启动）

- [ ] 轻量级单二进制内嵌 Apple 风格响应式中文 Web UI（电脑 + 手机适配）
- [ ] 身份认证（密码哈希 + Session Cookie + 登录限流）
- [ ] 运行概览（服务状态、CPU/内存占用、DNS/代理放行拦截计数、活动连接）
- [ ] 域名白名单 CRUD、分组备注、单条启停、批量导入导出、即时热生效
- [ ] 访问日志检索、过滤、清理及从日志一键加入白名单
- [ ] 客户端白名单管理（IP/CIDR、设备名称备注、启停）
- [ ] 系统设置（上游 DNS、日志保留周期、配置备份恢复、修改密码、版本信息）

---

## 第四阶段：容器化构建与 CI/CD

- [ ] 优化多阶段 `Dockerfile`（兼容 Go 1.26/1.27，支持 `linux/amd64`、`linux/arm64`）
- [ ] 完善 `docker-compose.yml` 与 OpenWrt 实机部署脚本
- [ ] 建立 GitHub Actions 自动测试与多架构镜像构建发布流程
- [ ] 输出 `CHANGELOG.md`、`docs/upstream-sync.md`、`docs/deployment.md`、`docs/development.md`

---

## 第五阶段：真机联调测试与正式发布（`gateway-v0.1.0`）

- [ ] OpenWrt + Docker Macvlan/Bridge 实机部署验证
- [ ] PS5 白名单访问、非白名单阻断、IPv4/IPv6 隔离与 DNS 零外泄抓包验证
- [ ] MOMO 透明代理共存与 GitHub 下载/重定向/断点续传测试
- [ ] 容器异常退出断网验证、重启配置持久化验证
- [ ] 输出完整测试报告并发布 `gateway-v0.1.0` 标签
