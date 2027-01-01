# 上游同步指南（Upstream Sync）

本项目基于 [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy)（基线版本 `v2.5.0`，commit `c82caf725283a61778db840fe19c0c2938f9e98d`）进行二次开发，并完整保留了上游提交历史。

二次开发代码采用最小侵入原则，主要集中于 `internal/`、`web/`、`deployments/` 与 `cmd/sniproxy/strict_gateway.go`；上游 `pkg/` 与 `cmd/sniproxy/main.go` 仅增加了可选的 `GatewayHooks` 回调接口。

## 同步步骤

1. 添加上游远程仓库（仅首次需要，禁用 push 防止误推送）：
   ```bash
   git remote add upstream https://github.com/mosajjal/sniproxy.git
   git remote set-url --push upstream no_push
   ```

2. 拉取上游最新提交并更新 `upstream-sync` 分支：
   ```bash
   git fetch upstream --tags
   git checkout upstream-sync
   git merge --ff-only upstream/master
   ```

3. 切到独立同步分支合并并回归测试：
   ```bash
   git checkout develop
   git checkout -b chore/upstream-sync-<version>
   git merge upstream-sync
   ```

4. 如遇冲突，重点检查 `pkg/dns.go`、`pkg/httpproxy.go`、`pkg/https.go`、`pkg/conf.go` 与 `cmd/sniproxy/main.go` 中的 `GatewayHooks` 挂载点，确保：
   - `GatewayHooks == nil` 时保留上游原版行为；
   - `GatewayHooks != nil` 时严格模式仍走本地策略校验且不回退直连或开放代理。

5. 运行本地可控测试套件与竞态检测：
   ```bash
   go test -v -race ./internal/... ./tests/... ./cmd/...
   go test -v ./pkg/acl/... ./pkg/doh/...
   ```

6. 确认无误后再合入 `develop` / `main` 并记录于 `CHANGELOG.md`。
