# 贡献指南 / Contributing

感谢关注 **SNIProxy-Gateway**！本项目基于 [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy)（`v2.5.0`）二次开发，欢迎提交 Bug 反馈、文档改进和代码 PR。

## 开发环境要求

- Go **1.27+**（提示：Go 1.27 已默认内置 `goroutineleakprofile` 与 `jsonv2`，构建时请勿设置 `GOEXPERIMENT=goroutineleakprofile`）
- Git

## 本地构建与测试

```bash
go build -v ./cmd/sniproxy

# 核心本地可控测试与竞态检测（不依赖公网 DNS）
go test -v -race ./internal/... ./tests/... ./cmd/... ./pkg/acl/... ./pkg/doh/...
```

> 说明：上游 `pkg/dns_test.go` 中的 `TestDNSClient_lookupDomain4` 依赖访问公网 `tcp://1.1.1.1:53`，在无直连 53 端口的网络环境下可能会失败，请勿删除或篡改该上游用例。

## 提交与 PR 规范

1. 从 `develop` 分支拉出 `fix/*`、`feat/*` 或 `docs/*` 分支；
2. 遵循 [Conventional Commits](https://www.conventionalcommits.org/)（`feat`、`fix`、`docs`、`test`、`chore`、`build`）；
3. 修改上游 `pkg/` 目录时尽量保持最小侵入，优先将新能力放在 `internal/` 与 `web/`；
4. 提交前确保 `gofmt`、`go vet` 和相关测试通过，不要提交密钥、个人网络配置、本地构建产物或 `.tar` 镜像文件。

## 问题反馈

提交 Issue 时请使用仓库提供的模板，并提供脱敏后的环境信息与日志（删除 SOCKS5 密码、上游 DNS Token 等敏感内容）。
