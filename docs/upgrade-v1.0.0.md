# 从 v0.1.0-beta.2 无损升级至 v1.0.0-rc.1 与一键回滚说明

`v1.0.0-rc.1` **100% 兼容**现有 `gateway.yaml` 与 `auth.json`。新增配置项（`blacklist`、`subscriptions`、`local_connectivity_check`）均为可选且提供安全默认值（默认关闭本地网络检测），升级不会丢失原有白名单、客户端或管理员密码。

---

## 一、无损升级步骤（OpenWrt + Docker Compose）

假设部署目录为 `/opt/sniproxy-gateway`（请按实际路径调整）：

```sh
cd /opt/sniproxy-gateway

# 1. 备份当前配置、密码文件与 .env（强烈建议）
BACKUP_DIR="backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
cp -a config/ .env docker-compose.yml "$BACKUP_DIR/"
echo "已备份至: $(pwd)/$BACKUP_DIR"

# 2. 校验并导入 v1.0.0-rc.1 离线镜像（以 amd64 为例；arm64 请替换文件名）
sha256sum -c SHA256SUMS.txt --ignore-missing
docker load -i sniproxy-gateway-v1.0.0-rc.1-linux-amd64.tar

# 3. 记录旧镜像名以便回滚，然后更新 .env 中的 GATEWAY_IMAGE
grep '^GATEWAY_IMAGE=' .env > "$BACKUP_DIR/prev-image.txt"
sed -i 's|^GATEWAY_IMAGE=.*|GATEWAY_IMAGE=sniproxy-gateway:v1.0.0-rc.1|' .env

# 4. 平滑重建容器（持久化挂载不变，配置与密码自动保留）
docker compose up -d

# 5. 检查启动日志与版本
docker logs --tail 25 sniproxy-gateway
```

> 说明：如使用 Compose >= `v2.33.1` 且启用了 `docker-compose.gw-priority.yml`，步骤 4 改为：
> `docker compose -f docker-compose.yml -f docker-compose.gw-priority.yml up -d`

---

## 二、一键回滚至 v0.1.0-beta.2

若真机测试中遇到任何问题，可随时无损回滚：

```sh
cd /opt/sniproxy-gateway

# 方式 A：直接切回原 GHCR 镜像版本并还原备份配置（替换为实际备份目录名）
sed -i 's|^GATEWAY_IMAGE=.*|GATEWAY_IMAGE=ghcr.io/sogbtt/sniproxy-gateway:0.1.0-beta.2|' .env
# 若已在 v1.0.0-rc.1 写入过新字段且旧版本 Strict YAML 解码拒绝未知字段，请同步还原旧配置：
# cp -a backup-YYYYMMDD-HHMMSS/config/* config/
docker compose pull
docker compose up -d
```

> **重要提示**：由于配置解析开启了 `KnownFields(true)`，如果已经在 `v1.0.0-rc.1` 的网页后台保存过包含 `blacklist` / `subscriptions` / `local_connectivity_check` 的新 `gateway.yaml`，回滚到 `v0.1.0-beta.2` 时**务必同时还原升级前备份的 `config/gateway.yaml`**，否则旧版程序会因识别不了新字段而拒绝启动（Fail-Closed）。
