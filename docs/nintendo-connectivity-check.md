# Nintendo Switch / Switch 2 本地网络检测使用说明

> **当前验证状态**：已完成单元测试、字节级自动化集成测试（含上游离线/零拨号/命中黑名单测试）及管理后台内部自检验证；**真实 Nintendo Switch / Switch 2 联网检测兼容性尚待真机验收**。在真机验收通过前，请勿将其视为已完成实机兼容。

---

## 一、功能简介

部分设备在连接 Wi-Fi 或局域网后会主动请求特定域名进行连通性检测。在严格白名单隔离环境下，这些请求会被拒绝，可能导致设备提示网络不可用或反复重试检测。

启用「本地网络检测 → Nintendo Switch / Switch 2」后，网关会在本地完成 DNS 重定向与固定 HTTP `200 ok` 响应，**全程不访问任何真实互联网服务器**。

## 二、严格范围与默认状态

- **默认状态**：**关闭**（需在管理后台「系统设置 → 本地网络检测」中手动开启）。
- **精确限定以下 3 个域名**（不会扩大为 `*.nintendo.net`，不会自动加入普通白名单）：
  - `ctest.cdn.nintendo.net`
  - `ctest.p01.ctest.srv.nintendo.net`
  - `ctest-ipv6.p01.ctest.srv.nintendo.net`
- **DNS 行为**：
  - `A` 记录返回当前配置的 `network.gateway_ipv4`（不硬编码 `192.168.1.53`）；
  - `ipv4_only` 模式下 `AAAA` 返回 `NOERROR / NODATA`；
  - `HTTPS (65)` / `SVCB (64)` 返回 `NOERROR / NODATA`。
- **HTTP 行为**：仅在**同时满足**以下条件时返回本地固定响应：
  1. 客户端已在「客户端管理」白名单中获授权；
  2. 本地网络检测开关已启用；
  3. `Host` 精确匹配上述 3 个域名之一（允许 `:80`，拒绝其他端口）；
  4. HTTP 方法为 `GET`；
  5. 请求路径为 `/`。
- **固定响应内容**：
  ```http
  HTTP/1.1 200 OK
  X-Organization: Nintendo
  Content-Type: text/plain
  Content-Length: 2
  Cache-Control: no-store

  ok
  ```
  正文严格为两个字节小写 `ok`（十六进制 `6F 6B`），无换行符、无 BOM、无压缩、无 Chunked 编码。
- **非匹配请求**：非 `GET`、非 `/`、非 `:80` 端口或 HTTPS 请求一律返回拒绝（`403`），**绝不回退到公网代理**。
- **与黑白名单关系**：即便上述 3 个域名命中了黑名单，只要本地网络检测已开启且客户端已授权，也仅在本地返回 `200 ok`，**不产生任何外网或上游 DNS 连接**；关闭功能后立即恢复常规黑白名单策略。

---

## 三、外部客户端测试命令

请在一台**已加入 `clients` 白名单**的电脑上执行（将 `192.168.1.53` 替换为你的网关实际 `gateway_ipv4`）：

### Windows PowerShell

```powershell
# 1. DNS 重定向校验（预期返回 192.168.1.53）
nslookup ctest.cdn.nintendo.net 192.168.1.53
nslookup ctest.p01.ctest.srv.nintendo.net 192.168.1.53
nslookup ctest-ipv6.p01.ctest.srv.nintendo.net 192.168.1.53

# 2. HTTP 固定响应校验（预期 200 OK、X-Organization: Nintendo、Content-Length: 2、正文 ok）
curl.exe -i --resolve ctest.cdn.nintendo.net:80:192.168.1.53 http://ctest.cdn.nintendo.net/

# 3. 字节级十六进制校验（预期严格输出 6F 6B）
$b = curl.exe -s --resolve ctest.cdn.nintendo.net:80:192.168.1.53 http://ctest.cdn.nintendo.net/ -o - | ForEach-Object { [System.Text.Encoding]::ASCII.GetBytes($_) }
($b | ForEach-Object { $_.ToString('X2') }) -join ' '
```

### Linux / macOS

```sh
# 1. DNS 重定向校验（预期返回 192.168.1.53）
dig @192.168.1.53 ctest.cdn.nintendo.net A +short
dig @192.168.1.53 ctest.cdn.nintendo.net AAAA

# 2. HTTP 响应头与精确字节校验（预期 6f6b，共 2 字节）
curl -i --resolve ctest.cdn.nintendo.net:80:192.168.1.53 http://ctest.cdn.nintendo.net/
curl -s --resolve ctest.cdn.nintendo.net:80:192.168.1.53 http://ctest.cdn.nintendo.net/ | od -An -tx1
# 预期输出:  6f 6b
```

> 管理后台「一键自检」仅验证网关内部逻辑正确性；请同时使用上述外部命令及真实 Switch / Switch 2 设备验证局域网 DNS 与防火墙路径。
