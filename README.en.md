<div align="center">

# SNIProxy-Gateway

**Lightweight LAN domain-whitelist DNS & transparent HTTPS SNI gateway**

Keep a device connected to your local network while restricting its internet access strictly to domains you allow—no client root certificate required, with a built-in responsive web admin UI.

[简体中文](README.md) · [Releases](https://github.com/sogbtt/SNIProxy-Gateway/releases) · [Issues](https://github.com/sogbtt/SNIProxy-Gateway/issues)

</div>

> Built on top of [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy) (`v2.5.0`), preserving the full upstream Git history and original `BSD-3-Clause` license.

---

## 1. What is SNIProxy-Gateway?

In plain words: **let a device keep full LAN access while only allowing it to reach websites you explicitly approve.**

For example, you may want a game console or smart device blocked from roaming the open internet, yet still able to reach GitHub, download specific files, or talk to a handful of approved online services.

SNIProxy-Gateway runs as a single Docker container with its own dedicated LAN IP. You manage the allowed domains from a clean web interface and inspect every allowed or blocked request in real time.

> **Important**: True internet isolation **requires your router firewall**. Block the controlled device from reaching WAN directly (IPv4 and IPv6) before pointing its DNS to this gateway. Changing DNS alone cannot stop direct connections to public IPs.

---

## 2. Features

- **Tiered domain policy (Blacklist > Whitelist > Default Deny)**: Powered by a reversed-label DNS suffix trie. Blacklisted domains are strictly blocked (no bypassing via exact/wildcard whitelist combinations) and cannot be one-click whitelisted.
- **Domain blacklist & remote subscriptions**: Manage local block rules (batch add/delete, import/export, hit stats) and subscribe to plain-text `https://` lists with automatic dedup, SSRF/redirect protection, persistent local cache, shrink-anomaly guard, and optional SOCKS5 fetch.
- **Pending domains queue & log noise suppression**: Dedicated approval page showing only unknown domains from authorized clients; one-click exact allow or local block removes them immediately. High-frequency blacklist hits are bounded-aggregated and hidden from normal logs by default.
- **Optional local connectivity check (Nintendo Switch / Switch 2)**: Disabled by default. When enabled, serves local DNS redirection (`gateway_ipv4`) and exact 2-byte HTTP `200 ok` (`6F 6B`) solely for the 3 Nintendo connectivity check domains with zero external connections.
- **Transparent HTTPS SNI passthrough**: Routes TLS traffic by reading the SNI header without decrypting traffic.
- **No root certificate needed**: Works with consoles, IoT devices, and locked-down clients.
- **HTTP proxy**: Applies the exact same whitelist checks against HTTP `Host` headers.
- **Dedicated LAN IP**: Uses Docker Macvlan so it never conflicts with router ports `53/80/443`, while preserving real client source IPs.
- **Client access control**: Manage authorized client IPs/CIDRs and view per-device activity and counters.
- **Real-time access logs**: Live refresh/pause, denied-only filter, device/domain/protocol filtering, and domain aggregation.
- **One-click exact whitelist from logs**: Approve blocked domains directly from logs using exact match only (never auto-widening to wildcards).
- **Wildcard domains**: Strict label-boundary matching (`*.github.com` never matches `evil-github.com`).
- **Hot reload**: Domain, client, upstream DNS, and log-level changes apply immediately without restarting (also supports `SIGHUP`).
- **Configurable upstream DNS**: `udp://`, `tcp://`, `tls://`, `https://`, and `quic://`.
- **Optional SOCKS5 upstream**: Route whitelisted egress traffic (and optionally DNS over TCP/DoT/DoH) through a SOCKS5 proxy. Fails closed if unavailable.
- **Backup & restore**: Export/import YAML configs with automatic credential redaction (`REDACTED`) and secret preservation on restore.
- **Built-in Chinese responsive web UI**: Embedded in a single binary with zero external CDN dependencies (desktop & mobile friendly).
- **Single container & multi-arch**: `scratch`-based static image for `linux/amd64` and `linux/arm64` (ARM64 not yet verified on physical hardware).

---

## 3. Screenshots

Captured from a live instance using demo/redacted data (the UI is in Simplified Chinese):

| Overview | Pending Domains |
| :---: | :---: |
| ![Overview](docs/screenshots/v1-01-overview-desktop.png) | ![Pending Domains](docs/screenshots/v1-02-pending-desktop.png) |

| Whitelist (Conflict Warning) | Blacklist (Local Rules & Hits) |
| :---: | :---: |
| ![Whitelist](docs/screenshots/v1-03-whitelist-conflict-desktop.png) | ![Blacklist Local](docs/screenshots/v1-04-blacklist-local-desktop.png) |

| Remote Subscriptions | Access Logs (Blacklist Protected) |
| :---: | :---: |
| ![Subscriptions](docs/screenshots/v1-05-blacklist-subs-desktop.png) | ![Logs Blacklist](docs/screenshots/v1-07-logs-blacklist-desktop.png) |

| Local Connectivity Check Self-Test | Mobile Pending Domains |
| :---: | :---: |
| ![Connectivity Self-Test](docs/screenshots/v1-08-connectivity-selftest-desktop.png) | ![Mobile Pending](docs/screenshots/v1-09-pending-mobile.png) |

---

## 4. How It Works

```mermaid
flowchart LR
    DEV["Controlled Device (e.g. PS5)<br/>192.168.1.99<br/>DNS: 192.168.1.53"]
    FW["Router Firewall<br/>Blocks direct WAN access<br/>(Keeps LAN access)"]
    GW["SNIProxy-Gateway<br/>192.168.1.53<br/>(Whitelist + Proxy)"]
    ALLOW["Whitelisted<br/>(e.g. github.com)"]
    DENY["Not Whitelisted"]
    INET["Real Internet Server"]
    DROP["Blocked locally<br/>NXDOMAIN / REFUSED<br/>Zero upstream DNS query"]

    DEV -. "Direct WAN attempt" .-> FW
    FW -- "Blocked" --> X["✖ Dropped"]
    DEV -- "1. DNS Query" --> GW
    GW --> ALLOW
    GW --> DENY
    ALLOW -- "2. Returns 192.168.1.53<br/>Proxies TLS/HTTP" --> INET
    DENY --> DROP
```

- **Allowed site (`github.com`)**: The device asks `192.168.1.53` for `github.com`. Because it is whitelisted, the gateway answers `192.168.1.53`. When the device connects on port `443`, the gateway reads the SNI `github.com`, re-checks both client and domain policies, resolves the real IP via its independent upstream DNS, and forwards the original encrypted TLS stream.
- **Blocked site**: The gateway immediately replies `NXDOMAIN` locally. No query is forwarded to any upstream DNS server, and the attempt is recorded in Access Logs with the real client IP.

---

## 5. Use Cases

- Restricting game console internet access while keeping selected services/downloads
- Limiting IoT devices to local LAN control plus essential cloud endpoints
- Allowing test/lab/work machines to reach only specific domains
- Auditing what domains a LAN device attempts to contact
- Isolated networks that still require fast local LAN traffic

---

## 6. Quick Start (OpenWrt + Docker Compose)

Example network plan (adjust to match your LAN):

| Role | Example Address |
|---|---|
| Router (OpenWrt) | `192.168.1.1` |
| LAN Subnet | `192.168.1.0/24` |
| Gateway Container | `192.168.1.53` (outside DHCP pool) |
| Controlled Device | `192.168.1.99` |
| Admin PC / Phone | `192.168.1.100` |
| Admin Web UI | `http://192.168.1.53:8088` |

> **Do not confuse the two allowlists**:
> - `management.allowed_cidrs`: Devices allowed to open the admin web UI (`http://192.168.1.53:8088`), e.g. your admin PC `192.168.1.100/32`.
> - `clients`: Controlled devices allowed to use DNS/HTTP/HTTPS proxy services, e.g. `192.168.1.99`.

```sh
# 1. Check architecture & Docker versions
uname -m
docker version --format 'Docker Engine: {{.Server.Version}}'
docker compose version

# 2. Check LAN IP is free and Docker subnet 172.28.0.0/24 does not overlap
ping -c 2 -W 1 192.168.1.53
docker network ls

# 3. Create persistent directories & download configs
mkdir -p /opt/sniproxy-gateway/config /opt/sniproxy-gateway/logs
cd /opt/sniproxy-gateway

curl -fsSL -o docker-compose.yml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/docker-compose.yml
curl -fsSL -o docker-compose.gw-priority.yml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/docker-compose.gw-priority.yml
curl -fsSL -o .env https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/.env.example
curl -fsSL -o config/gateway.yaml https://raw.githubusercontent.com/sogbtt/SNIProxy-Gateway/main/deployments/docker/gateway.minimal.yaml

# 4. Edit .env and config/gateway.yaml to match your router IP, admin IP, and controlled device IP

# 5. Pull and start (Compose < v2.33.1)
docker compose pull
docker compose up -d

# Or on Docker Engine >= 28.0.0 and Docker Compose >= v2.33.1 (explicit default egress):
# docker compose -f docker-compose.yml -f docker-compose.gw-priority.yml up -d
```

Next:
1. Open `http://192.168.1.53:8088` from `192.168.1.100` and initialize your admin password (stored as `scrypt` hash in `config/auth.json`).
2. Add your controlled device IP (`192.168.1.99`) under **Clients** and your allowed domains under **Domain Whitelist**.
3. **Before testing**, enable your OpenWrt firewall rule blocking `192.168.1.99` → `wan` (both IPv4 and IPv6). If using transparent proxies (MOMO / sing-box), bypass DNS port `53` for both `192.168.1.99` and `192.168.1.53`.
4. Set the controlled device's DNS to `192.168.1.53` (leave secondary DNS empty, or also set it to `192.168.1.53`).

For offline `.tar` imports (from [Releases](https://github.com/sogbtt/SNIProxy-Gateway/releases)), SOCKS5 egress setup, and detailed Chinese instructions, see [docs/deployment-zh.md](docs/deployment-zh.md).

---

## 7. Daily Usage: Pending, Blacklist, Subscriptions & Local Check

- **Pending Domains (`待授权域名`)**: Review unknown domains requested by authorized clients and approve them as exact whitelist entries or send them to the local blacklist. Once handled, they leave the pending queue immediately.
- **Blacklist & Remote Subscriptions (`域名黑名单`)**: Manage local exact/wildcard block rules with hit counts, or add plain-text `https://` subscription URLs (manual / `6h` / `12h` / `24h` / `7d`, direct or SOCKS5). See [docs/subscription-format.md](docs/subscription-format.md) and [configs/blacklist.example.txt](configs/blacklist.example.txt). If a blacklist rule overlaps an existing whitelist rule, the whitelist entry is kept and flagged as overridden.
- **Local Connectivity Check (`系统设置 → 本地网络检测`)**: Off by default. Enable it to answer DNS and exact HTTP `GET /` (`200 ok`, `6F 6B`, `X-Organization: Nintendo`) locally for `ctest.cdn.nintendo.net`, `ctest.p01.ctest.srv.nintendo.net`, and `ctest-ipv6.p01.ctest.srv.nintendo.net` without any internet access. See [docs/nintendo-connectivity-check.md](docs/nintendo-connectivity-check.md).

---

## 8. Quick Verification

**Windows PowerShell:**
```powershell
nslookup github.com 192.168.1.53                       # Expect: 192.168.1.53 (allowed client)
nslookup blocked-test.example.com 192.168.1.53         # Expect: Non-existent domain (NXDOMAIN)
curl.exe -I --resolve github.com:443:192.168.1.53 https://github.com/   # Expect: HTTP 200
```

**Linux / macOS:**
```sh
dig @192.168.1.53 github.com A +short                  # Expect: 192.168.1.53 (allowed client)
dig @192.168.1.53 blocked-test.example.com A           # Expect: status: NXDOMAIN
curl -I --resolve github.com:443:192.168.1.53 https://github.com/       # Expect: HTTP 200
```

- From an **unauthorized** LAN client (not in `clients`), DNS queries return `REFUSED`.
- After `docker stop sniproxy-gateway`, the controlled device must still be unable to reach the internet (proving firewall isolation works).

---

## 8. Verified Environment & Limitations

- **Verified on real hardware**: OpenWrt 24.10.0, Docker Engine 28.0.1, Docker Compose 2.30.1, Linux AMD64 — Macvlan + Bridge dual NIC startup, dedicated LAN IP, web admin UI, Windows GitHub HTTPS proxying, real PS5 access and blocked-domain DNS interception, and real source IP logging.
- **Not yet verified on hardware**: Linux ARM64 images are cross-compiled and packaged but not yet tested on physical ARM64 hardware; `docker-compose.gw-priority.yml` requires Docker Compose >= v2.33.1.
- **Security boundaries**:
  - DNS filtering alone is not full isolation; router firewall rules are required for both IPv4 and IPv6.
  - HTTPS traffic is not decrypted, so per-URL path rules are not possible.
  - Non-HTTP/TLS protocols, UDP 443 (QUIC), and ECH without SNI cannot be proxied (`HTTPS`/`SVCB` DNS records are suppressed by default to encourage TCP 443 fallback).
  - Do not expose the admin web UI (`8088`) directly to the public internet.
- **Reset admin password**: delete `/opt/sniproxy-gateway/config/auth.json` and run `docker restart sniproxy-gateway`.

---

## 10. v1.0.0 Feature & Upgrade Docs

- [Blacklist Subscription Format Spec](docs/subscription-format.md) · Example: [configs/blacklist.example.txt](configs/blacklist.example.txt)
- [Nintendo Switch / Switch 2 Local Connectivity Check Guide](docs/nintendo-connectivity-check.md)
- [Lossless Upgrade & Rollback Guide](docs/upgrade-v1.0.0.md)

---

## 10. Upstream Attribution & License

- **Upstream project**: [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy) (`v2.5.0`, commit `c82caf725283a61778db840fe19c0c2938f9e98d`)
- **Upstream sync guide**: [docs/upstream-sync.md](docs/upstream-sync.md)
- **License**: [BSD-3-Clause](LICENSE)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Security**: [SECURITY.md](SECURITY.md)
