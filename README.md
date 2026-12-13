# HoneyDew

> [English](README_EN.md) | **简体中文**

<p align="center">
  <img src="docs/logo.svg" alt="HoneyDew" width="132">
</p>

<p align="center">
  <code>HTTP</code> · <code>SSH</code> · <code>FTP</code> · <code>MySQL</code> · <code>Redis</code> · <code>SMB</code> · <code>MQTT</code> · <code>DNS</code> · <code>SIP</code> · <code>SNMP</code>
</p>

<p align="center">
  <a href="https://github.com/ctkqiang/HoneyDew/actions/workflows/compile-cross-platform.yml"><img src="https://github.com/ctkqiang/HoneyDew/actions/workflows/compile-cross-platform.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="license"></a>
  <img src="https://img.shields.io/badge/C-C99-00599C" alt="C99">
  <img src="https://img.shields.io/badge/listeners-24-orange" alt="24 listeners">
</p>

`HoneyDew` 是一个用 C99 编写的多协议蜜罐与 canary 系统。它在一台主机上同时模拟
24 个监听器（23 种协议），记录连接、凭据、命令、数据库查询、文件探测和 canary 命中，
并以 JSONL、Syslog 或 Webhook 输出。配置可直接读取
[OpenCanary](https://github.com/thinkst/opencanary) 的配置文件；内置的诱饵文件
参考了 [ArtexPot](https://github.com/NebuSec/ArtexPot) 的“让攻击者主动带走 bait”
思路，但不包含任何代码执行或反制载荷。

- **一个二进制**：Windows、Ubuntu/Debian、macOS、Termux（Android arm64）均可运行。
- **24 个监听器**：19 个 TCP 服务与 5 个 UDP 服务，覆盖 Web、远程登录、数据库、
  文件共享、消息队列、目录服务和工控常见入口。
- **面向生产**：JSON 配置文件、`--check-config`、优雅退出、单 IP 连接上限、
  来源白名单、PID 文件、systemd/launchd/Windows 计划任务/Docker 部署。
- **可接入现有平台**：JSONL 审计、Syslog（RFC 5424）、HTTP Webhook。
- **OpenCanary 配置兼容**：把现有的 `opencanary.conf` 指给 `--config` 即可启动
  已实现的同名服务；未实现的 `https`、`rdp` 等会明确告警而不是静默忽略。
- **蜜罐 token**：HTTP canary URL 与 DNS canary 域名命中时产生 `critical` 事件；
  诱饵文件（`.env`、`.git/config`、`backup.zip`、`mcp.json` 等）内含 token。

> 仅可用于你拥有或已获得书面授权的网络与主机。蜜罐会记录真实凭据和攻击载荷，
> 部署前请确认数据留存、隐私和跨境传输要求。

文档结构参考 [ctkqiang/PwnCamera](https://github.com/ctkqiang/PwnCamera)。

---

## 目录

- [快速开始](#快速开始)
- [架构](#架构)
- [工作原理](#工作原理)
- [安装](#安装)
- [发布与下载](#发布与下载)
- [命令](#命令)
- [监听器](#监听器)
- [配置](#配置)
- [审计与告警](#审计与告警)
- [OpenCanary 兼容](#opencanary-兼容)
- [ArtexPot 风格诱饵](#artexpot-风格诱饵)
- [运行在哪里](#运行在哪里)
- [部署](#部署)
- [攻击模拟](#攻击模拟)
- [MCP 威胁分析](#mcp-威胁分析)
- [平台支持](#平台支持)
- [安全设计](#安全设计)
- [开发](#开发)
- [目录结构](#目录结构)
- [常见问题](#常见问题)
- [支持](#支持)
- [许可证](#许可证)

---

## 快速开始

从源码构建并启动开发配置：

```bash
git clone https://github.com/ctkqiang/HoneyDew
cd HoneyDew
make build
./build/honeydew --config config/honeydew.json
```

默认使用非特权、避开本机常见服务的开发端口（HTTP 8080、SSH 2222、
MySQL 13306 等），不会和一台开发机上的真实 MySQL、Redis、mDNS 冲突。
生产端口使用 `production` 配置档，见[监听器](#监听器)。

验证：

```bash
curl -s http://127.0.0.1:8080/ | head
curl -s http://127.0.0.1:8080/.env | head
cat logs/audit/canary.token
curl -s -o /dev/null "http://127.0.0.1:8080/canary/$(cat logs/audit/canary.token)"
tail -f logs/audit/audit-*.jsonl
```

第一条 curl 返回管理面板；第二条返回带诱饵凭据的 `.env`；第三条读取本次部署
的 canary token；第四条会写入一条 `canary` 级别的审计事件。

---

## 架构

<p align="center">
  <img src="docs/system_architecture.png" alt="HoneyDew 架构" width="92%">
</p>

主进程为每个启用的服务创建一个监听线程；TCP 连接交给独立的工作线程，
UDP 数据报在内联处理。所有 handler 只做协议解析和固定响应，审计写入
环形缓冲区后由刷写线程异步落盘、发送 Webhook 和 Syslog。

---

## 工作原理

### 启动

1. `main.c` 解析命令行和 JSON 配置。配置可以来自 HoneyDew 自己的格式，
   也可以直接读取 OpenCanary 的扁平配置。
2. 根据 `profile` 选择端口：`dev` 使用 10000 以上的开发端口，
   `production` 使用 22/80/53/445 等标准端口。
3. 生成或读取 `audit.dir/canary.token`。
4. 初始化日志、来源白名单、Webhook/Syslog 告警和审计环形缓冲区。
5. **先绑定所有监听端口，再降权**。这样非 root 进程不需要长期保留
   root 权限；systemd 用户则通过 `CAP_NET_BIND_SERVICE` 绑定标准端口。
6. 按当前用户权限生成 SSH 主机密钥。
7. 每个启用的服务启动一个监听线程。

### 一条攻击连接的生命周期

```text
select() 监听端口
  -> accept()
  -> 检查 allowlist
  -> 检查单 IP 并发上限
  -> 检查全局并发上限
  -> 设置空闲超时
  -> 创建 connection_t
  -> 独立工作线程
  -> 协议 handler
  -> 写审计事件
  -> 关闭 socket、释放限额
```

UDP 服务不创建线程：监听线程收到一个数据报后，创建临时连接对象，
handler 处理并发送响应，然后销毁对象。

### 协议层

每个 handler 只实现“足够真实”的协议交互，不连接真实服务：

| 服务 | 攻击者看到的 | 实际发生的事 |
| --- | --- | --- |
| HTTP | Apache 管理面板、`.env`、`.git`、备份包、MCP/OpenAPI 文档 | 内存中的固定响应和诱饵；记录路径、UA、凭据 |
| SSH | Ubuntu OpenSSH banner、密码认证、假 shell | libssh 完成密钥交换；假命令回复；不执行命令 |
| FTP | vsFTPd banner、登录、PASV/LIST | 被动数据通道返回内存目录；不读写磁盘 |
| MySQL/MSSQL/PostgreSQL | 真实握手和认证错误 | 解析登录包，捕获用户名/口令或哈希 |
| Redis | PONG、INFO、CONFIG SET、SLAVEOF | 解析 RESP，记录高危命令，不修改配置 |
| DNS | A 记录、SERVFAIL、AXFR 拒绝 | 返回 `10.0.2.15`；canary 域名触发 critical |
| SMB/VNC/SOCKS5/MQTT | 协议握手、NTLM、RFB、CONNECT、CONNACK | 捕获凭据/目标/hash，不建立代理或文件共享 |
| SIP/SNMP/NTP/TFTP | 200 OK、SNMP 响应、NTP 时间、TFTP ERROR | 记录请求，返回固定响应，不转发 |

处理器从不把客户端输入交给 shell、数据库、文件系统或另一个网络连接。
唯一的主动出站请求是配置的 Webhook。

### 审计与 canary

handler 调用 `audit_record_event()` 等函数写入环形缓冲区。刷写线程每秒
批量处理：

1. 追加 JSONL 到 `audit-YYYYMMDD.jsonl`；
2. 按级别发送 Syslog；
3. 按级别把事件放入 Webhook 异步队列。

HTTP 的 `/canary/<token>` 和 DNS 中包含 token 的查询会生成 `canary`
级别的 `critical` 事件。诱饵文件里的 URL 也指向同一个 token，所以攻击者
一旦“拿走”诱饵并访问它，就能形成高置信度告警。

---

## 安装

### 预编译二进制

到 [Releases](https://github.com/ctkqiang/HoneyDew/releases) 下载对应平台的文件：

| 平台 | 文件 |
| --- | --- |
| Ubuntu / Debian x86_64 | `honeydew-linux-x86_64` |
| macOS Apple Silicon | `honeydew-macos-arm64` |
| Windows x86_64 | `honeydew-windows-x86_64.exe` |
| Termux / Android arm64 | `honeydew-android-arm64` |

Linux/macOS/Termux 下载后 `chmod +x`，放到 `PATH`。Windows 直接运行
`honeydew.exe --check-config` 验证。

### Ubuntu / Debian

```bash
sudo apt-get install -y build-essential cmake pkg-config libssh-dev
make build
sudo ./deploy/ubuntu/install.sh
```

安装脚本会构建并安装 systemd 单元，创建 `honeydew` 系统用户，
数据目录为 `/var/lib/honeydew`，配置在 `/etc/honeydew/honeydew.json`。
需要绑定 80/22 等端口时，systemd 单元已经设置
`AmbientCapabilities=CAP_NET_BIND_SERVICE`。

### macOS

```bash
brew install libssh cmake
make build
sudo ./deploy/macos/install.sh
```

脚本安装到 `/usr/local/bin/honeydew`，配置在
`/usr/local/etc/honeydew/honeydew.json`，并通过
`/Library/LaunchDaemons/xin.ctkqiang.honeydew.plist` 启动。

### Termux（Android）

```bash
pkg update && pkg install -y clang make cmake pkg-config libssh
git clone https://github.com/ctkqiang/HoneyDew
cd HoneyDew
./deploy/termux/install.sh
honeydew-start          # termux-wake-lock + nohup
honeydew-stop
```

Termux 不能绑定 1024 以下端口，脚本默认使用开发端口。手机端更适合作为
“随身 canary”：连接到不可信 Wi-Fi 后，观察谁在扫描 `2222`、`8080`、`5901`。
可用 `tmux` 或 Termux 的 `termux-services` 保持进程存活。

### Windows

```powershell
# 已安装 MSYS2 / MinGW 工具链时
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel

# 以管理员身份安装为开机计划任务
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install.ps1
```

计划任务以 `SYSTEM` 运行，脚本会自动创建入站防火墙规则（开发端口）。
卸载：

```powershell
.\deploy\windows\install.ps1 -Uninstall
```

没有 MSYS2 时，可在 CI 产物中下载 `honeydew-windows-x86_64.exe`；该构建使用
banner-only SSH（不依赖 libssh），其余 23 个监听器不受影响。

### Docker

```bash
docker compose up -d --build
docker compose logs -f
```

容器使用 host 网络以保留真实源地址和标准端口；如果宿主机不支持 host 网络，
在 `docker-compose.yml` 中改用 `ports:` 映射。审计数据保存在卷
`honeydew-data`。

### 从源码构建

依赖：

| 组件 | 要求 |
| --- | --- |
| 编译器 | GCC / Clang / MSVC，C99 |
| 构建系统 | CMake 3.16+ |
| SSH 交互 | libssh（可选；缺失时 SSH 为 banner-only） |
| 测试 | Python 3.8+（仅 smoke test 需要） |

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/honeydew --version
```

无 libssh 环境（例如部分 Android NDK 构建）：

```bash
cmake -S . -B build -DHONEYDEW_ENABLE_SSH=OFF
cmake --build build --parallel
```

---

## 发布与下载

推送 `v*` 标签会触发 [`.github/workflows/release.yml`](.github/workflows/release.yml)，
自动构建、测试、打包四个平台，生成 `SHA256SUMS` 并创建 GitHub Release。

```bash
git tag v2.0.0
git push origin v2.0.0
# 也可以在 Actions -> Release -> Run workflow 手工输入 tag
```

发布资产：

| 平台 | 文件 | 内容 |
| --- | --- | --- |
| Linux x86_64 | `honeydew-<版本>-linux-x86_64.tar.gz` | `honeydew`、`honeydew-mcp`、`attack-emulator`、配置、systemd 单元 |
| macOS arm64 / x86_64 | `honeydew-<版本>-macos-<架构>.tar.gz` | 三个二进制、配置、launchd plist |
| Windows x86_64 | `honeydew-<版本>-windows-x86_64.zip` | 三个 `.exe`、配置、PowerShell 安装脚本 |
| Termux / Android arm64 | `honeydew-<版本>-termux-arm64.tar.gz` | 三个 arm64 二进制、配置、`install.sh` |

安装示例：

```bash
# Linux（需要 libssh-4 运行库）
tar xzf honeydew-*-linux-x86_64.tar.gz
sudo apt install libssh-4
sudo install -m 0755 honeydew-*/bin/honeydew /usr/local/bin/
sudo install -d /etc/honeydew
sudo install -m 0640 honeydew-*/etc/honeydew/honeydew.json /etc/honeydew/

# macOS（需要 Homebrew libssh）
brew install libssh
tar xzf honeydew-*-macos-arm64.tar.gz
sudo install -m 0755 honeydew-*/bin/honeydew /usr/local/bin/

# Windows：解压 zip，管理员 PowerShell
.\install.ps1 -Binary .\bin\honeydew.exe

# Termux
tar xzf honeydew-*-termux-arm64.tar.gz
cd honeydew-*-termux-arm64
bash install.sh
```

说明：

- Linux/macOS 发布包使用 libssh，SSH 支持真实密钥交换和密码交互。
- Windows/Termux 发布包为**可移植构建**，SSH 为 banner-only；需要交互 SSH 时
  按[从源码构建](#从源码构建)安装 libssh 后重新编译。
- 每个资产都同时附带 `honeydew-mcp`（LLM 分析）和 `attack-emulator`
  （自测）；Termux 安装脚本会安装三个二进制。
- 下载后先校验：

```bash
sha256sum -c SHA256SUMS
```

---

## 命令

```text
honeydew [options]

  -c, --config <path>       配置文件（JSON）
  -p, --profile <name>      dev（默认）、production、opencanary
  -d, --daemon              后台运行（Windows 请使用计划任务）
  -f, --foreground          前台运行（默认）
      --check-config        校验配置并退出
      --print-config        打印生效配置
      --list-services       列出监听器与端口
      --log-level <level>   trace、debug、info、warn、error
      --log-json            结构化 JSON 日志
      --no-color            关闭 ANSI 颜色
      --pid-file <path>     写入 PID 文件
  -v, --version             版本与构建特性
  -h, --help                帮助
```

配置搜索顺序：

1. `--config` 指定的路径（必须存在）；
2. `HONEYDEW_CONFIG`；
3. Windows：`%ProgramData%\HoneyDew\honeydew.json`；
   Termux：`$PREFIX/etc/honeydew/honeydew.json`；
   Linux/macOS：`/etc/honeydew/honeydew.json`、
   `/usr/local/etc/honeydew/honeydew.json`、`~/.config/honeydew/honeydew.json`；
4. 当前目录 `honeydew.json`，然后 `config/honeydew.json`。

都没有时使用内置 `dev` 配置档。

常用示例：

```bash
# 生产端口（需要 root 或 CAP_NET_BIND_SERVICE）
sudo ./build/honeydew -p production -c /etc/honeydew/honeydew.json

# 仅打印最终生效的端口
./build/honeydew -c config/honeydew.json --print-config

# 只校验，不启动
./build/honeydew -c config/honeydew.json --check-config

# 日志转 JSON，交给 journald / Filebeat
./build/honeydew --log-json --log-level info
```

---

## 监听器

`dev` 列是默认的开发端口，`production` 列是 `--profile production` 或
配置文件 `"profile": "production"` 时的标准端口。

| 服务 | dev | production | 传输 | 典型捕获 |
| --- | ---: | ---: | --- | --- |
| `http` | 8080 | 80 | TCP | 路径扫描、表单凭据、Basic Auth、User-Agent、诱饵文件下载 |
| `ssh` | 2222 | 22 | TCP | 用户名/口令、exec/shell 命令、客户端 banner（libssh 构建） |
| `ftp` | 2121 | 21 | TCP | USER/PASS、PWD/CWD、LIST、RETR/STOR、SITE 命令 |
| `telnet` | 2323 | 23 | TCP | 登录凭据、shell 命令、wget/curl 下载尝试 |
| `smtp` | 2525 | 25 | TCP | AUTH LOGIN/PLAIN、MAIL/RCPT、DATA 邮件内容 |
| `pop3` | 1100 | 110 | TCP | USER/PASS、CAPA、AUTH |
| `imap` | 1430 | 143 | TCP | LOGIN、AUTHENTICATE、SELECT/FETCH 探测 |
| `dns` | 5354/udp | 53/udp | UDP | 查询域名、AXFR 区域传送、canary 域名 |
| `dns-tcp` | 5354/tcp | 53/tcp | TCP | TCP DNS 查询与 AXFR |
| `mysql` | 13306 | 3306 | TCP | 握手、用户名、`mysql_native_password` 响应、COM_QUERY |
| `postgresql` | 15432 | 5432 | TCP | 启动包、SSL 协商、MD5 认证、SQL |
| `redis` | 16379 | 6379 | TCP | RESP 命令、CONFIG SET、SLAVEOF、MODULE LOAD、Lua |
| `questdb` | 18812 | 8812 | TCP | PostgreSQL 线协议、MD5 凭据、SQL |
| `vnc` | 5901 | 5900 | TCP | RFB 版本、VNC 认证响应、None 认证桌面信息 |
| `socks5` | 11080 | 1080 | TCP | 无认证/用户名密码握手、CONNECT 目标地址 |
| `mqtt` | 11883 | 1883 | TCP | CONNECT 客户端 ID/用户名/口令、PUBLISH 主题与载荷 |
| `mssql` | 11433 | 1433 | TCP | TDS prelogin、LOGIN7 用户名与混淆口令 |
| `smb` | 14450 | 445 | TCP | SMB1/SMB2 negotiate、NTLM Type 1/3 域与用户名 |
| `memcached` | 21211 | 11211 | TCP | get/set/stats、键名与写入值 |
| `sip` | 15060/udp | 5060/udp | UDP | OPTIONS/REGISTER、Digest Authorization、User-Agent |
| `snmp` | 11161/udp | 161/udp | UDP | v1/v2c community、Get/GetNext/Set PDU |
| `ntp` | 11123/udp | 123/udp | UDP | 客户端版本/模式、NTP 时间响应 |
| `tftp` | 16969/udp | 69/udp | UDP | RRQ/WRQ 文件名与模式 |
| `elasticsearch` | 19200 | 9200 | TCP | 集群信息、`_cat/indices`、`_search` 数据泄露诱饵 |

所有监听器共享连接上限、单 IP 上限、空闲超时和来源白名单。UDP 服务按数据报
处理，TCP 服务按连接处理；任何服务都不会把客户端输入交给 shell、数据库或
文件系统。

---

## 配置

最小配置：

```json
{
  "device": {"name": "honeydew-01"},
  "profile": "dev",
  "audit": {"enabled": true, "dir": "logs/audit"},
  "services": {
    "http": {"enabled": true, "port": 8080},
    "ssh": {"enabled": true, "port": 2222}
  }
}
```

完整配置见 [`config/honeydew.json`](config/honeydew.json)。主要字段：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `device.name` | `honeydew` | 出现在日志、Syslog 和 Webhook 中的设备名 |
| `profile` | `dev` | `dev`、`production`、`opencanary` |
| `bind` | `0.0.0.0` | 全局监听地址，可被单服务 `bind` 覆盖 |
| `max_connections` | `512` | 总并发连接上限 |
| `max_connections_per_ip` | `32` | 单个源 IP 的并发上限 |
| `idle_timeout` | `60` | 连接空闲超时（秒） |
| `backlog` | `128` | TCP listen backlog |
| `ssh_host_key` | `keys/ssh_host_rsa_key` | libssh 主机私钥路径；首次启动自动生成 |
| `log.level` | `info` | `trace`/`debug`/`info`/`warn`/`error` |
| `log.json` | `false` | 控制台 JSON 输出（适合 journald） |
| `log.color` | `auto` | `auto`/`on`/`off` |
| `log.file` | 空 | 追加写入的文件日志 |
| `audit.enabled` | `true` | 是否写 JSONL 审计 |
| `audit.dir` | `logs/audit` | 审计目录；按天滚动 |
| `audit.capture_credentials` | `true` | `false` 时审计中的口令替换为 `<redacted>` |
| `alerts.webhook.url` | 空 | HTTP Webhook 地址（TLS 由反向代理终止） |
| `alerts.webhook.token` | 空 | `Authorization: Bearer <token>` |
| `alerts.webhook.min_severity` | `high` | `low`/`medium`/`high`/`critical` |
| `alerts.syslog.host` | 空 | Syslog UDP 目标 |
| `alerts.syslog.port` | `514` | Syslog 端口 |
| `alerts.syslog.min_severity` | `high` | Syslog 最低级别 |
| `canary.http_token` | 空 | 首次启动生成，并保存到 `audit.dir/canary.token` |
| `canary.http_path` | `/canary` | HTTP canary 前缀 |
| `canary.dns_zone` | 空 | 可选 DNS canary 后缀 |
| `allowlist` | `[]` | 忽略的来源 IP/CIDR，例如健康检查探针 |
| `pid_file` | 空 | 写入 PID 的文件 |
| `user` / `group` | 空 | 绑定端口后降权运行（POSIX） |
| `services.<name>.enabled` | 开发档为 `true` | 是否启用 |
| `services.<name>.port` | 见上表 | 端口 |
| `services.<name>.bind` | 空 | 单服务监听地址 |
| `services.<name>.persona` | 见服务表 | banner/页面风格，如 `apache`、`nginx`、`nasLogin` |

`--print-config` 会展开 profile 和默认值，输出实际运行的监听器列表。

### 生产配置建议

- 只启用需要的服务。监听器越少，攻击面越小。
- 设置 `max_connections_per_ip`（默认 32）和 `max_connections`，避免蜜罐被
  慢连接拖死；连接空闲超时默认 60 秒。
- 将 `allowlist` 用于负载均衡健康检查和监控探针，避免污染审计。
- `audit.capture_credentials` 设为 `false` 时，审计中不写明文口令；如果还
  不希望控制台打印口令，把 `log.level` 调到 `error` 或使用独立日志管道。
- 生产端口使用 `production` 配置档，或直接写死标准端口。绑定 1024 以下
  端口需要 root 或 `CAP_NET_BIND_SERVICE`。使用 `user`/`group` 降权时，
  先创建好 `audit.dir`、日志目录和 `keys/` 并 `chown` 给目标用户；程序在
  绑定端口后才降权。仓库提供了
  [`config/honeydew.production.json`](config/honeydew.production.json)，
  可直接复制到 `/etc/honeydew/honeydew.json` 后填写告警地址。

---

## 审计与告警

审计写入 `audit.dir/audit-YYYYMMDD.jsonl`，每行一个 JSON 对象：

```json
{"ts":"2026-12-12T16:19:12.113Z","seq":5,"event":"file_access","severity":"high","protocol":"http","src_ip":"203.0.113.9","src_port":53302,"session":"0e594db3-d792-4725-948a-91906b8db132","user":"","detail":"GET /.env host=\"honeypot\" ua=\"curl/8.16.0\" len=0"}
{"ts":"2026-12-12T16:19:13.001Z","seq":9,"event":"canary","severity":"critical","protocol":"dns","src_ip":"203.0.113.9","src_port":40001,"session":"","user":"","detail":"canary token 572c2c... triggered: 572c2c....canary.test"}
```

事件类型：

| 事件 | 级别 | 含义 |
| --- | --- | --- |
| `connection` / `disconnection` | low | 连接建立/关闭 |
| `auth_attempt` / `auth_failure` | medium | 认证尝试/失败 |
| `auth_success` | high | 攻击者“登录”成功（蜜罐授予的假 shell） |
| `command` | high | 命令、SQL、MQTT 发布等 |
| `file_access` / `file_modify` | high | 诱饵文件读取、FTP 上传/删除、TFTP 写请求 |
| `scan_probe` | medium | 常规协议探测 |
| `exploit_attempt` | critical | AXFR、SNMP SET、TRACE、明显漏洞探测 |
| `canary` | critical | canary URL/域名被访问 |
| `data_exfil` | critical | 预留给外部采集器映射 |

Webhook 请求体：

```json
{
  "event": "auth_failure",
  "severity": "medium",
  "protocol": "ssh",
  "src_ip": "203.0.113.9",
  "src_port": 51544,
  "session": "4aec0258-...",
  "user": "root",
  "detail": "password=\"toor\"",
  "ts": "2026-12-12T16:19:12.113Z",
  "device": "honeydew-01"
}
```

同时发送：

```text
X-Honeydew-Event: auth_failure
X-Honeydew-Severity: medium
Authorization: Bearer <token>        # 配置了 token 时
```

Syslog 使用 RFC 5424，facility 为 `local0`：

```text
<132>1 2026-12-12T16:19:12.113Z honeydew-01 honeydew 12345 - - event=auth_failure severity=medium protocol=ssh src=203.0.113.9:51544 session=... user=root detail="password=\"toor\""
```

Webhook 只支持 `http://`，HTTPS 由反向代理（Caddy/Nginx）终止；这样蜜罐
二进制不需要引入 TLS 栈。Webhook 队列异步发送，失败只记 warning，不阻塞
协议线程。

---

## OpenCanary 兼容

HoneyDew 会识别 OpenCanary 的扁平配置结构：根对象包含 `device` 与
`ftp`、`ssh`、`http` 等同名服务对象时，自动切换为 `opencanary` 配置档
（所有服务先禁用，再按配置逐项启用）。

```bash
./build/honeydew --config /etc/opencanary.conf --print-config
./build/honeydew --config /etc/opencanary.conf --check-config
```

映射关系：

| OpenCanary 键 | HoneyDew 服务 | 说明 |
| --- | --- | --- |
| `ftp` | `ftp` | 端口和 `enabled` 直接生效 |
| `ssh` | `ssh` | `version` 作为 SSH banner 使用 |
| `telnet` | `telnet` | |
| `http` | `http` | `skin` 作为页面 persona，内置 `nasLogin`/`synology` |
| `smtp` / `pop3` / `imap` | 同名 | |
| `mysql` / `mssql` / `redis` | 同名 | |
| `smb` / `vnc` / `socks5` | 同名 | |
| `sip` / `snmp` / `ntp` / `tftp` | 同名 | UDP 监听器 |
| `mqtt` / `memcached` | 同名 | |
| `elasticsearch` | `elasticsearch` | HTTP persona |
| `https` / `rdp` / `mongodb` / `git` / `tcpbanner` / `portscan` / `llm` | 未实现 | 启动时打印 warning，不会静默忽略 |

OpenCanary 的 `logtype`、日志文件和告警后端字段不参与映射；HoneyDew 使用自己的
`audit`/`alerts` 配置。这样两套系统可以共享同一份服务清单，而日志可以统一
落到 JSONL/Syslog/Webhook。

---

## ArtexPot 风格诱饵

[ArtexPot](https://github.com/NebuSec/ArtexPot) 的核心观察是：自动化扫描器
和攻击代理会主动寻找“能直接拿走的东西”，比如泄露的 `.git`、`.env`、
备份包、内部 API 文档和 SDK。HoneyDew 在 HTTP 服务中实现了这些诱饵，但只做
**记录与 canary**，不包含 ArtexPot 的代码执行/反制载荷：

| 路径 | 返回内容 |
| --- | --- |
| `/.git/config` | 指向 canary URL 的 git remote |
| `/.env`、`/.env.bak` | 假数据库口令、假 AWS key、canary URL |
| `/.aws/credentials`、`/.ssh/id_rsa` | 假凭据/私钥，带 canary 注释 |
| `/wp-config.php.bak`、`/config.json` | 假 WordPress/应用配置 |
| `/backup.sql`、`/backup.zip`、`/backup.tar` | 假备份，内容含 canary URL |
| `/docker-compose.yml`、`/.docker/config.json` | 假部署配置 |
| `/mcp.json`、`/.well-known/mcp.json` | 假 MCP 服务清单，指向 canary endpoint |
| `/openapi.json`、`/swagger.json`、`/api-docs` | 假内部 API 文档 |
| `/actuator/env`、`/actuator/health` | 假 Spring Boot 泄露 |
| `/server-status`、`/phpinfo.php` | 假 Apache/PHP 信息页 |
| `/debug.log`、`/error.log` | 假生产日志 |
| `/WEB-INF/web.xml`、`/graphql`、`/.DS_Store` | 常见扫描/泄露路径 |
| `/canary/<token>` | 1×1 GIF，同时写入 `critical` 审计 |
| `robots.txt` | 主动列出部分诱饵路径，吸引扫描器 |

canary token 在第一次启动时生成，保存在 `audit.dir/canary.token`，权限 0600。
任何访问 `/canary/<token>` 或查询 `<token>.<dns_zone>` 的请求都会触发
`AUDIT_EVENT_CANARY`。

不要把诱饵文件换成真实凭据，也不要在其中放入可执行载荷。若要把 HoneyDew
接入现有的 deception 平台，建议把 `canary` 事件作为唯一的高置信度信号，
`file_access`/`exploit_attempt` 作为上下文。

---

## 运行在哪里

蜜罐不是普通 Web 应用：它需要真实源 IP、多个端口，并且会主动记录恶意流量。
部署位置直接决定它是否有效。

| 场景 | 推荐位置 | 原因 |
| --- | --- | --- |
| 本地学习 / 开发 | 笔记本上的 VM、Docker 或 `make run` | 使用 `dev` 高位端口，不干扰本机服务，不需要公网 IP |
| 公网 canary | 一台**独立**的云主机（EC2/Droplet/自有 VM） | 需要真实公网源 IP、标准端口和独立防火墙 |
| AWS ECS | **ECS on EC2 + `networkMode: host`** | Fargate 不支持 host 网络和低端口，LB 会隐藏源 IP |
| AWS EKS / DOKS | 专用节点池上的 DaemonSet + hostNetwork | 每个节点一个 pod，保留源地址；共享集群容易端口冲突 |
| DigitalOcean | Droplet 优先；DOKS 次之 | Droplet 最简单，Cloud Firewall 控制入站，日志落本地盘 |
| 与真实业务同机 | 不推荐 | 端口冲突、数据污染、被攻破后横向移动风险 |
| 共享多租户集群 | 不推荐 | 蜜罐故意暴露大量端口，必须隔离 |

### 本地

```bash
make build
./build/honeydew --config config/honeydew.json
```

配合 `make attack` 做自测。不要把本地实例直接暴露到公网；需要公网测试时
使用 `production` 配置，并在主机防火墙/云安全组只放行蜜罐端口。

### DigitalOcean

推荐一台独立的 Ubuntu Droplet：

1. 创建 Droplet（1 vCPU / 1 GB 足够做低流量 canary），只分配公网 IPv4。
2. 使用 `deploy/ubuntu/install.sh` 安装。
3. 在 DO Cloud Firewall 中只放行蜜罐端口。**不要放行管理 SSH 到 22**，
   因为 22 会被蜜罐占用；通过 DO Console、Tailscale 或带外管理登录。
4. 把审计目录挂到块存储或定期同步到对象存储；不要把日志留在临时盘。
5. 不要在前面加 DigitalOcean Load Balancer：它会改写源地址。

### AWS EC2

EC2 是公网 canary 最直接的形态：

- 独立 VPC/子网或至少独立安全组；
- 只放行蜜罐端口，管理走 SSM Session Manager（不要占用 22）；
- 不挂载有业务权限的 IAM role；
- 开启 VPC Flow Logs，限制出站到告警端点；
- 用 EBS 保存 `logs/audit`，或把 JSONL 交给 CloudWatch Agent/Vector；
- 不要放在 Auto Scaling 组里自动重建；蜜罐是有状态资产。

### AWS ECS

**Fargate 不适合**这个项目：它没有 host 网络、不能直接绑定 22/80/53，
而且前置 ALB/NLB 通常会改写或隐藏真实源地址。若必须用 ECS：

- 使用 **ECS on EC2**，任务定义 `networkMode: host`；
- 每个 EC2 实例只跑一个蜜罐任务；
- 任务使用 `NET_BIND_SERVICE` 或高位端口；
- 安全组只放行蜜罐端口；
- 日志用 `awslogs` 收集 stdout，审计 JSONL 落宿主机 EBS；
- 不要使用 Service Load Balancer。

如果只是想要托管编排，EKS DaemonSet 比 ECS Fargate 更合适。可用的
ECS on EC2 任务定义和服务模板在 [`deploy/ecs/`](deploy/ecs/README.md)。

### Kubernetes

`deploy/k8s/` 提供 DaemonSet + hostNetwork 清单，默认使用开发端口，避免
抢占节点的 22/53。专用节点池切换到生产配置的方法、EKS/DOKS/kind 的差异
见 [`deploy/k8s/README.md`](deploy/k8s/README.md)。

```bash
kubectl apply -k deploy/k8s
kubectl -n honeydew get pods -o wide
kubectl -n honeydew logs -l app.kubernetes.io/name=honeydew --tail=50
```

---

## 部署

### systemd（推荐）

```bash
sudo ./deploy/ubuntu/install.sh
sudo systemctl status honeydew
sudo journalctl -u honeydew -f
```

单元文件在 [`deploy/honeydew.service`](deploy/honeydew.service)，包含：

- `User=honeydew`、`Group=honeydew`；
- `AmbientCapabilities=CAP_NET_BIND_SERVICE`（允许绑定标准端口）；
- `NoNewPrivileges=true`、`PrivateTmp=true`、`ProtectSystem=strict`；
- `StateDirectory`/`LogsDirectory`；
- `Restart=on-failure`。

### launchd（macOS）

```bash
sudo ./deploy/macos/install.sh
sudo launchctl print system/xin.ctkqiang.honeydew
```

### Windows

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install.ps1
Get-ScheduledTask -TaskName HoneyDew
```

HoneyDew 没有实现 Windows Service Control Manager 协议；计划任务以 `SYSTEM`
开机启动，是更简单、可审计的做法。需要标准端口时，计划任务本身有管理员
权限。

### Termux

```bash
./deploy/termux/install.sh
honeydew-start
```

`honeydew-start` 会申请 `termux-wake-lock` 并用 `nohup` 启动；日志在
`~/.honeydew/logs/honeydew.log`。

### Docker

开发端口：

```bash
docker compose up -d --build
docker compose exec honeydew honeydew --check-config
```

标准端口（生产）需要 `NET_BIND_SERVICE`，并使用生产配置：

```bash
docker compose -f docker-compose.yml -f docker-compose.production.yml up -d --build
docker compose exec honeydew honeydew --version
```

容器使用 host 网络保留真实源地址；镜像固定以 UID/GID `10001` 运行。不要把
Docker 的端口映射或云负载均衡放在前面，否则审计里的源 IP 会变成代理地址。

### 防火墙与端口重定向

生产环境通常不直接在蜜罐上开放 22/80 等标准端口，而是：

- 在云安全组/防火墙只放行蜜罐端口；
- 用 `iptables`/`nftables` 把 22→2222、80→8080 做 DNAT；
- 或使用 `socat`/HAProxy 在边缘做端口转发，蜜罐只监听非特权端口。

不要在蜜罐上部署真实业务、SSH 管理入口或云元数据代理。

### 日志轮转

审计文件按天滚动，但不会自动删除。生产环境请配置 logrotate：

```text
/var/lib/honeydew/logs/audit/*.jsonl {
  daily
  rotate 30
  compress
  missingok
  notifempty
  copytruncate
}
```

---

## 攻击模拟

仓库自带一个 C 语言攻击模拟器 [`tools/attack.c`](tools/attack.c)。它按真实
扫描器的顺序连接蜜罐，发送假凭据和小载荷，验证每个协议是否在工作，并
触发审计和 canary。它只做非破坏性探测：不写目标磁盘、不执行命令、不建立
代理。

先启动蜜罐：

```bash
make build
./build/honeydew --config config/honeydew.json
```

另开一个终端：

```bash
make attack
```

输出示例：

```text
HoneyDew attack emulator
target: 127.0.0.1  profile: dev  config: config/honeydew.json

[+] http           GET / -> 200 (admin panel)
[+] http           GET /.env -> 200 (.env decoy)
[+] ftp            credential accepted and passive listing served
[+] redis          PING, CONFIG SET and SLAVEOF attempts sent
[+] dns            canary name 572c...canary.test resolved
...
summary: 29 probes reached, 0 failed, 1 skipped
```

常用参数：

```bash
# 只测 HTTP、FTP、Redis
make attack ATTACK_ARGS="--only http,ftp,redis"

# 指定远端蜜罐和配置
make attack ATTACK_ARGS="--host 203.0.113.10 --config /etc/honeydew/honeydew.json"

# 生产端口（需要先以 production 配置启动蜜罐）
make attack-production

# 单端口覆盖，适合临时改过配置
./build/attack-emulator --config config/honeydew.json --port http=18080
```

| 参数 | 说明 |
| --- | --- |
| `--host` | 目标地址，默认 `127.0.0.1` |
| `--config` | HoneyDew JSON 配置，读取端口、profile、canary 路径 |
| `--profile` | `dev` 或 `production` |
| `--token` | 显式指定 canary token |
| `--only` | 逗号分隔的服务名 |
| `--port name=port` | 覆盖单个服务端口 |
| `--timeout` | 连接/读取超时，默认 2000 ms |

`make attack` 只应用于你自己拥有或已获授权的蜜罐实例。模拟器会故意发送
`admin/password` 等假凭据，因此它产生的审计记录应当能在
`logs/audit/audit-*.jsonl` 中看到。

---

## MCP 威胁分析

`honeydew-mcp` 是一个**只读**的 MCP（Model Context Protocol）stdio 服务端，
把审计 JSONL 暴露给 Claude Desktop、Cursor、自建 agent 等 LLM 客户端。
它不执行防火墙命令、不修改审计文件、不连接蜜罐端口。

```bash
make build
make mcp-test          # 10 项协议/工具冒烟测试
make mcp               # 交互运行（通常由 MCP 客户端启动）
```

客户端配置示例：

```json
{
  "mcpServers": {
    "honeydew": {
      "command": "/usr/local/bin/honeydew-mcp",
      "args": ["--config", "/etc/honeydew/honeydew.json"]
    }
  }
}
```

如果审计目录不在配置默认位置：

```json
{
  "mcpServers": {
    "honeydew": {
      "command": "/usr/local/bin/honeydew-mcp",
      "args": ["--audit-dir", "/var/lib/honeydew/logs/audit"]
    }
  }
}
```

### 工具

| 工具 | 用途 |
| --- | --- |
| `honeydew_status` | 配置、审计目录、文件数、记录数、时间范围 |
| `audit_recent` | 最近事件，可按 IP/协议/级别/事件/时间过滤 |
| `audit_summary` | 按级别、事件、协议、来源 IP 聚合 |
| `mitre_map` | 将事件与命令映射到 MITRE ATT&CK 技术和战术 |
| `analyze_ip` | 单个来源画像：风险分、分类、信号、技术 |
| `quarantine_plan` | 只读处置建议和示例防火墙命令 |
| `ioc_export` | 导出 IP、风险、分类、用户名 JSON |
| `threat_report` | 生成 Markdown 威胁报告和下一步 |
| `canary_status` | canary 命中次数和最后时间 |
| `search_events` | 在 detail/user/IP/event 中全文检索 |

还提供 `honeydew://status`、`honeydew://mitre`、`honeydew://audit/recent`
资源和 `triage-ip`、`daily-threat-report`、`quarantine-ip` 预设 prompt。

### 示例提问

```text
分析 203.0.113.9 过去 24 小时的行为：它是什么类型的来源？
把过去 24 小时的审计事件映射到 MITRE ATT&CK，并给出证据。
哪些 IP 触发了 canary？按风险排序。
为 203.0.113.9 生成隔离方案；先说明误报风险，不要执行命令。
导出过去 24 小时的 IOC，并生成一份可直接贴进工单的威胁报告。
```

### 风险与边界

- MITRE 映射是启发式的：蜜罐记录的是**攻击意图**，不等于攻击成功。
  不要仅凭 `scan_probe` 就断言某个 IP 已入侵。
- `analyze_ip` 的分数用于排序，不替代主机/网络取证。`canary`、
  `auth_success`、`exploit_attempt` 才是高置信度信号。
- `quarantine_plan` 只生成建议和示例命令，**不会执行**。在云环境里请在
  安全组/Cloud Firewall/边缘防火墙执行，并先检查共享 NAT、办公网和
  自有扫描器，避免误封。
- 审计可能包含明文口令、hash 和攻击载荷。MCP 服务应运行在分析师主机或
  受控管理网，不要暴露到公网；按组织策略限制日志访问和保留期限。
- Kubernetes 场景下，审计在节点 `/var/lib/honeydew/logs/audit`；MCP 通常
  在集群外运行，通过只读挂载/日志导出读取，不要给蜜罐 Pod 增加 API 权限。

---

## 平台支持

| 平台 | 构建 | 运行 | 说明 |
| --- | --- | --- | --- |
| Ubuntu 24.04 / Debian | 已验证 | 已验证 | Docker aarch64 上 53/53 smoke test 通过 |
| macOS 14+ (Apple Silicon) | 已验证 | 已验证 | 本机 53/53 smoke test 通过 |
| Windows 10/11 x86_64 | 已验证交叉编译 | CI 构建与配置校验 | 发布包为静态 banner-only SSH；源码 + libssh 可启用交互 SSH |
| Termux / Android arm64 | 已验证交叉编译 | 设备上运行 | NDK API 24 产物；SSH 默认 banner-only，`pkg install libssh` 后可交互 |
| Docker | 已验证 | 已验证 | Ubuntu 24.04 多阶段构建 |

平台差异：

- **Windows**：没有 `fork`，`--daemon` 为 no-op；请使用计划任务。
  `SIGTERM`/控制台 `CTRL_BREAK` 会触发优雅退出。
- **Termux**：不能绑定 1024 以下端口；Android 可能回收后台进程，建议
  `termux-wake-lock` + `tmux`。`/dev/urandom` 兜底，兼容旧 bionic。
- **macOS**：默认开发端口避开了 mDNS（5353）和屏幕共享（5900）。
- **Linux**：`getrandom` 优先，失败时回退 `/dev/urandom`。

---

## 安全设计

HoneyDew 的目标是收集情报，不是提供真实服务：

- 不执行客户端输入：SSH 的“shell”是固定回复，HTTP 不包含服务端脚本，
  FTP 不落盘，MySQL/PostgreSQL 不连接真实数据库。
- 不代理流量：SOCKS5 返回拒绝，SIP 不建立通话，TFTP 不传输文件。
- 不暴露真实文件系统：所有目录列表、配置文件、备份包都是内存中的诱饵。
- 连接有上限：总连接数、单 IP 并发、空闲超时均可配置。
- 默认不跟随重定向、不访问外部 URL；Webhook 是唯一的主动出站请求。
- 审计中的口令默认保留；不需要时把 `audit.capture_credentials` 设为 `false`。

仍然需要注意：

- 蜜罐会保存攻击者提交的凭据、命令和邮件内容，可能包含个人信息。请设置
  保留期限、访问控制和加密存储。
- 蜜罐主机应独立隔离，限制出站流量，避免被当作跳板。
- 不要把蜜罐和真实管理面放在同一网段或同一台主机上。
- Webhook 只支持明文 HTTP；跨公网请使用反向代理并在代理层做认证与 TLS。

---

## 开发

```bash
make help              # 全部目标与默认值
make about             # 打印运行时流程与部署提示
make build             # 构建到 build/honeydew
make check-config      # 校验 config/honeydew.json
make opencanary-check  # 校验 tests/opencanary.json
make print-config      # 打印生效配置
make list              # 列出监听器与端口
make test              # 53 项集成 smoke test
make verify            # 配置 + OpenCanary + smoke test
make run               # 使用 config/honeydew.json 启动
make run-production    # 使用生产配置启动
make ubsan             # UBSan 构建并跑完整测试
make linux-docker-test # Ubuntu 容器内构建并跑测试
make android           # Android/Termux arm64 交叉编译
make windows           # MinGW 交叉编译（无 libssh）
make docker-test       # 构建并校验 Docker 镜像
make dist              # 生成 TGZ/ZIP
make clean
```

`make` 的所有路径、配置和编译器都可用变量覆盖，例如：

```bash
make CONFIG=/etc/honeydew/honeydew.json run
make BUILD_TYPE=Debug build
make CROSS_CC=x86_64-w64-mingw32-gcc windows
```

### 测试覆盖

[`tests/smoke.py`](tests/smoke.py) 启动真实进程并验证：

- 24 个监听器的启动与端口；
- HTTP 页面、诱饵文件、登录凭据、canary、TRACE 拒绝；
- FTP/Telnet/SMTP/POP3/IMAP 登录与命令捕获；
- MySQL/PostgreSQL/Redis/QuestDB 协议握手；
- VNC/SOCKS5/MQTT/MSSQL/SMB/memcached 交互；
- DNS（UDP/TCP）、SIP、SNMP、NTP、TFTP；
- JSONL 审计事件、事件级别、协议覆盖、HTTP 凭据；
- Syslog 与 Webhook 告警；
- OpenCanary 配置导入；
- `--version`、`--check-config`、`--print-config`；
- `SIGTERM`/`CTRL_BREAK` 优雅退出。

当前结果：

```text
macOS (Apple Silicon):  53/53 checks passed
Ubuntu 24.04 (aarch64): 53/53 checks passed
```

完整命令与输出见 [`docs/verification.md`](docs/verification.md)。

### CI

[`.github/workflows/compile-cross-platform.yml`](.github/workflows/compile-cross-platform.yml)
包含：

- Ubuntu 构建 + smoke test；
- macOS 构建 + smoke test；
- Windows（MSYS2）静态便携构建 + 配置校验；发布包 SSH 为 banner-only；
- Android NDK arm64 交叉编译（Termux 产物）；
- Docker 构建与 `--check-config`。

### 目录结构

```text
HoneyDew/
├── main.c                     # CLI、监听器生命周期、信号、降权
├── include/
│   ├── platform.h             # POSIX/Windows 适配层
│   ├── config.h               # 配置结构、profile、OpenCanary 映射
│   ├── json.h                 # 无依赖 JSON 解析
│   ├── audit.h / alerts.h     # JSONL 审计、Syslog、Webhook
│   ├── guard.h                # CIDR 白名单、单 IP 并发
│   ├── dispatcher.h           # 服务注册表与 handler 原型
│   └── ...
├── src/
│   ├── service/
│   │   ├── http_honeypot.c    # HTTP 解析、诱饵、canary
│   │   ├── ssh_honeypot.c     # libssh 交互 / banner-only
│   │   ├── aux_honeypots.c    # VNC/SOCKS5/MQTT/MSSQL/SMB/memcached
│   │   ├── udp_honeypots.c    # SIP/SNMP/NTP/TFTP
│   │   └── ...                # FTP/Telnet/SMTP/MySQL/Redis/...
│   └── utilities/
│       ├── platform.c         # socket/thread/time/daemon/privilege
│       ├── config.c           # 配置加载与校验
│       ├── logger.c           # 控制台/JSON 日志
│       ├── audit.c            # 环形缓冲、异步 JSONL
│       ├── alerts.c           # Webhook + Syslog
│       ├── guard.c            # 来源限制
│       └── json.c
├── config/honeydew.json       # 开发配置
├── deploy/                    # systemd/launchd/Termux/Windows/Kubernetes
├── tools/attack.c             # C 攻击模拟器（非破坏性自测）
├── tools/mcp_server.c         # 只读 MCP 威胁分析服务端
├── tests/smoke.py             # 集成测试
├── tests/mcp_smoke.py         # MCP 冒烟测试
├── Dockerfile
├── docker-compose.yml
└── docker-compose.production.yml
```

---

## 常见问题

**端口被占用，启动只打印 bind 失败怎么办？**
用 `--list-services` 或 `--print-config` 查看端口；开发档使用 13306/16379/
15432 等高位端口，生产档才使用标准端口。确认没有真实服务占用后，
`ss -lntup`（Linux）或 `lsof -iTCP -sTCP:LISTEN`（macOS）排查。

**为什么没有抓到 SSH 口令？**
默认构建需要 libssh 才能完成密钥交换和认证。没有 libssh 时 SSH 监听器只
发送 banner、记录客户端版本，不接受认证。安装 `libssh-dev`/`libssh` 后重新
编译即可。

**Webhook 没收到？**
只支持 `http://`，检查 `alerts.webhook.min_severity` 是否低于事件级别
（默认 `high`），并确认蜜罐主机能访问目标。事件在审计线程中异步入队，
队列满时会丢弃。

**审计文件在哪？**
默认 `logs/audit/audit-YYYYMMDD.jsonl`（相对工作目录）。systemd 部署在
`/var/lib/honeydew/logs/audit/`。canary token 在同目录的 `canary.token`。

**可以把它放在公网吗？**
可以，但必须隔离：独立主机/容器、最小出站、只开放蜜罐端口、定期清理审计、
不要在同一台机器上运行真实 SSH/数据库。公网蜜罐会很快收到大量自动化扫描，
这是预期行为。

---

<div align="center">

## 支持

- 使用问题与缺陷：<https://github.com/ctkqiang/HoneyDew/issues>
- 安全问题：按 [SECURITY.md](SECURITY.md) 私下报告，不要开公开 issue
- 生产部署前请阅读[安全设计](#安全设计)和[部署](#部署)两节

<p>如果您觉得本项目对您有帮助，欢迎请我喝杯咖啡。</p>
<p><sub>您的支持是我持续维护和改进的动力</sub></p>

<strong>微信扫码捐赠</strong><br><br>

<!-- QR source: https://github.com/ctkqiang/PwnCamera -->
<img src="docs/donation-qr.png"
     alt="微信扫码捐赠"
     width="240"
     style="border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.15);" />

<p><sub>二维码来源：<a href="https://github.com/ctkqiang/PwnCamera">PwnCamera</a></sub></p>

</div>

---

## 许可证

MIT，见 [LICENSE](LICENSE)。

ArtexPot 采用 PolyForm Noncommercial 1.0.0；本项目只参考其“诱饵文件”设计
思路，没有复制其代码或载荷。OpenCanary 采用 GPLv3；本项目只实现配置兼容，
没有链接或分发其代码。
