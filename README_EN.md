# HoneyDew

> **English** | [简体中文](README.md)

<p align="center">
  <img src="docs/logo.svg" alt="HoneyDew" width="132">
</p>

HoneyDew is a multi-protocol honeypot and canary written in C99. A single
binary exposes 24 TCP/UDP listeners (23 protocols), records credentials, commands, queries,
file probes and canary hits, and emits JSONL, Syslog or HTTP webhook events.

- One binary for Ubuntu/Debian, macOS, Windows and Termux (Android arm64).
- 24 listeners covering web, remote login, databases, file sharing, messaging,
  directory services and industrial reconnaissance ports.
- Production controls: JSON config, `--check-config`, graceful shutdown,
  global/per-IP connection limits, source allowlist, PID file, systemd,
  launchd, Windows scheduled task and Docker.
- OpenCanary-compatible configuration import.
- ArtexPot-inspired decoy artifacts (`/.git/config`, `/.env`, backups, MCP and
  OpenAPI documents) backed by HTTP/DNS canary tokens. No code execution or
  counter-attack payloads are included.

> Use only on networks and hosts you own or are explicitly authorized to test.

## Quick start

```bash
git clone https://github.com/ctkqiang/HoneyDew
cd HoneyDew
make build
./build/honeydew --config config/honeydew.json
```

```bash
curl -s http://127.0.0.1:8080/ | head
curl -s http://127.0.0.1:8080/.env | head
curl -s -o /dev/null "http://127.0.0.1:8080/canary/$(cat logs/audit/canary.token)"
tail -f logs/audit/audit-*.jsonl
```

The default `dev` profile uses non-privileged ports that avoid common local
services: HTTP 8080, SSH 2222, MySQL 13306, Redis 16379, PostgreSQL 15432,
VNC 5901, and so on.

## How it works

1. `main.c` reads the CLI and JSON config (HoneyDew or OpenCanary layout),
   selects the `dev`/`production` port profile, and creates a canary token.
2. It binds all listeners before dropping privileges, then generates the SSH
   host key as the runtime user and starts one listener thread per service.
3. Each accepted TCP connection gets a worker thread, an allowlist check, a
   per-IP limit, a global connection slot, and an idle timeout. UDP datagrams
   are handled inline.
4. Protocol handlers emit realistic banners and responses, capture credentials
   or commands, and never execute client input, proxy traffic, or touch a real
   database/filesystem.
5. Handlers enqueue audit records in a ring buffer. A flush thread writes daily
   JSONL files and forwards matching events to Syslog and the HTTP webhook.
6. HTTP and DNS canary tokens produce `critical` events; decoy files contain
   the same token URL.

## Where to run it

A honeypot needs real source addresses, many ports, and isolation.

| Scenario | Recommended placement | Why |
| --- | --- | --- |
| Local learning | laptop VM / Docker / `make run` | safe dev ports, no public IP |
| Public canary | one dedicated cloud VM (EC2, Droplet, owned VM) | real source IP, standard ports, isolated firewall |
| AWS ECS | ECS on EC2 with `networkMode: host` | Fargate has no host networking/low ports; LBs hide the peer |
| AWS EKS / DOKS | DaemonSet + hostNetwork on a dedicated node pool | one pod per node, real addresses; avoid shared clusters |
| DigitalOcean | Droplet first, DOKS second | simple firewall + local audit disk |
| Same host as production | never | port conflicts and lateral-movement risk |
| Behind a CDN/L7 load balancer | avoid | peer address becomes the proxy |

### AWS ECS notes

Fargate is not suitable: it cannot use host networking or bind low ports, and
the usual load balancer in front rewrites the source address. If ECS is
mandatory, use EC2 launch type, one task per instance, `networkMode: host`, a
dedicated security group, and no service load balancer. Keep an EBS volume for
the audit JSONL. A starting task definition and service are in
[`deploy/ecs/`](deploy/ecs/README.md).

### Docker and Kubernetes

```bash
# development ports
docker compose up -d --build

# production ports (non-root + NET_BIND_SERVICE)
docker compose -f docker-compose.yml -f docker-compose.production.yml up -d --build

# Kubernetes DaemonSet with host networking
kubectl apply -k deploy/k8s
```

See [`deploy/k8s/README.md`](deploy/k8s/README.md) for EKS/DOKS/kind details and
the dedicated-node production switch.

## Attack emulation

`tools/attack.c` is a non-destructive C attacker that drives every listener,
sends fake credentials, triggers canary URLs, and verifies the audit path.

```bash
make build
./build/honeydew --config config/honeydew.json    # terminal 1
make attack                                        # terminal 2
make attack ATTACK_ARGS="--only http,ftp,redis"
make attack ATTACK_ARGS="--host 203.0.113.10 --config /etc/honeydew/honeydew.json"
```

It performs HTTP path/login/canary probes, FTP passive listings, Telnet/SSH
banners, SMTP/POP3/IMAP logins, MySQL/PostgreSQL/MSSQL/SMB handshakes, Redis
and memcached commands, VNC/SOCKS5/MQTT negotiation, and DNS/SIP/SNMP/NTP/TFTP
datagrams. It never writes to the target disk or executes commands. Use it only
against a HoneyDew instance you own or are authorized to test.

## MCP threat analysis

`honeydew-mcp` is a read-only MCP stdio server for Claude Desktop, Cursor or a
custom agent. It reads the audit JSONL files and never executes commands,
writes firewall rules or talks to the honeypot ports.

```bash
make build
make mcp-test
```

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

Tools: `honeydew_status`, `audit_recent`, `audit_summary`, `mitre_map`,
`analyze_ip`, `quarantine_plan`, `ioc_export`, `threat_report`,
`canary_status`, `search_events`. Resources expose status, MITRE mapping and
recent events; prompts provide `triage-ip`, `daily-threat-report` and
`quarantine-ip` workflows.

`quarantine_plan` is intentionally read-only. It returns suggested nftables,
ufw or iptables commands for operator review; the MCP server never applies
them. MITRE mapping is heuristic: honeypot traffic is intent, not proof of
compromise. Treat canary, `auth_success` and `exploit_attempt` as the
high-confidence signals.

Audit records can contain plaintext credentials, hashes and attack payloads.
Run the MCP server on the analyst host or a controlled management network, not
on the public internet. In Kubernetes the durable audit trail is on the node
at `/var/lib/honeydew/logs/audit`; export or mount it read-only for analysis.

## Install

### Ubuntu / Debian

```bash
sudo apt-get install -y build-essential cmake pkg-config libssh-dev
make build
sudo ./deploy/ubuntu/install.sh
```

### macOS

```bash
brew install libssh cmake
make build
sudo ./deploy/macos/install.sh
```

### Termux

```bash
pkg install -y clang make cmake pkg-config libssh
./deploy/termux/install.sh
honeydew-start
```

### Windows

```powershell
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install.ps1
```

The Windows installer registers a `SYSTEM` startup scheduled task and creates
firewall rules for the development ports. A MinGW build without libssh still
provides a banner-only SSH listener.

### Docker

```bash
docker compose up -d --build
```

## Releases

Pushing a `v*` tag triggers
[`.github/workflows/release.yml`](.github/workflows/release.yml), which builds,
tests, packages and publishes four platform assets plus `SHA256SUMS`.

```bash
git tag v2.0.0
git push origin v2.0.0
```

| Platform | Asset |
| --- | --- |
| Linux x86_64 | `honeydew-<version>-linux-x86_64.tar.gz` |
| macOS arm64 / x86_64 | `honeydew-<version>-macos-<arch>.tar.gz` |
| Windows x86_64 | `honeydew-<version>-windows-x86_64.zip` |
| Termux / Android arm64 | `honeydew-<version>-termux-arm64.tar.gz` |

Every archive contains `honeydew`, `honeydew-mcp`, `attack-emulator` and the
configuration. Linux requires `libssh-4`; macOS requires Homebrew `libssh`.
Windows and Termux release binaries are portable and use banner-only SSH; build
from source with libssh for interactive SSH.

```bash
tar xzf honeydew-*-linux-x86_64.tar.gz
sudo apt install libssh-4
sudo install -m 0755 honeydew-*/bin/honeydew /usr/local/bin/

# Termux
tar xzf honeydew-*-termux-arm64.tar.gz
cd honeydew-*-termux-arm64
bash install.sh
```

## Commands

```text
honeydew [options]
  -c, --config <path>       JSON configuration
  -p, --profile <name>      dev (default), production, opencanary
  -d, --daemon              background (use a scheduled task on Windows)
  -f, --foreground          foreground (default)
      --check-config        validate and exit
      --print-config        print effective configuration
      --list-services       list listeners
      --log-level <level>   trace, debug, info, warn, error
      --log-json            structured JSON logs
      --no-color            disable ANSI colours
      --pid-file <path>     write the process id
  -v, --version
  -h, --help
```

Configuration lookup order: `--config`, `HONEYDEW_CONFIG`, platform path
(`/etc/honeydew/honeydew.json`, `%ProgramData%\HoneyDew\honeydew.json`,
`$PREFIX/etc/honeydew/honeydew.json`), then `./honeydew.json` and `./config/honeydew.json`. Without a file
the built-in `dev` profile is used.

## Listeners

| Service | dev | production | Transport |
| --- | ---: | ---: | --- |
| `http` | 8080 | 80 | TCP |
| `ssh` | 2222 | 22 | TCP |
| `ftp` | 2121 | 21 | TCP |
| `telnet` | 2323 | 23 | TCP |
| `smtp` | 2525 | 25 | TCP |
| `pop3` | 1100 | 110 | TCP |
| `imap` | 1430 | 143 | TCP |
| `dns` | 5354 | 53 | UDP |
| `dns-tcp` | 5354 | 53 | TCP |
| `mysql` | 13306 | 3306 | TCP |
| `postgresql` | 15432 | 5432 | TCP |
| `redis` | 16379 | 6379 | TCP |
| `questdb` | 18812 | 8812 | TCP |
| `vnc` | 5901 | 5900 | TCP |
| `socks5` | 11080 | 1080 | TCP |
| `mqtt` | 11883 | 1883 | TCP |
| `mssql` | 11433 | 1433 | TCP |
| `smb` | 14450 | 445 | TCP |
| `memcached` | 21211 | 11211 | TCP |
| `sip` | 15060 | 5060 | UDP |
| `snmp` | 11161 | 161 | UDP |
| `ntp` | 11123 | 123 | UDP |
| `tftp` | 16969 | 69 | UDP |
| `elasticsearch` | 19200 | 9200 | TCP |

Every listener shares the global connection limit, per-IP limit, idle timeout
and source allowlist. No client input is passed to a shell, database or
filesystem.

## Configuration

```json
{
  "device": {"name": "honeydew-01"},
  "profile": "dev",
  "audit": {"enabled": true, "dir": "logs/audit"},
  "alerts": {
    "webhook": {"url": "http://127.0.0.1:9000/hook", "min_severity": "high"},
    "syslog": {"host": "127.0.0.1", "port": 514, "min_severity": "high"}
  },
  "canary": {"http_path": "/canary", "dns_zone": "canary.example"},
  "services": {
    "http": {"enabled": true, "port": 8080, "persona": "apache"},
    "ssh": {"enabled": true, "port": 2222}
  }
}
```

See [`config/honeydew.json`](config/honeydew.json) for the complete sample.
`--print-config` expands profiles and defaults.

## Audit and alerts

Audit records are written to `audit.dir/audit-YYYYMMDD.jsonl`:

```json
{"ts":"2026-12-12T16:19:12.113Z","seq":5,"event":"auth_failure","severity":"medium","protocol":"ftp","src_ip":"203.0.113.9","src_port":53302,"session":"0e594db3-...","user":"admin","detail":"password=\"one\""}
```

Events include `connection`, `disconnection`, `auth_attempt`, `auth_failure`,
`auth_success`, `command`, `file_access`, `file_modify`, `scan_probe`,
`exploit_attempt` and `canary`. Webhooks are POSTed asynchronously with
`X-Honeydew-Event` and `X-Honeydew-Severity` headers; Syslog uses RFC 5424 and
facility `local0`. Webhook URLs must be `http://`; terminate TLS in a reverse
proxy.

## OpenCanary compatibility

Point `--config` at an OpenCanary configuration. HoneyDew detects the flat
`device` + service layout, disables all listeners, then enables the services
listed in the file:

```bash
./build/honeydew --config /etc/opencanary.conf --print-config
```

Implemented keys: `ftp`, `ssh`, `telnet`, `http`, `smtp`, `pop3`, `imap`,
`mysql`, `mssql`, `redis`, `smb`, `vnc`, `socks5`, `sip`, `snmp`, `ntp`,
`tftp`, `mqtt`, `memcached`, `elasticsearch`. Unsupported keys (`https`,
`rdp`, `mongodb`, `git`, `tcpbanner`, `portscan`, `llm`) produce a warning.
The OpenCanary `ssh.version` value is used as the SSH banner; `http.skin` is
used as the page persona (`nasLogin` and `synology` are built in).

## ArtexPot-inspired decoys

The HTTP listener exposes bait artifacts such as `/.git/config`, `/.env`,
`/.aws/credentials`, `/.ssh/id_rsa`, `/wp-config.php.bak`, `/backup.sql`,
`/backup.zip`, `/docker-compose.yml`, `/mcp.json`, `/openapi.json`,
`/actuator/env`, `/server-status`, `/phpinfo.php`, `/debug.log`,
`/WEB-INF/web.xml` and `/.DS_Store`. Each response contains a canary URL.
HoneyDew records the access and never executes or returns a functional
payload. ArtexPot itself is PolyForm Noncommercial; only the decoy-artifact
idea is reused.

## Platform support

| Platform | Build | Runtime |
| --- | --- | --- |
| Ubuntu 24.04 / Debian | Verified | 53/53 smoke test in Docker (aarch64) |
| macOS 14+ | Verified | 53/53 smoke test on Apple Silicon |
| Windows x86_64 | Verified cross-build | CI build + config validation |
| Termux / Android arm64 | Verified NDK API 24 build | Run on device |
| Docker | Verified | Verified |

Windows uses a scheduled task instead of a native SCM service. Termux cannot
bind ports below 1024 and may reap background processes; use
`termux-wake-lock` and `tmux`.

## Security

HoneyDew does not execute client input, proxy traffic, transfer files or
connect to real databases. All directory listings and configuration files are
in-memory decoys. Connections are bounded by global/per-IP limits and idle
timeouts. Deploy the honeypot on an isolated host, restrict egress, and apply a
retention policy to captured credentials and payloads.

## Development

```bash
make help
make build
make verify      # config + OpenCanary import + integration suite
make test        # 53 integration checks with real sockets
make ubsan       # UBSan build and integration suite
make android     # Android/Termux arm64 cross-build
make windows     # MinGW cross-build without libssh
make docker-test # build and validate the image
make dist        # TGZ/ZIP
```

Variables override defaults: `make CONFIG=/etc/honeydew/honeydew.json run`,
`make BUILD_TYPE=Debug build`, `make CROSS_CC=... windows`.

CI builds and tests Ubuntu, macOS, Windows (MSYS2), Android/Termux (NDK) and
Docker.

## Support

- Bugs and usage questions: <https://github.com/ctkqiang/HoneyDew/issues>
- Security reports: follow [SECURITY.md](SECURITY.md); do not open a public issue.

### Donate

If HoneyDew is useful to you, you can buy me a coffee via WeChat.

<p align="center">
  <!-- QR source: https://github.com/ctkqiang/PwnCamera -->
  <img src="docs/donation-qr.png"
       alt="WeChat donation QR code"
       width="240"
       style="border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.15);" />
  <br>
  <sub>QR source: <a href="https://github.com/ctkqiang/PwnCamera">PwnCamera</a></sub>
</p>

## License

MIT. See [LICENSE](LICENSE).
