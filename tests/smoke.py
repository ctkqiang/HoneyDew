#!/usr/bin/env python3
"""HoneyDew integration smoke test.

Starts a real instance on ephemeral ports, exercises every listener, verifies
the JSONL audit trail, webhook and syslog alerting, OpenCanary configuration
import, and graceful shutdown. Standard library only.
"""
import io
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import tarfile
import time
import zipfile
import http.server
import socketserver

BINARY = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/honeydew")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IS_WINDOWS = os.name == "nt"

SERVICES = [
    ("http", "tcp"), ("ssh", "tcp"), ("ftp", "tcp"), ("telnet", "tcp"),
    ("smtp", "tcp"), ("pop3", "tcp"), ("imap", "tcp"), ("dns", "udp"),
    ("dns-tcp", "tcp"), ("mysql", "tcp"), ("postgresql", "tcp"),
    ("redis", "tcp"), ("questdb", "tcp"), ("vnc", "tcp"), ("socks5", "tcp"),
    ("mqtt", "tcp"), ("mssql", "tcp"), ("smb", "tcp"),
    ("memcached", "tcp"), ("sip", "udp"), ("snmp", "udp"), ("ntp", "udp"),
    ("tftp", "udp"), ("elasticsearch", "tcp"),
]

results = []
failures = []


def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))
    if condition:
        print(f"PASS  {name}")
    else:
        print(f"FAIL  {name}  {detail}")
        failures.append((name, detail))


def free_port(udp=False):
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    for _ in range(200):
        sock = socket.socket(socket.AF_INET, kind)
        try:
            if udp:
                sock.bind(("127.0.0.1", 0))
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]
        finally:
            sock.close()
    raise RuntimeError("no free port")


def recv_until(sock, marker, timeout=3):
    sock.settimeout(timeout)
    data = b""
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def connect(port, timeout=2):
    return socket.create_connection(("127.0.0.1", port), timeout)


class Recorder(http.server.BaseHTTPRequestHandler):
    events = []
    lock = threading.Lock()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        with self.lock:
            self.events.append(body)
        self.send_response(200)
        self.end_headers()
        try:
            self.wfile.write(b"ok")
        except BrokenPipeError:
            pass

    def log_message(self, *args):
        pass


def send_udp(port, payload, timeout=2, attempts=3):
    last_error = None
    for _ in range(attempts):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(payload, ("127.0.0.1", port))
            return sock.recvfrom(65535)[0]
        except socket.timeout as error:
            last_error = error
        finally:
            sock.close()
        time.sleep(0.1)
    raise last_error


def audit_records(directory):
    records = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".jsonl"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as stream:
            for line in stream:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    return records


def build_config(workdir, ports, audit_dir, webhook_url, syslog_port, token):
    services = {}
    for name, _transport in SERVICES:
        services[name] = {"enabled": True, "port": ports[name]}
    config = {
        "device": {"name": "smoke-test"},
        "profile": "dev",
        "bind": "127.0.0.1",
        "max_connections": 64,
        "max_connections_per_ip": 16,
        "idle_timeout": 10,
        "ssh_host_key": os.path.join(workdir, "keys", "ssh_host_rsa_key"),
        "log": {"level": "debug", "json": False, "console": True,
                "color": "off", "file": os.path.join(workdir, "honeydew.log")},
        "audit": {"enabled": True, "dir": audit_dir,
                  "capture_credentials": True},
        "alerts": {
            "webhook": {"url": webhook_url, "token": "smoke-token",
                        "min_severity": "medium"},
            "syslog": {"host": "127.0.0.1", "port": syslog_port,
                       "min_severity": "high"},
        },
        "canary": {"http_token": token, "http_path": "/canary",
                    "dns_zone": "canary.test"},
        "allowlist": [],
        "services": services,
    }
    path = os.path.join(workdir, "honeydew.json")
    with open(path, "w", encoding="utf-8") as stream:
        json.dump(config, stream, indent=2)
    return path


def http_request(port, method, path, body=None, headers=None):
    connection = connect(port)
    request = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
    for key, value in (headers or {}).items():
        request += f"{key}: {value}\r\n"
    if body is not None:
        request += f"Content-Length: {len(body)}\r\n"
    request += "Connection: close\r\n\r\n"
    connection.sendall(request.encode() + (body or b""))
    connection.settimeout(5)
    data = b""
    expected = None
    while True:
        try:
            chunk = connection.recv(65535)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        header_end = data.find(b"\r\n\r\n")
        if header_end >= 0 and expected is None:
            for line in data[:header_end].split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    try:
                        expected = int(line.split(b":", 1)[1].strip())
                    except ValueError:
                        expected = None
                    break
        if expected is not None and len(data) >= header_end + 4 + expected:
            break
    connection.close()
    return data


def main():
    process = None
    alert_process = None
    workdir = tempfile.mkdtemp(prefix="honeydew-smoke-")
    audit_dir = os.path.join(workdir, "audit")
    ports = {}
    used = set()
    try:
        for name, transport in SERVICES:
            port = free_port(udp=(transport == "udp"))
            while port in used:
                port = free_port(udp=(transport == "udp"))
            used.add(port)
            ports[name] = port

        recorder = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Recorder)
        recorder.daemon_threads = True
        webhook_thread = threading.Thread(target=recorder.serve_forever,
                                          daemon=True)
        webhook_thread.start()
        webhook_url = f"http://127.0.0.1:{recorder.server_address[1]}/hook"

        syslog_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        syslog_socket.bind(("127.0.0.1", 0))
        syslog_socket.settimeout(3)
        syslog_port = syslog_socket.getsockname()[1]

        token = "smoke-canary-token-0123456789abcdef"
        config_path = build_config(workdir, ports, audit_dir, webhook_url,
                                   syslog_port, token)

        environment = dict(os.environ)
        environment["HONEYDEW_CONFIG"] = config_path
        creation_flags = 0
        if IS_WINDOWS:
            creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP
        process = subprocess.Popen(
            [BINARY, "--config", config_path, "--no-color"],
            cwd=workdir, env=environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, creationflags=creation_flags,
        )

        deadline = time.time() + 15
        ready = False
        while time.time() < deadline:
            if process.poll() is not None:
                break
            try:
                probe = connect(ports["http"], 0.3)
                probe.close()
                ready = True
                break
            except OSError:
                time.sleep(0.1)
        check("listener startup", ready,
              "process exited: " + process.stderr.read().decode(errors="replace")
              if process.poll() is not None else "timeout")

        if not ready:
            process.kill()
            return 1

        # CLI surfaces
        version = subprocess.run([BINARY, "--version"], capture_output=True,
                                 text=True, timeout=10)
        check("--version", version.returncode == 0 and "HoneyDew" in version.stdout)
        check_config = subprocess.run(
            [BINARY, "--config", config_path, "--check-config"],
            capture_output=True, text=True, timeout=10)
        check("--check-config", check_config.returncode == 0,
              check_config.stderr)
        printed = subprocess.run(
            [BINARY, "--config", config_path, "--print-config"],
            capture_output=True, text=True, timeout=10)
        check("--print-config", printed.returncode == 0 and "services" in printed.stdout)

        opencanary = subprocess.run(
            [BINARY, "--config", os.path.join(ROOT, "tests", "opencanary.json"),
             "--check-config"],
            capture_output=True, text=True, timeout=10)
        check("OpenCanary config import", opencanary.returncode == 0,
              opencanary.stderr)

        # HTTP
        response = http_request(ports["http"], "GET", "/")
        check("http root page", b"200 OK" in response and b"Admin Dashboard" in response)
        response = http_request(ports["http"], "GET", "/.env")
        check("http .env decoy", b"200 OK" in response and b"DB_PASSWORD" in response)
        response = http_request(ports["http"], "GET", "/.git/config")
        check("http .git decoy", b"200 OK" in response and token.encode() in response)
        response = http_request(ports["http"], "GET", "/backup.zip")
        zip_body = response.split(b"\r\n\r\n", 1)[1]
        try:
            names = zipfile.ZipFile(io.BytesIO(zip_body)).namelist()
        except zipfile.BadZipFile:
            names = []
        check("http backup zip", b"200 OK" in response and names == ["backup/README.txt"],
              repr(names))
        response = http_request(ports["http"], "GET", "/backup.tar")
        tar_body = response.split(b"\r\n\r\n", 1)[1]
        try:
            tar_names = tarfile.open(fileobj=io.BytesIO(tar_body)).getnames()
        except tarfile.TarError:
            tar_names = []
        check("http backup tar", b"200 OK" in response and tar_names == ["backup/README.txt"],
              repr(tar_names))
        response = http_request(ports["http"], "GET", "/mcp.json")
        check("ArtexPot-style mcp lure", b"mcpServers" in response and token.encode() in response)
        response = http_request(ports["http"], "GET", "/does-not-exist")
        check("http 404", b"404 Not Found" in response)
        response = http_request(ports["http"], "TRACE", "/")
        check("http TRACE rejected", b"405" in response)
        response = http_request(
            ports["http"], "POST", "/login",
            body=b"username=root&password=toor",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        check("http login captured", b"302" in response)
        response = http_request(ports["http"], "GET", f"/canary/{token}")
        check("http canary", b"image/gif" in response)

        # Elasticsearch persona
        response = http_request(ports["elasticsearch"], "GET", "/")
        check("elasticsearch persona", b"prod-logs" in response)

        # SSH banner
        try:
            ssh = connect(ports["ssh"])
            banner = ssh.recv(128)
            ssh.close()
            check("ssh banner", banner.startswith(b"SSH-2.0-"))
        except OSError as error:
            check("ssh banner", False, str(error))

        # FTP
        ftp = connect(ports["ftp"])
        check("ftp banner", b"220" in ftp.recv(256))
        ftp.sendall(b"USER admin\r\n")
        ftp.recv(256)
        ftp.sendall(b"PASS one\r\n")
        ftp.recv(256)
        ftp.sendall(b"USER admin\r\n")
        ftp.recv(256)
        ftp.sendall(b"PASS two\r\n")
        login = recv_until(ftp, b"230")
        ftp.sendall(b"PASV\r\n")
        pasv = recv_until(ftp, b"\r\n")
        parts = pasv.split(b"(")[1].split(b")")[0].split(b",")
        data_port = int(parts[4]) * 256 + int(parts[5])
        data_socket = connect(data_port)
        ftp.sendall(b"LIST\r\n")
        listing = recv_until(ftp, b"226")
        data_listing = b""
        data_socket.settimeout(3)
        while True:
            chunk = data_socket.recv(4096)
            if not chunk:
                break
            data_listing += chunk
        data_socket.close()
        ftp.sendall(b"QUIT\r\n")
        ftp.close()
        check("ftp login and listing",
              b"230" in login and b"backup.sql" in data_listing,
              repr(data_listing[:80]))

        # Telnet
        telnet = connect(ports["telnet"])
        banner = recv_until(telnet, b"login:")
        telnet.sendall(b"admin\r\n")
        recv_until(telnet, b"Password:")
        telnet.sendall(b"password\r\n")
        time.sleep(0.2)
        telnet.sendall(b"id\r\n")
        telnet.settimeout(3)
        output = b""
        deadline = time.time() + 3
        while time.time() < deadline and b"uid=0" not in output:
            try:
                chunk = telnet.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            output += chunk
        telnet.close()
        check("telnet login", b"login:" in banner and b"uid=0" in output,
              repr(output[-120:]))

        # SMTP
        smtp = connect(ports["smtp"])
        check("smtp banner", b"220" in smtp.recv(256))
        smtp.sendall(b"EHLO smoke\r\n")
        recv_until(smtp, b"250 OK")
        smtp.sendall(b"AUTH LOGIN\r\n")
        recv_until(smtp, b"334")
        smtp.sendall(b"YWRtaW4=\r\n")
        recv_until(smtp, b"334")
        smtp.sendall(b"c2VjcmV0\r\n")
        auth = recv_until(smtp, b"535")
        smtp.sendall(b"QUIT\r\n")
        smtp.close()
        check("smtp auth capture", b"535" in auth)

        # POP3
        pop3 = connect(ports["pop3"])
        check("pop3 banner", b"+OK" in pop3.recv(256))
        pop3.sendall(b"USER admin\r\nPASS secret\r\nQUIT\r\n")
        pop3.settimeout(3)
        pop3_data = b""
        while True:
            try:
                chunk = pop3.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            pop3_data += chunk
        pop3.close()
        check("pop3 auth capture", b"-ERR Authentication failed" in pop3_data,
              repr(pop3_data))

        # IMAP
        imap = connect(ports["imap"])
        imap_banner = imap.recv(256)
        imap.sendall(b"a1 LOGIN admin secret\r\na2 LOGOUT\r\n")
        imap_data = imap.recv(4096)
        imap.close()
        check("imap login", b"* OK" in imap_banner and b"AUTHENTICATIONFAILED" in imap_data)

        # MySQL
        mysql = connect(ports["mysql"])
        mysql.settimeout(3)
        greeting = b""
        while len(greeting) < 4:
            greeting += mysql.recv(256)
        capabilities = 0x0008F7DF
        response = struct.pack("<IIB", capabilities, 16777216, 33)
        response += b"\x00" * 23
        response += b"root\x00"
        response += b"\x14" + b"\x00" * 20
        response += b"mysql_native_password\x00"
        mysql.sendall(len(response).to_bytes(3, "little") + b"\x01" + response)
        mysql_error = b""
        while True:
            try:
                chunk = mysql.recv(512)
            except socket.timeout:
                break
            if not chunk:
                break
            mysql_error += chunk
        mysql.close()
        check("mysql handshake", greeting[4:5] == b"\x0a" and b"\xff" in mysql_error,
              repr((greeting[:16], mysql_error[:32])))

        # PostgreSQL (raw startup packet)
        try:
            postgres = connect(ports["postgresql"])
            ssl_request = struct.pack("!II", 8, 80877103)
            postgres.sendall(ssl_request)
            ssl_response = postgres.recv(1)
            postgres.close()
            check("postgres ssl negotiation", ssl_response in (b"N", b"S"),
                  repr(ssl_response))
        except OSError as error:
            check("postgres ssl negotiation", False, str(error))

        # Redis
        redis = connect(ports["redis"])
        redis.sendall(b"*1\r\n$4\r\nPING\r\n")
        pong = recv_until(redis, b"PONG")
        redis.sendall(b"*1\r\n$4\r\nINFO\r\n")
        info = redis.recv(4096)
        redis.close()
        check("redis", b"PONG" in pong and b"redis_version" in info)

        # QuestDB
        try:
            questdb = connect(ports["questdb"])
            questdb.sendall(struct.pack("!II", 8, 80877103))
            qssl = questdb.recv(1)
            questdb.close()
            check("questdb ssl negotiation", qssl in (b"N", b"S"), repr(qssl))
        except OSError as error:
            check("questdb ssl negotiation", False, str(error))

        # VNC
        vnc = connect(ports["vnc"])
        vnc_banner = vnc.recv(12)
        vnc.sendall(b"RFB 003.008\n")
        vnc_types = vnc.recv(2)
        vnc.close()
        check("vnc handshake", vnc_banner.startswith(b"RFB 003.008") and vnc_types[:1] == b"\x01")

        # SOCKS5
        socks = connect(ports["socks5"])
        socks.sendall(b"\x05\x01\x00")
        socks_greeting = socks.recv(2)
        socks.sendall(b"\x05\x01\x00\x01\x0a\x00\x02\x0f\x00\x50")
        socks_reply = socks.recv(10)
        socks.close()
        check("socks5", socks_greeting == b"\x05\x00" and socks_reply[:2] == b"\x05\x02")

        # MQTT
        mqtt = connect(ports["mqtt"])
        client_id = b"smoke"
        body = b"\x00\x04MQTT\x04\xc2\x00\x3c"
        body += len(client_id).to_bytes(2, "big") + client_id
        body += b"\x00\x05admin\x00\x06secret"
        mqtt.sendall(b"\x10" + bytes([len(body)]) + body)
        connack = mqtt.recv(4)
        mqtt.sendall(b"\xc0\x00")
        ping = mqtt.recv(2)
        mqtt.close()
        check("mqtt", connack[:2] == b"\x20\x02" and ping == b"\xd0\x00")

        # MSSQL
        mssql = connect(ports["mssql"])
        payload = (b"\x00\x00\x1a\x00\x06\x01\x00\x1b\x00\x01"
                   b"\x02\x00\x1c\x00\x01\x03\x00\x1d\x00\x04"
                   b"\x04\x00\x21\x00\x01\xff\x00\x00\x00\x00\x00\x00"
                   b"\x0f\x00\x07\xd0\x00\x00\x00")
        packet = bytes([0x12, 1]) + struct.pack(">H", 8 + len(payload))
        packet += b"\x00\x00\x01\x00" + payload
        mssql.sendall(packet)
        header = mssql.recv(8)
        if len(header) == 8:
            mssql.recv(struct.unpack(">H", header[2:4])[0] - 8)
        mssql.close()
        check("mssql prelogin", header[:1] == b"\x04")

        # SMB2
        smb = connect(ports["smb"])
        smb_body = struct.pack("<HHH", 36, 2, 0) + struct.pack("<I", 0)
        smb_body += b"\x00" * 16 + struct.pack("<I", 0)
        smb_body += struct.pack("<H", 0x0202) + struct.pack("<H", 0x0210)
        smb_header = (b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 1)
                      + struct.pack("<I", 0) + struct.pack("<H", 0)
                      + struct.pack("<H", 1) + struct.pack("<I", 0)
                      + struct.pack("<I", 0) + b"\x00" * 16 + b"\x00" * 8)
        smb_message = smb_header + smb_body
        smb.sendall(b"\x00" + len(smb_message).to_bytes(3, "big") + smb_message)
        smb_reply = smb.recv(1024)
        smb.close()
        check("smb2 negotiate", smb_reply[4:8] == b"\xfeSMB")

        # memcached
        memcached = connect(ports["memcached"])
        memcached.sendall(b"version\r\n")
        mem_version = memcached.recv(256)
        memcached.sendall(b"get session:1\r\n")
        mem_get = memcached.recv(512)
        memcached.close()
        check("memcached", b"VERSION" in mem_version and b"VALUE session:1" in mem_get)

        # DNS
        label = token + ".canary.test"
        query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        for part in label.split("."):
            query += bytes([len(part)]) + part.encode()
        query += b"\x00" + struct.pack(">HH", 1, 1)
        dns_reply = send_udp(ports["dns"], query)
        check("dns canary",
              dns_reply[:2] == b"\x12\x34" and len(dns_reply) > 12,
              repr(dns_reply[:24]))

        dns_tcp = connect(ports["dns-tcp"])
        dns_tcp.sendall(struct.pack(">H", len(query)) + query)
        dns_tcp_reply = dns_tcp.recv(512)
        dns_tcp.close()
        check("dns over tcp", dns_tcp_reply[2:4] == b"\x12\x34")

        # SIP
        sip = (b"OPTIONS sip:100@127.0.0.1 SIP/2.0\r\n"
               b"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\r\n"
               b"From: <sip:scanner@localhost>;tag=1\r\n"
               b"To: <sip:100@127.0.0.1>\r\nCall-ID: smoke\r\n"
               b"CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
        sip_reply = send_udp(ports["sip"], sip)
        check("sip options", sip_reply.startswith(b"SIP/2.0 200"))

        # SNMP (BER GetRequest for 1.3.6.1.2.1.1.1.0)
        oid = bytes([0x06, 0x09, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01,
                     0x00])
        varbind = bytes([0x30, len(oid) + 2]) + oid + b"\x05\x00"
        pdu = bytes([0xa0, len(varbind) + 6, 0x02, 0x01, 0x01, 0x02, 0x01,
                     0x00, 0x02, 0x01, 0x00]) + varbind
        community = b"public"
        body = bytes([0x02, 0x01, 0x01, 0x04, len(community)]) + community + pdu
        snmp_query = bytes([0x30, len(body)]) + body
        snmp_reply = send_udp(ports["snmp"], snmp_query)
        check("snmp get", snmp_reply[:2] == b"\x30\x00" or snmp_reply[:1] == b"\x30")

        # NTP
        ntp_reply = send_udp(ports["ntp"], b"\x1b" + b"\x00" * 47)
        check("ntp", len(ntp_reply) >= 48 and (ntp_reply[0] & 0x07) == 4)

        # TFTP
        tftp_reply = send_udp(ports["tftp"],
                              b"\x00\x01backup.cfg\x00octet\x00")
        check("tftp", tftp_reply[:4] == b"\x00\x05\x00\x02")

        # Alert channels
        time.sleep(1.5)
        try:
            syslog_data = syslog_socket.recvfrom(8192)[0]
        except socket.timeout:
            syslog_data = b""
        check("syslog alert", b"event=" in syslog_data, repr(syslog_data[:80]))

        deadline = time.time() + 8
        while time.time() < deadline and not Recorder.events:
            time.sleep(0.2)
        check("webhook alert", bool(Recorder.events), "no webhook received")
        if Recorder.events:
            payload = json.loads(Recorder.events[0])
            check("webhook schema", "event" in payload and "src_ip" in payload,
                  repr(payload))

        # Audit trail
        time.sleep(1.5)
        records = audit_records(audit_dir)
        events = {record["event"] for record in records}
        protocols = {record["protocol"] for record in records}
        check("audit records written", len(records) > 20, str(len(records)))
        check("audit canary event", "canary" in events)
        check("audit file access event", "file_access" in events)
        check("audit auth failure event", "auth_failure" in events)
        check("audit protocol coverage",
              {"http", "ftp", "telnet", "smtp", "pop3", "imap", "mysql",
               "redis", "dns", "socks5", "mqtt", "mssql", "smb", "vnc",
               "memcached", "sip", "snmp", "ntp", "tftp"} <= protocols,
              ",".join(sorted(protocols)))
        http_auth = [r for r in records if r["event"] == "auth_failure"
                     and r["protocol"] == "http"]
        check("audit http credentials", bool(http_auth) and http_auth[0]["user"] == "root",
              repr(http_auth[:1]))

        # Graceful shutdown
        if IS_WINDOWS:
            try:
                process.send_signal(signal.CTRL_BREAK_EVENT)
            except (AttributeError, ValueError, OSError):
                pass
        else:
            process.send_signal(signal.SIGTERM)
        try:
            exit_code = process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            if IS_WINDOWS:
                process.terminate()
                try:
                    exit_code = process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    exit_code = -1
            else:
                process.kill()
                exit_code = -1
        if IS_WINDOWS:
            check("process shutdown", exit_code in (0, 1), str(exit_code))
        else:
            check("graceful shutdown", exit_code == 0, str(exit_code))

        stdout, stderr = process.communicate(timeout=5)
        if exit_code != 0:
            print("--- stderr ---")
            print(stderr.decode(errors="replace")[-4000:])

        # Alerting must not depend on the audit file being enabled.
        audit_off_dir = os.path.join(workdir, "audit-off")
        alert_port = free_port()
        alert_config = {
            "device": {"name": "smoke-alert"},
            "profile": "opencanary",
            "bind": "127.0.0.1",
            "audit": {"enabled": False, "dir": audit_off_dir,
                      "capture_credentials": True},
            "alerts": {"webhook": {"url": webhook_url, "min_severity": "low"}},
            "canary": {"http_token": token},
            "services": {"http": {"enabled": True, "port": alert_port}},
        }
        alert_config_path = os.path.join(workdir, "alert.json")
        with open(alert_config_path, "w", encoding="utf-8") as stream:
            json.dump(alert_config, stream)
        before = len(Recorder.events)
        alert_process = subprocess.Popen(
            [BINARY, "--config", alert_config_path, "--no-color"],
            cwd=workdir, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        alert_ready = False
        for _ in range(100):
            try:
                probe = connect(alert_port, 0.2)
                probe.close()
                alert_ready = True
                break
            except OSError:
                time.sleep(0.1)
        if alert_ready:
            http_request(alert_port, "GET", "/.env")
        deadline = time.time() + 6
        while time.time() < deadline and len(Recorder.events) <= before:
            time.sleep(0.2)
        check("webhook without audit file",
              alert_ready and len(Recorder.events) > before,
              "no webhook received")
        check("audit file disabled",
              not any(name.endswith(".jsonl")
                      for name in os.listdir(audit_off_dir))
              if os.path.isdir(audit_off_dir) else True)
        if IS_WINDOWS:
            alert_process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            alert_process.send_signal(signal.SIGTERM)
        try:
            alert_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            alert_process.kill()

        recorder.shutdown()
        recorder.server_close()
        syslog_socket.close()
    finally:
        for child in (process, alert_process):
            if child is not None and child.poll() is None:
                child.kill()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        shutil.rmtree(workdir, ignore_errors=True)

    print()
    passed = sum(1 for _, ok, _ in results if ok)
    print(f"{passed}/{len(results)} checks passed")
    if failures:
        print("failures:")
        for name, detail in failures:
            print(f"  - {name}: {detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
