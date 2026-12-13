#!/usr/bin/env python3
"""Smoke test for the HoneyDew MCP stdio server.

Builds a temporary audit trail, starts honeydew-mcp, and verifies the MCP
handshake, tool discovery, audit summary, MITRE mapping, IP triage, quarantine
plan and prompt/resource endpoints.
"""
import json
import os
import subprocess
import sys
import tempfile

BINARY = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/honeydew-mcp")
IS_WINDOWS = os.name == "nt"


def send(process, message):
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()


def receive(process):
    line = process.stdout.readline()
    if not line:
        raise RuntimeError("MCP server closed stdout")
    return json.loads(line)


def main():
    workdir = tempfile.mkdtemp(prefix="honeydew-mcp-test-")
    audit_dir = os.path.join(workdir, "audit")
    os.makedirs(audit_dir, exist_ok=True)
    records = [
        {"ts": "2026-01-01T00:00:01.000Z", "seq": 1, "event": "scan_probe",
         "severity": "medium", "protocol": "http", "src_ip": "203.0.113.9",
         "src_port": 40001, "session": "s1", "user": "",
         "detail": "GET /.env host=\"honey\" ua=\"scanner\""},
        {"ts": "2026-01-01T00:00:02.000Z", "seq": 2, "event": "auth_failure",
         "severity": "medium", "protocol": "ftp", "src_ip": "203.0.113.9",
         "src_port": 40002, "session": "s2", "user": "root",
         "detail": "password=\"toor\""},
        {"ts": "2026-01-01T00:00:03.000Z", "seq": 3, "event": "command",
         "severity": "high", "protocol": "ssh", "src_ip": "203.0.113.9",
         "src_port": 40003, "session": "s3", "user": "root",
         "detail": "command=\"whoami; uname -a\""},
        {"ts": "2026-01-01T00:00:04.000Z", "seq": 4, "event": "canary",
         "severity": "critical", "protocol": "http", "src_ip": "203.0.113.9",
         "src_port": 40004, "session": "s4", "user": "",
         "detail": "canary token abc triggered"},
    ]
    with open(os.path.join(audit_dir, "audit-20260101.jsonl"), "w",
              encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record) + "\n")

    config = {
        "device": {"name": "mcp-test"},
        "audit": {"enabled": True, "dir": audit_dir},
        "canary": {"http_token": "abc", "dns_zone": "canary.test"},
    }
    config_path = os.path.join(workdir, "honeydew.json")
    with open(config_path, "w", encoding="utf-8") as stream:
        json.dump(config, stream)

    process = subprocess.Popen(
        [BINARY, "--config", config_path],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, bufsize=1,
    )
    checks = []

    try:
        send(process, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {}})
        initialize = receive(process)
        checks.append(("initialize",
                       initialize["result"]["serverInfo"]["name"] ==
                       "honeydew-mcp"))
        checks.append(("protocol version",
                       "protocolVersion" in initialize["result"]))

        send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                       "params": {}})
        tools = receive(process)["result"]["tools"]
        names = {tool["name"] for tool in tools}
        checks.append(("tool count", len(tools) == 10))
        checks.append(("analysis tools",
                       {"analyze_ip", "mitre_map", "quarantine_plan",
                        "audit_summary"} <= names))

        send(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": "audit_summary",
                                  "arguments": {"hours": 0}}})
        summary = receive(process)["result"]["content"][0]["text"]
        checks.append(("audit summary", "Records: 4" in summary))

        send(process, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                       "params": {"name": "mitre_map",
                                  "arguments": {"hours": 0}}})
        mitre = receive(process)["result"]["content"][0]["text"]
        checks.append(("mitre mapping", "T1110" in mitre and "T1059" in mitre))

        send(process, {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                       "params": {"name": "analyze_ip",
                                  "arguments": {"ip": "203.0.113.9", "hours": 0}}})
        analysis = receive(process)["result"]["content"][0]["text"]
        checks.append(("risk analysis", "critical" in analysis and
                       "T1552" in analysis))

        send(process, {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                       "params": {"name": "quarantine_plan",
                                  "arguments": {"ip": "203.0.113.9", "hours": 0}}})
        quarantine = receive(process)["result"]["content"][0]["text"]
        checks.append(("quarantine is read-only",
                       "Read-only recommendation" in quarantine and
                       "nft add rule" in quarantine))

        send(process, {"jsonrpc": "2.0", "id": 7, "method": "resources/list",
                       "params": {}})
        resources = receive(process)["result"]["resources"]
        checks.append(("resources", len(resources) == 3))

        send(process, {"jsonrpc": "2.0", "id": 8, "method": "prompts/get",
                       "params": {"name": "triage-ip",
                                  "arguments": {"ip": "203.0.113.9", "hours": 0}}})
        prompt = receive(process)["result"]["messages"][0]["content"]["text"]
        checks.append(("prompt", "203.0.113.9" in prompt))

        send(process, {"jsonrpc": "2.0", "id": 9, "method": "shutdown",
                       "params": {}})
        receive(process)
    finally:
        try:
            process.stdin.close()
        except Exception:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()

    failures = []
    for name, ok in checks:
        print(("PASS  " if ok else "FAIL  ") + name)
        if not ok:
            failures.append(name)
    print(f"\n{len(checks) - len(failures)}/{len(checks)} MCP checks passed")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
