#!/data/data/com.termux/files/usr/bin/bash
# Install a prebuilt HoneyDew Termux release package.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
CONFIG_DIR="${PREFIX}/etc/honeydew"
DATA_DIR="${HOME}/.honeydew"

echo "[1/3] installing binaries"
install -d -m 0755 "${PREFIX}/bin" "${CONFIG_DIR}" "${DATA_DIR}/logs"
for binary in honeydew honeydew-mcp attack-emulator; do
  if [[ -f "${ROOT_DIR}/bin/${binary}" ]]; then
    install -m 0755 "${ROOT_DIR}/bin/${binary}" "${PREFIX}/bin/${binary}"
  fi
done

echo "[2/3] installing configuration"
if [[ ! -f "${CONFIG_DIR}/honeydew.json" ]]; then
  install -m 0600 "${ROOT_DIR}/etc/honeydew/honeydew.json" \
    "${CONFIG_DIR}/honeydew.json"
else
  echo "keeping existing ${CONFIG_DIR}/honeydew.json"
fi

echo "[3/3] installing start/stop helpers"
cat > "${PREFIX}/bin/honeydew-start" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
CONFIG="${HONEYDEW_CONFIG:-$PREFIX/etc/honeydew/honeydew.json}"
LOG="${HOME}/.honeydew/logs/honeydew.log"
mkdir -p "$(dirname "$LOG")"
cd "${HOME}/.honeydew"
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true
nohup "$PREFIX/bin/honeydew" --config "$CONFIG" >>"$LOG" 2>&1 &
echo "HoneyDew started (pid $!), log: $LOG"
EOF
cat > "${PREFIX}/bin/honeydew-stop" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
pkill -TERM -f "$PREFIX/bin/honeydew" 2>/dev/null || true
command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock || true
echo "HoneyDew stopped"
EOF
chmod 0755 "${PREFIX}/bin/honeydew-start" "${PREFIX}/bin/honeydew-stop"

"${PREFIX}/bin/honeydew" --version
"${PREFIX}/bin/honeydew" --config "${CONFIG_DIR}/honeydew.json" --check-config
echo
echo "Start:  honeydew-start"
echo "Stop:   honeydew-stop"
echo "Config: ${CONFIG_DIR}/honeydew.json"
echo "Audit:  ${DATA_DIR}/logs/audit"
