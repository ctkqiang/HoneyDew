#!/data/data/com.termux/files/usr/bin/bash
# HoneyDew installer for Termux (Android).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
CONFIG_DIR="${PREFIX}/etc/honeydew"
DATA_DIR="${HOME}/.honeydew"
LOG_DIR="${DATA_DIR}/logs"

echo "[1/5] installing packages"
pkg update -y
pkg install -y clang make cmake pkg-config libssh

echo "[2/5] building HoneyDew"
cmake -S "${ROOT_DIR}" -B "${ROOT_DIR}/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=clang
cmake --build "${ROOT_DIR}/build" --parallel

echo "[3/5] installing binary"
install -d -m 0755 "${PREFIX}/bin" "${CONFIG_DIR}" "${LOG_DIR}"
install -m 0755 "${ROOT_DIR}/build/honeydew" "${PREFIX}/bin/honeydew"
if [[ ! -f "${CONFIG_DIR}/honeydew.json" ]]; then
  install -m 0600 "${ROOT_DIR}/config/honeydew.json" \
    "${CONFIG_DIR}/honeydew.json"
fi

echo "[4/5] installing helper commands"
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

echo "[5/5] verifying"
"${PREFIX}/bin/honeydew" --version
"${PREFIX}/bin/honeydew" --config "${CONFIG_DIR}/honeydew.json" --check-config

echo
echo "Start:  honeydew-start"
echo "Stop:   honeydew-stop"
echo "Config: ${CONFIG_DIR}/honeydew.json"
echo "Logs:   ${LOG_DIR}/honeydew.log"
echo
echo "Termux cannot bind ports below 1024. Keep the development ports in the"
echo "sample configuration, or use a root/port-redirect setup on the device."
