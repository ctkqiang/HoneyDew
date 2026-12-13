#!/usr/bin/env bash
# HoneyDew installer for macOS (Homebrew).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${PREFIX}/etc/honeydew"
DATA_DIR="${PREFIX}/var/honeydew"
LOG_DIR="${PREFIX}/var/log"
PLIST_NAME="xin.ctkqiang.honeydew.plist"

if [[ "${EUID}" -ne 0 ]]; then
  echo "run as root: sudo $0" >&2
  exit 1
fi

echo "[1/3] checking build output"
if [[ ! -x "${ROOT_DIR}/build/honeydew" ]]; then
  echo "build/honeydew not found. Run 'make build' as your user first." >&2
  exit 1
fi

echo "[2/3] installing binary and configuration"
install -d -m 0755 "${PREFIX}/bin"
install -m 0755 "${ROOT_DIR}/build/honeydew" "${PREFIX}/bin/honeydew"
install -d -m 0750 "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"
if [[ ! -f "${CONFIG_DIR}/honeydew.json" ]]; then
  install -m 0640 "${ROOT_DIR}/config/honeydew.json" \
    "${CONFIG_DIR}/honeydew.json"
fi

echo "[3/3] installing launchd daemon"
sed -e "s#/usr/local/bin/honeydew#${PREFIX}/bin/honeydew#" \
    -e "s#/usr/local/etc/honeydew/honeydew.json#${CONFIG_DIR}/honeydew.json#" \
    -e "s#/usr/local/var/honeydew#${DATA_DIR}#" \
    -e "s#/usr/local/var/log#${LOG_DIR}#g" \
    "${ROOT_DIR}/deploy/xin.ctkqiang.honeydew.plist" \
    > "/Library/LaunchDaemons/${PLIST_NAME}"
chmod 0644 "/Library/LaunchDaemons/${PLIST_NAME}"

launchctl bootout system "/Library/LaunchDaemons/${PLIST_NAME}" 2>/dev/null || true
launchctl bootstrap system "/Library/LaunchDaemons/${PLIST_NAME}"

echo "HoneyDew loaded"
echo "Configuration: ${CONFIG_DIR}/honeydew.json"
echo "Logs:          ${LOG_DIR}/honeydew.err.log"
echo "Audit trail:   ${DATA_DIR}/logs/audit/"
