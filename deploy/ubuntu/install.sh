#!/usr/bin/env bash
# HoneyDew installer for Ubuntu / Debian.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="/etc/honeydew"
DATA_DIR="/var/lib/honeydew"
SERVICE_USER="honeydew"

if [[ "${EUID}" -ne 0 ]]; then
  echo "run as root: sudo $0" >&2
  exit 1
fi

echo "[1/6] installing build dependencies"
apt-get update -qq
apt-get install -y --no-install-recommends build-essential cmake pkg-config libssh-dev ca-certificates

echo "[2/6] building HoneyDew"
cmake -S "${ROOT_DIR}" -B "${ROOT_DIR}/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "${ROOT_DIR}/build" --parallel

echo "[3/6] creating service account"
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin \
    --no-create-home "${SERVICE_USER}"
fi
install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${DATA_DIR}"

echo "[4/6] installing binary and sample configuration"
cmake --install "${ROOT_DIR}/build" --prefix "${PREFIX}"
install -d -m 0750 -o root -g "${SERVICE_USER}" "${CONFIG_DIR}"
if [[ ! -f "${CONFIG_DIR}/honeydew.json" ]]; then
  install -m 0640 -o root -g "${SERVICE_USER}" \
    "${ROOT_DIR}/config/honeydew.json" "${CONFIG_DIR}/honeydew.json"
fi

echo "[5/6] installing systemd unit"
sed "s#/usr/local/bin/honeydew#${PREFIX}/bin/honeydew#" \
  "${ROOT_DIR}/deploy/honeydew.service" > "/etc/systemd/system/honeydew.service"
chmod 0644 "/etc/systemd/system/honeydew.service"
systemctl daemon-reload

echo "[6/6] enabling HoneyDew"
systemctl enable --now honeydew

echo
echo "HoneyDew is running: systemctl status honeydew"
echo "Configuration:       ${CONFIG_DIR}/honeydew.json"
echo "Audit trail:         ${DATA_DIR}/logs/audit/"
echo
echo "The sample uses high development ports. For real deployments, edit the"
echo "service ports in the configuration, then: systemctl restart honeydew"
