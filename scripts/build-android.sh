#!/usr/bin/env bash
# Cross-compile HoneyDew for Android/Termux (arm64) with the Android NDK.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API="${ANDROID_API:-24}"
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_ROOT:-}}}"

if [[ -z "${NDK}" ]]; then
  for candidate in "$HOME/Library/Android/sdk/ndk"/* "$HOME/Android/Sdk/ndk"/*; do
    if [[ -d "${candidate}" ]]; then
      NDK="${candidate}"
    fi
  done
fi
if [[ -z "${NDK}" || ! -d "${NDK}" ]]; then
  echo "Android NDK not found. Set ANDROID_NDK_HOME." >&2
  exit 1
fi

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) HOST="darwin-x86_64" ;;
  Darwin-x86_64) HOST="darwin-x86_64" ;;
  Linux-x86_64) HOST="linux-x86_64" ;;
  *) echo "unsupported build host" >&2; exit 1 ;;
esac

CC="${NDK}/toolchains/llvm/prebuilt/${HOST}/bin/aarch64-linux-android${API}-clang"
if [[ ! -x "${CC}" ]]; then
  echo "NDK compiler not found: ${CC}" >&2
  exit 1
fi

OUT="${ROOT_DIR}/build/android"
mkdir -p "${OUT}"
COMMON_FLAGS=(-D_GNU_SOURCE -D_DEFAULT_SOURCE -std=c99 -O2
  -I"${ROOT_DIR}" -I"${ROOT_DIR}/include")

"${CC}" "${COMMON_FLAGS[@]}" \
  -DHONEYDEW_VERSION='"2.0.0"' \
  -o "${OUT}/honeydew" \
  "${ROOT_DIR}"/main.c \
  "${ROOT_DIR}"/src/service/*.c \
  "${ROOT_DIR}"/src/utilities/*.c \
  -pthread

"${CC}" "${COMMON_FLAGS[@]}" \
  -o "${OUT}/honeydew-mcp" \
  "${ROOT_DIR}"/tools/mcp_server.c \
  "${ROOT_DIR}"/src/utilities/platform.c \
  "${ROOT_DIR}"/src/utilities/json.c \
  -pthread

"${CC}" "${COMMON_FLAGS[@]}" \
  -o "${OUT}/attack-emulator" \
  "${ROOT_DIR}"/tools/attack.c \
  "${ROOT_DIR}"/src/utilities/platform.c \
  "${ROOT_DIR}"/src/utilities/json.c \
  -pthread

chmod 0755 "${OUT}/honeydew" "${OUT}/honeydew-mcp" "${OUT}/attack-emulator"
# Keep the historical artifact name used by older docs.
cp "${OUT}/honeydew" "${OUT}/honeydew-arm64-v8a"

file "${OUT}/honeydew" "${OUT}/honeydew-mcp" "${OUT}/attack-emulator"
echo "Android/Termux artifacts: ${OUT}/{honeydew,honeydew-mcp,attack-emulator}"
