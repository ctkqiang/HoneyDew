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
"${CC}" -D_GNU_SOURCE -D_DEFAULT_SOURCE -std=c99 -O2 \
  -I"${ROOT_DIR}" -I"${ROOT_DIR}/include" \
  -DHONEYDEW_VERSION='"2.0.0"' \
  -o "${OUT}/honeydew-arm64-v8a" \
  "${ROOT_DIR}"/main.c \
  "${ROOT_DIR}"/src/service/*.c \
  "${ROOT_DIR}"/src/utilities/*.c \
  -pthread

file "${OUT}/honeydew-arm64-v8a"
echo "Android/Termux artifact: ${OUT}/honeydew-arm64-v8a"
