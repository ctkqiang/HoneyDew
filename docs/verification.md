# Verification

The commands below were run in the development environment on 2026-12-13.
They exercise the real binary over real sockets; no mocks are used.

## macOS (Apple Silicon)

```bash
make build
make verify
# equivalent: python3 tests/smoke.py build/honeydew
```

```text
53/53 checks passed
```

The same suite was also run against a UBSan build:

```bash
cmake -B build-ubsan -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=undefined -fno-sanitize-recover=all" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=undefined"
cmake --build build-ubsan --parallel
UBSAN_OPTIONS=print_stacktrace=1 python3 tests/smoke.py build-ubsan/honeydew
```

```text
53/53 checks passed
```

## Ubuntu 24.04 (aarch64)

```bash
docker run --rm -v "$PWD":/src -w /src ubuntu:24.04 bash -lc '
  apt-get update -qq &&
  apt-get install -y -qq build-essential cmake pkg-config libssh-dev python3 &&
  cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=Release &&
  cmake --build build-linux --parallel &&
  python3 tests/smoke.py build-linux/honeydew'
```

```text
53/53 checks passed
```

The Ubuntu build is warning-free with `-Werror` on GCC 13.

## Windows cross-build

```bash
cmake -B build-win -DCMAKE_SYSTEM_NAME=Windows \
  -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc \
  -DHONEYDEW_ENABLE_SSH=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel
file build-win/honeydew.exe
```

```text
build-win/honeydew.exe: PE32+ executable (console) x86-64, for MS Windows
```

The Windows job in CI builds a static portable executable with MSYS2 (SSH is
banner-only in the release build) and validates `--version` and
`--check-config`; Ubuntu and macOS run the full smoke suite.

## Termux / Android arm64

```bash
./scripts/build-android.sh
file build/android/honeydew-arm64-v8a
```

```text
build/android/honeydew-arm64-v8a: ELF 64-bit LSB pie executable, ARM aarch64,
version 1 (SYSV), dynamically linked, interpreter /system/bin/linker64
```

## Attack emulator

```bash
./build/honeydew --config config/honeydew.json &
make attack
```

```text
summary: 29 probes reached, 0 failed, 1 skipped
```

The emulator exercises all TCP/UDP listeners, sends fake credentials, and
triggers the HTTP and DNS canary probes. It does not write to the target or
execute commands.

## MCP server

```bash
make mcp-test
```

```text
10/10 MCP checks passed
```

The test exercises `initialize`, `tools/list`, `audit_summary`, `mitre_map`,
`analyze_ip`, `quarantine_plan`, resources and prompts against a temporary
audit trail.

## Kubernetes manifests

```bash
kubectl kustomize deploy/k8s >/tmp/honeydew-k8s.yaml
python3 -c "import yaml; print([d['kind'] for d in yaml.safe_load_all(open('/tmp/honeydew-k8s.yaml'))])"
```

```text
['Namespace', 'ServiceAccount', 'ConfigMap', 'PodDisruptionBudget', 'DaemonSet']
```

## Docker image

```bash
docker build -t honeydew:final .
docker run --rm honeydew:final --check-config
docker run --rm honeydew:final --version
```

```text
configuration ok: 24 listener(s) enabled
HoneyDew 2.0.0
platform: linux ssh=libssh
```

## OpenCanary import

```bash
./build/honeydew --config tests/opencanary.json --check-config
./build/honeydew --config tests/opencanary.json --print-config
```

```text
configuration ok: 8 listener(s) enabled
```

`--print-config` shows only the services enabled in the OpenCanary document;
`https`, `rdp` and other unimplemented keys are reported at startup when
enabled.
