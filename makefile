# HoneyDew development and operations entry point.
#
# Every target is a thin wrapper around CMake, the installer scripts, or the
# integration test. Run `make help` for the list.

BUILD_DIR        ?= build
BUILD_DIR_UBSAN  ?= build-ubsan
BUILD_DIR_LINUX  ?= build-linux
BUILD_DIR_WIN    ?= build-win
BUILD_TYPE       ?= Release
CONFIG           ?= config/honeydew.json
CONFIG_PROD      ?= config/honeydew.production.json
CMAKE            ?= cmake
PYTHON           ?= python3
DOCKER           ?= docker
COMPOSE          ?= docker compose
CROSS_CC         ?= x86_64-w64-mingw32-gcc
EXEEXT           := $(if $(filter Windows_NT,$(OS)),.exe,)
BINARY            = $(BUILD_DIR)/honeydew$(EXEEXT)
ATTACK_BIN        := $(BUILD_DIR)/attack-emulator$(EXEEXT)
MCP_BIN           := $(BUILD_DIR)/honeydew-mcp$(EXEEXT)
ATTACK_ARGS       ?=
OPENCANARY_CONFIG = tests/opencanary.json

.PHONY: all help about configure build test smoke check run run-production \
        check-config print-config list keys attack attack-production mcp mcp-test \
        install install-ubuntu install-macos install-termux install-windows \
        docker-build docker-run docker-stop docker-test ubsan android windows \
        termux dist docs verify clean distclean

all: build

# ---------------------------------------------------------------------------
# Architecture summary
# ---------------------------------------------------------------------------

about:
	@echo "HoneyDew flow"
	@echo "  1. load JSON (HoneyDew or OpenCanary), select dev/production profile"
	@echo "  2. bind listeners -> drop privileges -> generate SSH key -> threads"
	@echo "  3. accept/TCP worker or UDP datagram -> protocol handler"
	@echo "  4. handler records credentials/commands/probes in the audit ring"
	@echo "  5. flush thread writes JSONL + Syslog + webhook; canary hits are critical"
	@echo "  6. make attack drives all listeners with fake credentials (self-test)"
	@echo ""
	@echo "Deploy: local VM/Docker for dev; dedicated EC2/Droplet for public canary;"
	@echo "        ECS on EC2 host mode or EKS DaemonSet for managed platforms."

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

configure:
	$(CMAKE) -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=$(BUILD_TYPE)

build: configure
	$(CMAKE) --build $(BUILD_DIR) --parallel

# ---------------------------------------------------------------------------
# Validation and tests
# ---------------------------------------------------------------------------

test: build
	$(PYTHON) tests/smoke.py $(BINARY)

smoke: test

check: build
	$(CMAKE) --build $(BUILD_DIR) --target smoke

check-config: build
	$(BINARY) --config $(CONFIG) --check-config

opencanary-check: build
	$(BINARY) --config $(OPENCANARY_CONFIG) --check-config

print-config: build
	$(BINARY) --config $(CONFIG) --print-config

list: build
	$(BINARY) --config $(CONFIG) --list-services

keys:
	@mkdir -p keys && chmod 700 keys
	@if [ ! -s keys/ssh_host_rsa_key ]; then \
		ssh-keygen -t rsa -b 3072 -f keys/ssh_host_rsa_key -N "" \
			-C "honeydew@$$(hostname)" -q; \
		chmod 600 keys/ssh_host_rsa_key; \
		chmod 644 keys/ssh_host_rsa_key.pub; \
		echo "generated keys/ssh_host_rsa_key"; \
	else \
		echo "keys/ssh_host_rsa_key already exists"; \
	fi

verify: check-config opencanary-check test
	@echo "local verification passed"

# The honeypot must already be running with the matching configuration.
attack: build
	./$(ATTACK_BIN) --config $(CONFIG) $(ATTACK_ARGS)

attack-production: build
	./$(ATTACK_BIN) --config $(CONFIG_PROD) --profile production $(ATTACK_ARGS)

# Read-only MCP stdio server. Configure this command in Claude Desktop,
# Cursor, or another MCP client instead of running it interactively.
mcp: build
	./$(MCP_BIN) --config $(CONFIG)

mcp-test: build
	$(PYTHON) tests/mcp_smoke.py $(MCP_BIN)

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

run: build
	./$(BINARY) --config $(CONFIG)

run-production: build
	./$(BINARY) --config $(CONFIG_PROD)

# ---------------------------------------------------------------------------
# Install and deployment
# ---------------------------------------------------------------------------

install: build
	$(CMAKE) --install $(BUILD_DIR)

install-ubuntu: build
	sudo ./deploy/ubuntu/install.sh

install-macos: build
	sudo ./deploy/macos/install.sh

install-termux: build
	./deploy/termux/install.sh

install-windows:
	@echo "Windows uses a scheduled task; run from an elevated PowerShell:"
	@echo "  powershell -ExecutionPolicy Bypass -File .\\deploy\\windows\\install.ps1"

# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------

docker-build:
	$(DOCKER) build -t honeydew:local .

docker-run: docker-build
	$(COMPOSE) up -d

docker-stop:
	$(COMPOSE) down

docker-test: docker-build
	$(DOCKER) run --rm honeydew:local --check-config
	$(DOCKER) run --rm honeydew:local --version

# ---------------------------------------------------------------------------
# Cross builds
# ---------------------------------------------------------------------------

android:
	./scripts/build-android.sh

windows:
	$(CMAKE) -B $(BUILD_DIR_WIN) \
		-DCMAKE_SYSTEM_NAME=Windows \
		-DCMAKE_C_COMPILER=$(CROSS_CC) \
		-DHONEYDEW_ENABLE_SSH=OFF \
		-DCMAKE_BUILD_TYPE=$(BUILD_TYPE)
	$(CMAKE) --build $(BUILD_DIR_WIN) --parallel

termux: build
	@echo "Termux build is native; use: ./deploy/termux/install.sh"

linux-docker-test:
	$(DOCKER) run --rm -v "$$(pwd)":/src -w /src ubuntu:24.04 bash -lc \
		"apt-get update -qq && apt-get install -y -qq build-essential cmake \
		 pkg-config libssh-dev python3 >/dev/null && \
		 cmake -S . -B $(BUILD_DIR_LINUX) -DCMAKE_BUILD_TYPE=Release >/dev/null && \
		 cmake --build $(BUILD_DIR_LINUX) --parallel >/dev/null && \
		 python3 tests/smoke.py $(BUILD_DIR_LINUX)/honeydew"

# ---------------------------------------------------------------------------
# Sanitizer build
# ---------------------------------------------------------------------------

ubsan:
	$(CMAKE) -B $(BUILD_DIR_UBSAN) -DCMAKE_BUILD_TYPE=Debug \
		-DCMAKE_C_FLAGS="-fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
		-DCMAKE_EXE_LINKER_FLAGS="-fsanitize=undefined"
	$(CMAKE) --build $(BUILD_DIR_UBSAN) --parallel
	UBSAN_OPTIONS=print_stacktrace=1 $(PYTHON) tests/smoke.py \
		$(BUILD_DIR_UBSAN)/honeydew

# ---------------------------------------------------------------------------
# Packaging and docs
# ---------------------------------------------------------------------------

dist: build
	cd $(BUILD_DIR) && cpack

docs:
	$(PYTHON) docs/generate_png.py

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

clean:
	rm -rf $(BUILD_DIR) $(BUILD_DIR_UBSAN) $(BUILD_DIR_LINUX) \
		$(BUILD_DIR_WIN) build/android
	rm -rf logs audit_logs keys
	rm -f ./*.plist

distclean: clean
	rm -rf build build-* CMakeCache.txt CMakeFiles

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

help:
	@echo "HoneyDew build and operations"
	@echo ""
	@echo "  about            print the runtime flow and deployment hint"
	@echo "  build            configure and compile into $(BINARY)"
	@echo "  test             run the 53-check integration suite"
	@echo "  check            run the CMake smoke target"
	@echo "  verify           check config + OpenCanary import + smoke test"
	@echo "  check-config     validate $(CONFIG)"
	@echo "  opencanary-check validate $(OPENCANARY_CONFIG)"
	@echo "  print-config     print the effective configuration"
	@echo "  list             list listeners and ports"
	@echo "  attack           run the C attack emulator against a running instance"
	@echo "  attack-production run it against the production ports"
	@echo "  mcp              run the read-only MCP stdio server"
	@echo "  mcp-test         smoke test the MCP server"
	@echo "  run              start with $(CONFIG)"
	@echo "  run-production   start with $(CONFIG_PROD)"
	@echo "  keys             generate keys/ssh_host_rsa_key if missing"
	@echo ""
	@echo "  install          cmake --install into the configured prefix"
	@echo "  install-ubuntu   install systemd unit and service user"
	@echo "  install-macos    install launchd daemon"
	@echo "  install-termux   install into Termux prefix"
	@echo "  install-windows  print the elevated PowerShell command"
	@echo ""
	@echo "  docker-build     build the image"
	@echo "  docker-run       docker compose up -d"
	@echo "  docker-stop      docker compose down"
	@echo "  docker-test      build and validate the image"
	@echo "  android          cross-compile for Android/Termux arm64"
	@echo "  windows          cross-compile a Windows x86_64 binary"
	@echo "  linux-docker-test build and run the suite on Ubuntu in Docker"
	@echo "  ubsan            build with UBSan and run the suite"
	@echo ""
	@echo "  dist             create TGZ/ZIP packages"
	@echo "  docs             regenerate the Mermaid diagram PNG"
	@echo "  clean            remove build output and runtime data"
	@echo "  distclean        clean plus stale build directories"
