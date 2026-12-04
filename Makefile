ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
UNAME := $(shell uname -s)
export CARGO_TARGET_DIR := $(ROOT)/target

ifeq ($(OPENSSL_PREFIX),)
  OPENSSL_PREFIX := $(shell ls -d /opt/homebrew/Cellar/openssl@3/3.5.* /usr/local/Cellar/openssl@3/3.5.* 2>/dev/null | sort | tail -1)
endif
ifeq ($(OPENSSL_PREFIX),)
  OPENSSL_PREFIX := /usr/local
endif

export OPENSSL_PREFIX

ifeq ($(UNAME),Darwin)
  FFI_LIB := $(ROOT)/target/release/libace_ffi.dylib
  PROVIDER := $(ROOT)/providers/openssl/build/ace_provider.dylib
else
  FFI_LIB := $(ROOT)/target/release/libace_ffi.so
  PROVIDER := $(ROOT)/providers/openssl/build/ace_provider.so
endif

.PHONY: all ffi cli aced provider pkcs11 test test-hardware test-e2e test-mtc test-pkcs11 test-migrate wasm test-wasm install clean-provider

all: provider cli aced

ffi:
	cargo build --release --locked --manifest-path $(ROOT)/crates/ace-ffi/Cargo.toml
ifeq ($(UNAME),Darwin)
	install_name_tool -id @rpath/libace_ffi.dylib $(FFI_LIB)
endif

cli:
	cargo build --release --locked --manifest-path $(ROOT)/crates/ace-cli/Cargo.toml

aced:
	cargo build --release --locked --manifest-path $(ROOT)/crates/aced/Cargo.toml

provider: ffi
	cmake -S $(ROOT)/providers/openssl -B $(ROOT)/providers/openssl/build \
		-DOPENSSL_ROOT_DIR=$(OPENSSL_PREFIX) \
		-DACE_FFI_LIBRARY=$(FFI_LIB) \
		-DACE_FFI_DIR=$(ROOT)/target/release \
		-DCMAKE_BUILD_TYPE=Release
	cmake --build $(ROOT)/providers/openssl/build

test: provider cli aced
	cargo test --locked --manifest-path $(ROOT)/crates/ace-anchor/Cargo.toml
	cargo test --locked --manifest-path $(ROOT)/crates/ace-core/Cargo.toml
	cargo test --locked --manifest-path $(ROOT)/crates/aced/Cargo.toml
	cargo test --locked --manifest-path $(ROOT)/crates/ace-cli/Cargo.toml
	cargo test --locked --manifest-path $(ROOT)/crates/ace-migrate/Cargo.toml
	cargo test --locked --manifest-path $(ROOT)/crates/ace-pkcs11/Cargo.toml
	$(CC) -Wall -I$(OPENSSL_PREFIX)/include $(ROOT)/tests/integration/provider_test.c \
		-L$(OPENSSL_PREFIX)/lib -Wl,-rpath,$(OPENSSL_PREFIX)/lib -lcrypto \
		-o $(ROOT)/target/release/provider_test
	OPENSSL=$(OPENSSL_PREFIX)/bin/openssl \
	ACE=$(ROOT)/target/release/ace \
	PROVIDER=$(PROVIDER) \
	PROVIDER_TEST=$(ROOT)/target/release/provider_test \
	FFI_DIR=$(ROOT)/target/release \
		$(ROOT)/tests/integration/test_openssl_cli.sh
	OPENSSL=$(OPENSSL_PREFIX)/bin/openssl \
	ACE=$(ROOT)/target/release/ace \
	ACED=$(ROOT)/target/release/aced \
	PROVIDER=$(PROVIDER) \
	FFI_DIR=$(ROOT)/target/release \
		$(ROOT)/tests/integration/test_aced.sh
	$(CC) -Wall -Wextra -I$(ROOT)/crates/ace-ffi/include $(ROOT)/examples/anchor-client/anchor_client.c \
		-L$(ROOT)/target/release -lace_ffi -Wl,-rpath,$(ROOT)/target/release \
		-o $(ROOT)/target/release/anchor_client
	OPENSSL=$(OPENSSL_PREFIX)/bin/openssl \
	ACE=$(ROOT)/target/release/ace \
	PROVIDER=$(PROVIDER) \
	FFI_DIR=$(ROOT)/target/release \
	ANCHOR_CLIENT=$(ROOT)/target/release/anchor_client \
		$(ROOT)/tests/integration/test_anchor.sh
	cargo build --release --locked --example held_key_agent --manifest-path $(ROOT)/crates/ace-core/Cargo.toml
	OPENSSL=$(OPENSSL_PREFIX)/bin/openssl \
	ACE=$(ROOT)/target/release/ace \
	ACED=$(ROOT)/target/release/aced \
	PROVIDER=$(PROVIDER) \
	HELD_AGENT=$(ROOT)/target/release/examples/held_key_agent \
		$(ROOT)/tests/integration/test_held_keys.sh

# The anchor verifier for JavaScript. WASM_BINDGEN must be the wasm-bindgen CLI
# of the version pinned in crates/ace-anchor-wasm/Cargo.toml:
#   cargo install wasm-bindgen-cli --version 0.2.130 --locked --root target/tools
WASM_BINDGEN ?= $(ROOT)/target/tools/bin/wasm-bindgen
WASM := $(ROOT)/target/wasm32-unknown-unknown/release/ace_anchor_wasm.wasm

wasm:
	cargo build --release --locked --target wasm32-unknown-unknown \
		--manifest-path $(ROOT)/crates/ace-anchor-wasm/Cargo.toml
	$(WASM_BINDGEN) --target nodejs --out-dir $(ROOT)/target/wasm/node $(WASM)
	$(WASM_BINDGEN) --target no-modules --out-dir $(ROOT)/extensions/firefox/wasm $(WASM)

# The WebAssembly module and the Firefox extension's logic, in Node.
test-wasm: wasm cli
	OPENSSL=$(OPENSSL_PREFIX)/bin/openssl \
	ACE=$(ROOT)/target/release/ace \
	ACE_PROVIDER=$(PROVIDER) \
	WASM_NODE=$(ROOT)/target/wasm/node/ace_anchor_wasm.js \
		$(ROOT)/tests/integration/test_anchor_wasm.sh

# TPM, PKCS#11 and vsock tests in a Linux container (swtpm, SoftHSM, vsock loopback).
test-hardware:
	sh $(ROOT)/tests/hardware/run.sh

# The trust chain in Docker: nginx with the provider and aced, a DNSSEC zone
# served by BIND, DANE, the anchor, and an attacker who can sign the zone.
test-e2e:
	sh $(ROOT)/tests/e2e/run.sh

pkcs11:
	cargo build --release --locked --manifest-path $(ROOT)/crates/ace-pkcs11/Cargo.toml

# The PKCS#11 module with pkcs11-tool, ssh-keygen and OpenSSL's pkcs11-provider, in Docker.
test-pkcs11:
	cargo test --locked --manifest-path $(ROOT)/crates/ace-pkcs11/Cargo.toml
	sh $(ROOT)/tests/pkcs11/run.sh

# Fleet re-keying in Docker: nginx with key files, inventory, plan, and
# apply through pebble (ACME) and BIND (TSIG updates), with a rollback.
test-migrate:
	sh $(ROOT)/tests/migrate/run.sh

# Merkle Tree Certificates in Docker: OpenSSL's MTC branch and the PLANTS
# demo CA, with an ACE key behind the provider.
test-mtc:
	sh $(ROOT)/tests/mtc/run.sh

PREFIX ?= /opt/ace

# Copies what `make` built; it does not build, so that `sudo make install`
# never runs cargo as root.
install:
	mkdir -p $(PREFIX)/bin $(PREFIX)/lib $(PREFIX)/share/doc/ace
	install -m 755 $(ROOT)/target/release/ace $(PREFIX)/bin/ace
	install -m 755 $(ROOT)/target/release/aced $(PREFIX)/bin/aced
	mkdir -p $(PREFIX)/libexec
	install -m 755 $(ROOT)/deploy/credential/aws-kms.sh $(PREFIX)/libexec/
	install -m 755 $(ROOT)/deploy/credential/pkcs11.sh $(PREFIX)/libexec/
	install -m 644 $(ROOT)/LICENSE $(PREFIX)/share/doc/ace/
	install -m 755 $(FFI_LIB) $(PREFIX)/lib/
	cmake --install $(ROOT)/providers/openssl/build --prefix $(PREFIX)
	sed 's|^module = .*|module = $(PREFIX)/lib/$(notdir $(PROVIDER))|' \
		$(ROOT)/deploy/openssl/openssl_ace.cnf > $(PREFIX)/openssl.cnf

clean-provider:
	rm -rf $(ROOT)/providers/openssl/build
