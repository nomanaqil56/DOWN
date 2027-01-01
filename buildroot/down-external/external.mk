# Shared rsync workspace filter and build helper so Rust packages in BR2_EXTERNAL link down-runtime without duplicating source.
DOWN_RUST_WORKSPACE_SITE = $(abspath $(BR2_EXTERNAL_DOWN_PATH)/../..)
DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS = \
	--exclude target \
	--exclude overlay \
	--filter='+ /Cargo.toml' \
	--filter='+ /Cargo.lock' \
	--filter='+ /.cargo/***' \
	--filter='+ /scripts/***' \
	--filter='+ /down-system/' \
	--filter='+ /down-system/Cargo.toml' \
	--filter='+ /down-system/src/***' \
	--filter='+ /down-system/.cargo/***' \
	--filter='+ /system/' \
	--filter='+ /system/down-runtime/***' \
	--filter='+ /system/down-logd/' \
	--filter='+ /system/down-logd/Cargo.toml' \
	--filter='+ /system/down-logd/src/***' \
	--filter='+ /system/down-svcmgr/' \
	--filter='+ /system/down-svcmgr/Cargo.toml' \
	--filter='+ /system/down-svcmgr/src/***' \
	--filter='+ /system/down-healthd/' \
	--filter='+ /system/down-healthd/Cargo.toml' \
	--filter='+ /system/down-healthd/src/***' \
	--filter='- *'

DOWN_CARGO_HOME = $(or $(CARGO_HOME),$(HOME)/.cargo)
DOWN_CARGO ?= $(firstword $(wildcard $(DOWN_CARGO_HOME)/bin/cargo) $(shell command -v cargo 2>/dev/null))
DOWN_RUSTC ?= $(firstword $(wildcard $(DOWN_CARGO_HOME)/bin/rustc) $(shell command -v rustc 2>/dev/null))

define DOWN_BUILD_RUST_PACKAGE
	test -x "$(DOWN_CARGO)" || { echo "ERROR: cargo not found at $(DOWN_CARGO)" >&2; exit 1; }
	test -x "$(DOWN_RUSTC)" || { echo "ERROR: rustc not found at $(DOWN_RUSTC)" >&2; exit 1; }
	cd $(@D) && \
	$(TARGET_MAKE_ENV) \
	PATH="$(dir $(DOWN_CARGO)):$(call qstrip,$(BR_PATH))" \
	CARGO_HOME="$(DOWN_CARGO_HOME)" \
	RUSTC="$(DOWN_RUSTC)" \
	CARGO_BUILD_TARGET="aarch64-unknown-linux-gnu" \
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$(TARGET_CC)" \
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=--sysroot=$(STAGING_DIR)" \
	$(DOWN_CARGO) build --release --offline --locked --target aarch64-unknown-linux-gnu -p $(1)
endef

include $(sort $(wildcard $(BR2_EXTERNAL_DOWN_PATH)/package/*/*.mk))
