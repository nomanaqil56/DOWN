################################################################################
#
# down-system
#
################################################################################

DOWN_SYSTEM_VERSION = 0.1.0
DOWN_SYSTEM_SITE = $(abspath $(BR2_EXTERNAL_DOWN_PATH)/../../down-system)
DOWN_SYSTEM_SITE_METHOD = local
DOWN_SYSTEM_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = --exclude target --exclude overlay
DOWN_SYSTEM_LICENSE = Unspecified

DOWN_SYSTEM_CARGO_HOME = $(or $(CARGO_HOME),$(HOME)/.cargo)
DOWN_SYSTEM_CARGO ?= $(firstword $(wildcard $(DOWN_SYSTEM_CARGO_HOME)/bin/cargo) $(shell command -v cargo 2>/dev/null))
DOWN_SYSTEM_RUSTC ?= $(firstword $(wildcard $(DOWN_SYSTEM_CARGO_HOME)/bin/rustc) $(shell command -v rustc 2>/dev/null))

DOWN_SYSTEM_PERMISSIONS = \
	/usr/bin/down-info f 755 0 0 - - - - -

define DOWN_SYSTEM_BUILD_CMDS
	test -x "$(DOWN_SYSTEM_CARGO)" || { echo "ERROR: cargo not found at $(DOWN_SYSTEM_CARGO)" >&2; exit 1; }
	test -x "$(DOWN_SYSTEM_RUSTC)" || { echo "ERROR: rustc not found at $(DOWN_SYSTEM_RUSTC)" >&2; exit 1; }
	cd $(@D) && \
	$(TARGET_MAKE_ENV) \
	PATH="$(dir $(DOWN_SYSTEM_CARGO)):$(call qstrip,$(BR_PATH))" \
	CARGO_HOME="$(DOWN_SYSTEM_CARGO_HOME)" \
	RUSTC="$(DOWN_SYSTEM_RUSTC)" \
	CARGO_BUILD_TARGET="aarch64-unknown-linux-gnu" \
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$(TARGET_CC)" \
	CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=--sysroot=$(STAGING_DIR)" \
	$(DOWN_SYSTEM_CARGO) build --release --offline --locked --target aarch64-unknown-linux-gnu
endef

define DOWN_SYSTEM_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/aarch64-unknown-linux-gnu/release/down-info \
		$(TARGET_DIR)/usr/bin/down-info
endef

$(eval $(generic-package))
