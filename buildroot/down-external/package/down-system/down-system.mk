################################################################################
#
# down-system
#
################################################################################

DOWN_SYSTEM_VERSION = 0.1.0
DOWN_SYSTEM_SITE = $(DOWN_RUST_WORKSPACE_SITE)
DOWN_SYSTEM_SITE_METHOD = local
DOWN_SYSTEM_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = $(DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS)
DOWN_SYSTEM_LICENSE = Unspecified

DOWN_SYSTEM_PERMISSIONS = \
	/usr/bin/down-info f 755 0 0 - - - - -

define DOWN_SYSTEM_BUILD_CMDS
	$(call DOWN_BUILD_RUST_PACKAGE,down-info)
endef

define DOWN_SYSTEM_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/aarch64-unknown-linux-gnu/release/down-info \
		$(TARGET_DIR)/usr/bin/down-info
endef

$(eval $(generic-package))
