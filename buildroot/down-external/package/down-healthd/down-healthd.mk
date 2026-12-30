################################################################################
#
# down-healthd
#
################################################################################

DOWN_HEALTHD_VERSION = 0.1.0
DOWN_HEALTHD_SITE = $(DOWN_RUST_WORKSPACE_SITE)
DOWN_HEALTHD_SITE_METHOD = local
DOWN_HEALTHD_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = $(DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS)
DOWN_HEALTHD_LICENSE = Unspecified

DOWN_HEALTHD_PERMISSIONS = \
	/usr/bin/down-healthd f 755 0 0 - - - - - \
	/etc/init.d/S20down-healthd f 755 0 0 - - - - - \
	/etc/down/healthd.conf f 644 0 0 - - - - -

define DOWN_HEALTHD_BUILD_CMDS
	$(call DOWN_BUILD_RUST_PACKAGE,down-healthd)
endef

define DOWN_HEALTHD_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/aarch64-unknown-linux-gnu/release/down-healthd \
		$(TARGET_DIR)/usr/bin/down-healthd
endef

$(eval $(generic-package))
