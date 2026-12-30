################################################################################
#
# down-svcmgr
#
################################################################################

DOWN_SVCMGR_VERSION = 0.1.0
DOWN_SVCMGR_SITE = $(DOWN_RUST_WORKSPACE_SITE)
DOWN_SVCMGR_SITE_METHOD = local
DOWN_SVCMGR_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = $(DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS)
DOWN_SVCMGR_LICENSE = Unspecified

DOWN_SVCMGR_PERMISSIONS = \
	/usr/bin/down-svcmgr f 755 0 0 - - - - - \
	/etc/init.d/S15down-svcmgr f 755 0 0 - - - - - \
	/etc/down d 755 0 0 - - - - - \
	/etc/down/logd.conf f 644 0 0 - - - - - \
	/etc/down/services d 755 0 0 - - - - - \
	/etc/down/services/down-logd.service f 644 0 0 - - - - -

define DOWN_SVCMGR_BUILD_CMDS
	$(call DOWN_BUILD_RUST_PACKAGE,down-svcmgr)
endef

define DOWN_SVCMGR_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/aarch64-unknown-linux-gnu/release/down-svcmgr \
		$(TARGET_DIR)/usr/bin/down-svcmgr
endef

$(eval $(generic-package))
