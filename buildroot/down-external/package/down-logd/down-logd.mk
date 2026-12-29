################################################################################
#
# down-logd
#
################################################################################

DOWN_LOGD_VERSION = 0.1.0
DOWN_LOGD_SITE = $(DOWN_RUST_WORKSPACE_SITE)
DOWN_LOGD_SITE_METHOD = local
DOWN_LOGD_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = $(DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS)
DOWN_LOGD_LICENSE = Unspecified

DOWN_LOGD_PERMISSIONS = \
	/usr/bin/down-logd f 755 0 0 - - - - -

define DOWN_LOGD_BUILD_CMDS
	$(call DOWN_BUILD_RUST_PACKAGE,down-logd)
endef

define DOWN_LOGD_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/aarch64-unknown-linux-gnu/release/down-logd \
		$(TARGET_DIR)/usr/bin/down-logd
endef

$(eval $(generic-package))
