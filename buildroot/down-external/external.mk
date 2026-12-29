# Shared rsync workspace filter so Rust packages in BR2_EXTERNAL link down-runtime without duplicating source.
DOWN_RUST_WORKSPACE_SITE = $(abspath $(BR2_EXTERNAL_DOWN_PATH)/../..)
DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS = \
	--exclude target \
	--exclude overlay \
	--filter='+ /Cargo.toml' \
	--filter='+ /Cargo.lock' \
	--filter='+ /.cargo/***' \
	--filter='+ /down-system/' \
	--filter='+ /down-system/Cargo.toml' \
	--filter='+ /down-system/src/***' \
	--filter='+ /down-system/.cargo/***' \
	--filter='+ /system/' \
	--filter='+ /system/down-runtime/***' \
	--filter='- *'

include $(sort $(wildcard $(BR2_EXTERNAL_DOWN_PATH)/package/*/*.mk))
