//! Shared crate exports for `down-svcmgr`.

pub mod cgroup;
pub mod graph;
pub mod ipc;
pub mod main_config {
    pub use crate::manifest::{
        DEFAULT_GROUP_PATH, DEFAULT_PASSWD_PATH, DEFAULT_SERVICES_DIR, DiscoveryReport,
        InvalidManifest, ManagedSocket, ManagedSocketType, ManifestPolicy, ReadinessMode,
        RestartPolicy, ServiceManifest, SocketBindMode, SocketMode, discover_services,
        parse_service_manifest,
    };
}
pub mod manager;
pub mod manifest;
pub mod notify;
pub mod process;
pub mod state;
pub mod sys;
pub mod timer;
