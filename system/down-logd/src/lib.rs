//! Centralized single-threaded logging daemon library interface.

pub mod config;
pub mod daemon;
pub mod protocol;
pub mod storage;

pub use config::LogdConfig;
pub use daemon::{DaemonStats, DownLogd};
pub use protocol::Severity;
