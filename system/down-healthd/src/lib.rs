//! Lightweight, single-threaded system health monitoring daemon (`down-healthd`).

pub mod config;
pub mod daemon;
pub mod eval;
pub mod ipc;
pub mod logger;
pub mod svcmgr_client;
mod sys;
pub mod telemetry;

pub use config::HealthdConfig;
pub use daemon::{DownHealthd, HealthSnapshot};
pub use eval::HealthState;
pub use ipc::{HealthControlServer, HealthOp, decode_frame, encode_frame};
pub use telemetry::HealthPaths;
