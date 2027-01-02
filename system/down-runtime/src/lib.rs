//! Shared core runtime foundation for DOWN OS userspace services.

pub mod activation;
pub mod config;
pub mod error;
pub mod event;
mod ffi;
pub mod ipc;
pub mod notify;
pub mod sysinfo;

pub use error::{DownError, Result};
