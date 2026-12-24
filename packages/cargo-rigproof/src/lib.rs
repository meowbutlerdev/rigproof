//! `cargo-rigproof`: Tamper-evident sealed Cargo test runner for AI coding agents.

pub mod config;
pub mod core;
pub mod crypto;
pub mod json;
pub mod models;
pub mod runner;

pub const VERSION: &str = "0.1.0";

pub const EXIT_OK: i32 = 0;
pub const EXIT_CONTRACT_FAILURE: i32 = 1;
pub const EXIT_USAGE_ERROR: i32 = 2;
pub const EXIT_TAMPER_DETECTED: i32 = 10;
