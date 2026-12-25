//! Library of the `onion-researcher-mcp` binary.
//!
//! The binary in `main.rs` only picks a subcommand. The server is here so that
//! tests can start it under injected self-check facts
//! ([`selfcheck::Platform`]). Nothing in this library reads the environment
//! to skip a check.

// The static tool schemas are large `json!` literals.
#![recursion_limit = "256"]

pub mod approvals;
pub mod audit;
pub mod audit_verify;
pub mod build_info;
pub mod catalogs;
pub mod config;
pub mod crash;
pub mod denylist;
pub mod edge;
pub mod engagement;
pub mod evidence;
pub mod evidence_verify;
pub mod extract_view;
pub mod fetch_tool;
pub mod hex;
pub mod hunt_batches;
pub mod hunt_tool;
pub mod index_store;
pub mod instructions;
pub mod local_index;
pub mod manifest;
pub mod mcp;
pub mod mirror_groups;
pub mod monitor_tool;
pub mod net_serve;
pub mod prompts;
pub mod report_tool;
pub mod reservation;
pub mod resources;
pub mod sandbox;
pub mod search_tool;
pub mod selfcheck;
pub mod selftest;
pub mod session_scope;
pub mod state_store;
pub mod state_writer;
pub mod subjects_cmd;
pub mod verify_tool;
pub mod watch;
