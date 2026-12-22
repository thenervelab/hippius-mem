#![warn(missing_debug_implementations)]
//! Library surface for the `hippius-mem` MCP server.
//!
//! Exposes [`server`], the `rmcp` tool router and transport-agnostic handler
//! layer shared by the `hippius-mem` binary and the integration test suite.

pub mod calendar;
pub mod server;
pub mod update_notice;
