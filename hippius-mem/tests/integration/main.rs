//! Consolidated integration test binary for `hippius-mem`.
//!
//! All integration suites live as submodules of this single Cargo test target
//! instead of 14 separate `tests/*.rs` binaries, avoiding 13 redundant links
//! and hundreds of megabytes of duplicated test executables in `target/`.

mod harness;
mod support;

#[cfg(unix)]
mod cli_smoke;
// Unix only: each test clears the environment and sets only `HOME`/`XDG_*`,
// which a Windows process cannot start without (`SystemRoot`, `USERPROFILE`).
#[cfg(unix)]
mod config_lookup_cli;
mod config_race_cli;
mod doctor_hermes;
mod doctor_hooks;
mod doctor_keycheck;
mod doctor_s3;
mod gc_s3;
#[cfg(unix)]
mod hermes_plugin_cli;
mod hook_cli_contract;
mod hook_shim;
mod join_bundle_cli;
mod json_output_cli;
#[cfg(all(feature = "http-mcp", any(target_os = "macos", target_os = "linux")))]
mod login_service_cli;
#[cfg(feature = "http-mcp")]
mod mcp_http;
#[cfg(feature = "http-mcp")]
mod mcp_http_taste_tools;
mod mcp_protocol;
mod mcp_stdio;
#[cfg(feature = "console")]
mod mint_token_cli;
#[cfg(feature = "embeddings")]
mod model_download_cli;
mod quickstart_cli;
mod report_cli;
mod rotated_vault_cli;
mod rotation_s3;
mod taste_lang_parity;
mod update_notice_cli;
mod upgrade_cli;
mod usage_reference;
