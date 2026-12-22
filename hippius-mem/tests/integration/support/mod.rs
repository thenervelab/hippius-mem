//! The binary under test, spawned without the caller's `HIPPIUS_MEM_*`
//! settings.
//!
//! The config loader overlays every `HIPPIUS_MEM_*` variable on the config
//! file, so a developer's ambient `HIPPIUS_MEM_TEAM_KEY_HEX` (or any other)
//! would change what a spawned test binary does. Each test sets what it needs
//! on the returned command.

use std::process::Command;

/// The `hippius-mem` binary with every inherited `HIPPIUS_MEM_*` variable
/// removed, except `HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT`: the live suites run
/// against a plain-HTTP loopback gateway, and the caller's choice to allow it
/// is passed through. `HIPPIUS_MEM_UPDATE_CHECK` is set to `off`, so no test
/// reaches the network for the update notice.
pub(crate) fn binary() -> Command {
    cleaned(Command::new(env!("CARGO_BIN_EXE_hippius-mem")))
}

/// [`binary`], run by `sh` after it sets the process's open-file limit (soft
/// and hard) to `limit`, so the binary cannot raise it again. Arguments added
/// to the returned command go to the binary.
#[cfg(all(unix, feature = "http-mcp"))]
pub(crate) fn binary_with_open_files(limit: u64) -> Command {
    let mut command = Command::new("sh");
    command
        .args(["-c", r#"ulimit -n "$0" && exec "$@""#])
        .arg(limit.to_string())
        .arg(env!("CARGO_BIN_EXE_hippius-mem"));
    cleaned(command)
}

/// `command` without the caller's `HIPPIUS_MEM_*` variables, as [`binary`]
/// describes, for a program that runs the binary itself.
pub(crate) fn cleaned(mut command: Command) -> Command {
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| {
            name.starts_with("HIPPIUS_MEM_") && name != "HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT"
        }) {
            command.env_remove(name);
        }
    }
    // A `serve` started by a test must not look up releases on GitHub.
    command.env("HIPPIUS_MEM_UPDATE_CHECK", "off");
    command
}
