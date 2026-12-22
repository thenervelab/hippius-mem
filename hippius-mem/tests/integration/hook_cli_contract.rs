//! Exit statuses the edit hook relies on to tell a current `hippius-mem` from
//! one too old for coding taste.
//!
//! The preflight hook probes `hippius-mem taste for-file --help` once per
//! session: success means the binary has the subcommand, failure means it
//! predates it and the user is told to upgrade. That only works while `--help`
//! succeeds without config or a daemon, and while an unknown subcommand (what an
//! older binary answers to `taste`) exits non-zero.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::process::{Command, Output, Stdio};

/// Run the binary with `args`, no stdin, and a config path that does not
/// exist, so nothing on this machine can make a probe succeed.
fn run(args: &[&str]) -> std::io::Result<Output> {
    let home = tempfile::tempdir()?;
    Command::new(env!("CARGO_BIN_EXE_hippius-mem"))
        .args(args)
        .env("HOME", home.path())
        .env("HIPPIUS_MEM_CONFIG", home.path().join("absent.toml"))
        .stdin(Stdio::null())
        .output()
}

#[test]
fn an_unknown_subcommand_exits_non_zero() -> Result<(), Box<dyn std::error::Error>> {
    let out = run(&["definitely-not-a-subcommand"])?;
    assert!(!out.status.success(), "unknown subcommand exited 0");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown subcommand"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["taste", "definitely-not-an-action"])?;
    assert!(!out.status.success(), "unknown taste action exited 0");
    Ok(())
}

#[test]
fn taste_for_file_help_succeeds_without_config_or_daemon() -> Result<(), Box<dyn std::error::Error>>
{
    let out = run(&["taste", "for-file", "--help"])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

/// A secret passed where a subcommand belongs is not repeated.
#[test]
fn an_unknown_subcommand_never_repeats_a_secret() -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["--secret=Hunter2"][..],
        &["Hunter2"],
        &["admin", "Hunter2"],
        &["admin", "roster", "Hunter2"],
        &["hook", "Hunter2"],
        &["team", "Hunter2"],
        &["doctor", "Hunter2"],
        #[cfg(feature = "http-mcp")]
        &["taste", "Hunter2"],
        #[cfg(feature = "import")]
        &["import", "Hunter2"],
    ] {
        let out = run(args)?;
        assert!(!out.status.success(), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("unknown") && !err.contains("Hunter2"), "{err}");
    }
    Ok(())
}

/// In a build without its feature a subcommand's `--help` says how to get it and
/// succeeds; running it fails.
#[cfg(not(feature = "import"))]
#[test]
fn help_for_a_subcommand_that_is_not_built_in_succeeds() -> Result<(), Box<dyn std::error::Error>> {
    let help = run(&["import", "--help"])?;
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--features import"));
    assert!(!run(&["import"])?.status.success());
    Ok(())
}
