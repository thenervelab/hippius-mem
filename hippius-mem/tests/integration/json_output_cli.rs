//! The read-only commands with `--json`: one JSON document on stdout, and the
//! same exit code as without it. `self-update --check --json` needs the network
//! and is tested in `self_update.rs`; the `admin` commands that need a bucket
//! are in `rotation_s3.rs`.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::path::Path;
use std::process::Output;

use serde_json::Value;

use crate::support;

/// Run the binary with `args` over a local vault under `home`.
fn hippius_mem(home: &Path, log: &str, args: &[&str]) -> anyhow::Result<Output> {
    let config_path = home.join("hippius-mem.toml");
    if !config_path.exists() {
        std::fs::write(
            &config_path,
            format!(
                "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
                 storage = \"local\"\nlocal_root = '{root}'\nsemantic_embeddings = false\n",
                key = "ab".repeat(32),
                seed = "cd".repeat(32),
                root = home.join("vault").display(),
            ),
        )?;
    }
    Ok(support::binary()
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env("HIPPIUS_MEM_STATE_DIR", home.join("state"))
        .env("HIPPIUS_MEM_CACHE_DIR", "off")
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("RUST_LOG", log)
        .env_remove("HERMES_HOME")
        .env_remove("HIPPIUS_MEM_MNEMONIC")
        .output()?)
}

fn has_message(result: &Value, level: &str, text: &str) -> bool {
    result["messages"].as_array().is_some_and(|messages| {
        messages.iter().any(|message| {
            message["level"] == level
                && message["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(text))
        })
    })
}

/// Everything `doctor` logs is in the JSON, whatever `RUST_LOG` hides, and no
/// secret is.
#[test]
fn doctor_json_reports_every_check_even_with_logs_off() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let output = hippius_mem(home.path(), "off", &["doctor", "--json"])?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "RUST_LOG=off: {output:?}");
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["ok"], true, "{result:#}");
    assert_eq!(result["error"], Value::Null);
    assert_eq!(result["offline"], false);
    assert_eq!(result["profile"], "trial");
    assert_eq!(result["strict_findings"], serde_json::json!([]));
    let config = result["config_file"].as_str().unwrap_or_default();
    assert!(config.ends_with("hippius-mem.toml"), "{result:#}");
    assert!(has_message(&result, "info", "author_ss58:"), "{result:#}");
    assert!(
        has_message(&result, "info", "probe passed"),
        "the live probe ran: {result:#}"
    );
    let text = String::from_utf8(output.stdout)?;
    for secret in ["ab".repeat(32), "cd".repeat(32)] {
        assert!(!text.contains(&secret), "a secret reached stdout");
    }

    // Without `--json` stdout stays empty and the log is what it was.
    let output = hippius_mem(home.path(), "info", &["doctor", "--offline"])?;
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("author_ss58:"));
    Ok(())
}

/// A failed run still prints its JSON, and fails as it does without it.
#[test]
fn doctor_json_reports_a_failure_and_exits_non_zero() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    std::fs::write(
        home.path().join("hippius-mem.toml"),
        "team = \"trial\"\nstorage = \"local\"\nteam_key_hex = \"zz\"\n",
    )?;
    let output = hippius_mem(home.path(), "info", &["doctor", "--json", "--offline"])?;
    assert!(!output.status.success(), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["ok"], false, "{result:#}");
    assert_eq!(result["profile"], Value::Null);
    let error = result["error"].as_str().unwrap_or_default();
    assert!(!error.is_empty(), "{result:#}");
    Ok(())
}

#[test]
fn the_other_read_only_commands_print_json() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let json = |args: &[&str]| -> anyhow::Result<Value> {
        let output = hippius_mem(home.path(), "info", args)?;
        anyhow::ensure!(output.status.success(), "{args:?}: {output:?}");
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let report = json(&["report", "--since", "2w", "--json"])?;
    assert_eq!(report["reuse_total"], 0, "{report:#}");
    let gc = json(&["gc", "--dry-run", "--json"])?;
    assert_eq!(gc["dry_run"], true, "{gc:#}");
    assert_eq!(gc["orphans_reclaimed"], 0, "{gc:#}");
    let eval = json(&["eval", "--json"])?;
    assert_eq!(eval["result"]["live_notes"], 0, "{eval:#}");
    assert_eq!(eval["semantic"], false, "{eval:#}");
    let profile = json(&["profile", "--json"])?;
    let phases = profile["phases"].as_array().map_or(0, Vec::len);
    assert!(phases >= 5, "{profile:#}");
    assert!(profile["phases"][0]["wall_us"].is_u64(), "{profile:#}");
    let quarantine = json(&["admin", "quarantine", "--json"])?;
    assert_eq!(quarantine["authors"], serde_json::json!([]));
    Ok(())
}

/// A config path that is not UTF-8 is still reported, not a crash. Linux only:
/// macOS refuses to create such a file name.
#[cfg(target_os = "linux")]
#[test]
fn doctor_json_survives_a_config_path_that_is_not_utf8() -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let dir = tempfile::tempdir()?;
    let home = dir.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    std::fs::create_dir(&home)?;
    let output = hippius_mem(&home, "off", &["doctor", "--json", "--offline"])?;
    let result: Value = serde_json::from_slice(&output.stdout)?;
    let config = result["config_file"].as_str().unwrap_or_default();
    assert!(config.ends_with("hippius-mem.toml"), "{result:#}");
    Ok(())
}
