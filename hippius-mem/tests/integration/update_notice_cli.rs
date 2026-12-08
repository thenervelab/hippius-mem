//! The update notice in `status`, `doctor` and `brief`: shown when the last
//! recorded lookup names a newer release, gone when the `update_check` switch
//! is off or the release is not newer.
//!
//! The lookup itself is the daemon's; these tests write its cache file
//! directly, so nothing here touches the network.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::path::Path;
use std::process::Output;

use crate::support;

/// Record `latest` as the last lookup in the cache under `home`.
fn record_latest(home: &Path, latest: &str) -> anyhow::Result<()> {
    let dir = home.join("cache").join("hippius-mem");
    std::fs::create_dir_all(&dir)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    std::fs::write(
        dir.join("update-check.json"),
        format!("{{\"checked_at\":{now},\"latest\":\"{latest}\"}}"),
    )?;
    Ok(())
}

/// Run the binary with `args` over a local vault under `home`, with `extra`
/// appended to the config and `env` set.
fn hippius_mem(
    home: &Path,
    extra: &str,
    env: &[(&str, &str)],
    args: &[&str],
) -> anyhow::Result<Output> {
    let config_path = home.join("hippius-mem.toml");
    std::fs::write(
        &config_path,
        format!(
            "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             storage = \"local\"\nlocal_root = '{root}'\nsemantic_embeddings = false\n{extra}",
            key = "ab".repeat(32),
            seed = "cd".repeat(32),
            root = home.join("vault").display(),
        ),
    )?;
    let mut command = support::binary();
    command
        .env_remove("HIPPIUS_MEM_UPDATE_CHECK")
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env("HIPPIUS_MEM_STATE_DIR", home.join("state"))
        .env("HIPPIUS_MEM_CACHE_DIR", "off")
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("RUST_LOG", "info")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_DATA_HOME");
    for (name, value) in env {
        command.env(name, value);
    }
    Ok(command.output()?)
}

fn status_json(
    home: &Path,
    extra: &str,
    env: &[(&str, &str)],
) -> anyhow::Result<serde_json::Value> {
    let output = hippius_mem(home, extra, env, &["status", "--json"])?;
    assert!(output.status.success(), "status failed: {output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[test]
fn a_newer_release_shows_in_status_doctor_and_brief() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    record_latest(home.path(), "99.0.0")?;

    let json = status_json(home.path(), "", &[])?;
    assert_eq!(json["update_available"], "99.0.0", "{json}");

    let status = hippius_mem(home.path(), "", &[], &["status"])?;
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(
        text.contains("update:   hippius-mem 99.0.0 is available"),
        "{text}"
    );

    let doctor = hippius_mem(home.path(), "", &[], &["doctor", "--offline"])?;
    let log = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        log.contains("update: hippius-mem 99.0.0 is available"),
        "{log}"
    );

    let brief = hippius_mem(home.path(), "", &[], &["brief"])?;
    assert!(brief.status.success(), "brief failed: {brief:?}");
    let text = String::from_utf8_lossy(&brief.stdout);
    assert!(
        text.starts_with("Update available: hippius-mem 99.0.0")
            && text.contains("unless they ask"),
        "{text}"
    );
    Ok(())
}

#[test]
fn the_switch_hides_the_notice_from_the_config_or_the_environment() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    record_latest(home.path(), "99.0.0")?;

    let json = status_json(home.path(), "update_check = false\n", &[])?;
    assert!(json.get("update_available").is_none(), "{json}");

    let env = [("HIPPIUS_MEM_UPDATE_CHECK", "off")];
    let json = status_json(home.path(), "", &env)?;
    assert!(json.get("update_available").is_none(), "{json}");
    let doctor = hippius_mem(home.path(), "", &env, &["doctor", "--offline"])?;
    assert!(
        !String::from_utf8_lossy(&doctor.stderr).contains("is available"),
        "{doctor:?}"
    );
    let brief = hippius_mem(home.path(), "", &env, &["brief"])?;
    assert!(
        !String::from_utf8_lossy(&brief.stdout).contains("Update available"),
        "{brief:?}"
    );
    Ok(())
}

#[test]
fn a_release_that_is_not_newer_is_no_notice() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    record_latest(home.path(), "0.0.1")?;
    let json = status_json(home.path(), "", &[])?;
    assert!(json.get("update_available").is_none(), "{json}");
    Ok(())
}
