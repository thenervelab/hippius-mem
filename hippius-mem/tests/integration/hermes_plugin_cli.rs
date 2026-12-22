//! The Hermes plugin, installed by the real binary and driven as Hermes drives
//! it, talking to that same binary. The plugin's own tests use a stand-in
//! server, which cannot tell that the plugin and the server disagree.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::path::Path;
use std::process::Command;

use crate::support;

/// Install the plugin into `home` for the member with `seed`, all members
/// sharing the vault at `vault`.
fn install(root: &Path, home: &Path, vault: &Path, seed: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(home)?;
    let config = home.join("hippius-mem.toml");
    std::fs::write(
        &config,
        format!(
            "team = \"trial\"\nteam_key_hex = \"{}\"\nauthor_seed_hex = \"{}\"\n\
             storage = \"local\"\nlocal_root = '{}'\nsemantic_embeddings = false\n",
            "ab".repeat(32),
            seed.repeat(32),
            vault.display()
        ),
    )?;
    let output = support::binary()
        .args(["install", "--agent", "hermes", "--hermes-home"])
        .arg(home)
        .env("HIPPIUS_MEM_CONFIG", &config)
        .env("HOME", root)
        .env_remove("HERMES_HOME")
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "install: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn the_installed_plugin_works_against_the_real_server() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let vault = root.join("vault");
    let (author, teammate) = (root.join("author"), root.join("teammate"));
    install(root, &author, &vault, "cd")?;
    install(root, &teammate, &vault, "ce")?;

    let mut driver = Command::new("python3");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("HIPPIUS_MEM_") {
            driver.env_remove(name);
        }
    }
    let output = driver
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/hermes_plugin_driver.py"
        ))
        .args([&author, &teammate])
        .current_dir(root)
        .env("HOME", root)
        .env("HIPPIUS_MEM_NO_DAEMON", "1")
        .env("HIPPIUS_MEM_UPDATE_CHECK", "off")
        .env("HIPPIUS_MEM_CACHE_DIR", "off")
        .env("HIPPIUS_MEM_STATE_DIR", root.join("state"))
        .output()?;
    assert!(
        output.status.success(),
        "driver: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let text = |key: &str| out[key].as_str().unwrap_or_default().to_owned();
    let (old, new) = (text("old"), text("new"));

    assert!(
        text("prefetch").contains(&format!("[superseded by `{new}`]")),
        "{out}"
    );
    assert!(text("brief").contains("eviction policy"), "{out}");
    // A teammate's note is scrubbed only when the version read is named.
    assert!(text("blind_redact").contains("expected_version"), "{out}");
    assert!(text("redact").contains("\"redacted\":true"), "{out}");
    assert!(!text("after").contains(&old), "{out}");
    assert!(text("after").contains(&new), "{out}");
    Ok(())
}
