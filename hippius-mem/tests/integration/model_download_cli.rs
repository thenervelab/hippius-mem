//! `brief` on a first start, while another process downloads the embedding model.

use crate::support;

use std::time::{Duration, Instant};

/// The session-start hook runs `brief`, with no time limit where the machine has
/// no `timeout`, so `brief` itself must give up on a download in progress.
#[test]
fn brief_does_not_wait_for_another_process_to_download_the_model() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let config = home.path().join("hippius-mem.toml");
    std::fs::write(
        &config,
        format!(
            "team = \"trial\"\nteam_key_hex = \"{}\"\nauthor_seed_hex = \"{}\"\n\
             storage = \"local\"\nlocal_root = '{}'\nsemantic_embeddings = true\n",
            "ab".repeat(32),
            "cd".repeat(32),
            home.path().join("vault").display(),
        ),
    )?;
    let models = home.path().join("models");
    std::fs::create_dir(&models)?;
    let downloading = std::fs::File::create(models.join("models--Xenova--bge-small-en-v1.5.lock"))?;
    downloading.lock()?;

    let started = Instant::now();
    let mut brief = support::binary()
        // No daemon listens on port 1.
        .args(["brief", "--port", "1"])
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("HF_HOME", &models)
        .env("HIPPIUS_MEM_CONFIG", &config)
        .env("HIPPIUS_MEM_STATE_DIR", home.path().join("state"))
        .env("HIPPIUS_MEM_CACHE_DIR", "off")
        .env("RUST_LOG", "info")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    while brief.try_wait()?.is_none() && started.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let gave_up = brief.try_wait()?.is_some();
    if !gave_up {
        brief.kill()?;
    }
    let output = brief.wait_with_output()?;
    let err = String::from_utf8_lossy(&output.stderr);

    anyhow::ensure!(gave_up && output.status.success(), "{err}");
    anyhow::ensure!(output.stdout.is_empty(), "{err}");
    anyhow::ensure!(err.contains("waiting for another process"), "{err}");
    Ok(())
}
