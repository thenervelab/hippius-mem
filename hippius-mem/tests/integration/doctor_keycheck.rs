//! `doctor` compares the configured team key with the team's published key
//! check, run as the binary against a local trial vault.
//!
//! Isolated `HOME`, config and state directory, and every ambient
//! `HIPPIUS_MEM_*` stripped, so a developer profile cannot leak into the
//! assertions.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes"
)]

use crate::support;

use std::path::Path;
use std::process::Output;

const NO_CHECK: &str = "has no usable team-key check for epoch 0";
const MATCHES: &str = "the configured team key matches the team's published key check";

/// Run the binary with `args` over the local vault under `home`, configured
/// with the team key `key_byte` repeated.
fn hippius_mem(home: &Path, key_byte: &str, args: &[&str]) -> anyhow::Result<Output> {
    let config_path = home.join("hippius-mem.toml");
    std::fs::write(
        &config_path,
        format!(
            "team = \"trial\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n\
             storage = \"local\"\nlocal_root = '{root}'\nsemantic_embeddings = false\n",
            key = key_byte.repeat(32),
            seed = "cd".repeat(32),
            root = home.join("vault").display(),
        ),
    )?;
    Ok(command(home, args).output()?)
}

/// The binary with `args`, isolated under `home` and its config file.
fn command(home: &Path, args: &[&str]) -> std::process::Command {
    let mut command = support::binary();
    command
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("HIPPIUS_MEM_CONFIG", home.join("hippius-mem.toml"))
        .env("HIPPIUS_MEM_STATE_DIR", home.join("state"))
        .env("HIPPIUS_MEM_CACHE_DIR", "off")
        .env("RUST_LOG", "info")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME");
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// With no check published, `doctor` passes but warns that it cannot tell
/// whether the key is the team's, and never reports a match.
#[test]
fn doctor_warns_when_no_key_check_is_published() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;

    let doctor = hippius_mem(home.path(), "ab", &["doctor"])?;

    let err = stderr(&doctor);
    assert!(doctor.status.success(), "{err}");
    assert!(err.contains(NO_CHECK), "{err}");
    assert!(!err.contains(MATCHES), "{err}");
    Ok(())
}

/// After the key's check is published, `doctor` reports the match and drops
/// the warning; with another key it fails, naming the check's object key and
/// that the check itself may be the replaced side, since it is unsigned.
#[test]
fn doctor_reports_a_published_key_check_match_and_fails_a_mismatch() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let publish = hippius_mem(home.path(), "ab", &["admin", "keycheck", "publish"])?;
    assert!(publish.status.success(), "{}", stderr(&publish));

    let doctor = hippius_mem(home.path(), "ab", &["doctor"])?;

    let err = stderr(&doctor);
    assert!(doctor.status.success(), "{err}");
    assert!(err.contains(MATCHES), "{err}");
    assert!(!err.contains(NO_CHECK), "{err}");

    let other_key = hippius_mem(home.path(), "ef", &["doctor"])?;

    let err = stderr(&other_key);
    assert!(!other_key.status.success(), "{err}");
    assert!(
        err.contains("is not team trial's key")
            && err.contains(&format!("trial/_keycheck/{:020}", 0)),
        "{err}"
    );
    assert!(
        err.contains("or that check was replaced") && err.contains("on a teammate's machine"),
        "{err}"
    );
    assert!(!err.contains(MATCHES), "{err}");
    Ok(())
}

/// When epoch 1 is wrapped to `author_seed_hex` and its key check is published,
/// `doctor` unwraps and matches epoch 1 both headless (no `HIPPIUS_MEM_MNEMONIC`)
/// and when an unrelated valid `HIPPIUS_MEM_MNEMONIC` is exported in the shell.
#[test]
fn doctor_matches_rotated_epoch_key_check_with_or_without_unrelated_mnemonic() -> anyhow::Result<()>
{
    use std::collections::BTreeSet;

    use hippius_mem_core::{
        FsBlobStore, Identity, MemberKey, NetworkPrefix, SecretKey, Sr25519Signer, TeamManifest,
        key_check_key, provision_team_key, publish_manifest,
    };
    use zeroize::Zeroizing;

    const UNRELATED_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

    let home = tempfile::tempdir()?;
    let blob = FsBlobStore::new(home.path().join("vault"));
    let founder = Sr25519Signer::from_seed_with_prefix(&[5_u8; 32], NetworkPrefix::HIPPIUS)?;
    let machine = Sr25519Signer::from_seed_with_prefix(&[0xcd; 32], NetworkPrefix::HIPPIUS)?;
    let machine_id = Identity::from_seed(Zeroizing::new([0xcd; 32]), NetworkPrefix::HIPPIUS)?;
    let member = MemberKey::create_signed(&machine, &machine_id);
    let manifest = TeamManifest::create_signed(
        &founder,
        "trial".to_owned(),
        BTreeSet::from([member.ss58.clone()]),
        0,
    );
    tokio::runtime::Runtime::new()?.block_on(async {
        publish_manifest(&blob, &manifest).await?;
        let epoch_1 = SecretKey::from_bytes([9_u8; 32]);
        provision_team_key(&blob, "trial", &epoch_1, 1, &[member], None, &founder).await?;
        anyhow::Ok(())
    })?;

    let publish = hippius_mem(home.path(), "ab", &["admin", "keycheck", "publish"])?;
    assert!(publish.status.success(), "{}", stderr(&publish));
    assert!(
        home.path()
            .join("vault")
            .join(key_check_key("trial", 1))
            .exists(),
        "admin keycheck publish must bootstrap epoch 1 from author_seed_hex and publish its check"
    );

    let headless = hippius_mem(home.path(), "ab", &["doctor"])?;
    let headless_err = stderr(&headless);
    assert!(headless.status.success(), "{headless_err}");
    assert!(headless_err.contains(MATCHES), "{headless_err}");

    let with_unrelated = support::binary()
        .arg("doctor")
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("HIPPIUS_MEM_CONFIG", home.path().join("hippius-mem.toml"))
        .env("HIPPIUS_MEM_STATE_DIR", home.path().join("state"))
        .env("HIPPIUS_MEM_CACHE_DIR", "off")
        .env("HIPPIUS_MEM_MNEMONIC", UNRELATED_PHRASE)
        .env("RUST_LOG", "info")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .output()?;
    let unrelated_err = stderr(&with_unrelated);
    assert!(
        with_unrelated.status.success(),
        "an unrelated HIPPIUS_MEM_MNEMONIC must not shadow author_seed_hex unwrap: {unrelated_err}"
    );
    assert!(unrelated_err.contains(MATCHES), "{unrelated_err}");
    Ok(())
}

/// A local vault has no bucket, no S3 key and nobody else writing to it, so
/// `doctor` neither lists blanks nor warns about an untrusted bucket.
#[test]
fn doctor_on_a_local_vault_leaves_the_bucket_out() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let doctor = hippius_mem(home.path(), "ab", &["doctor"])?;
    let err = stderr(&doctor);
    assert!(doctor.status.success(), "{err}");
    assert!(err.contains("storage: local"), "{err}");
    for absent in ["no founder pinned", "bucket: ", "access_key_id: "] {
        assert!(!err.contains(absent), "{absent}: {err}");
    }
    Ok(())
}


/// A mistyped `HIPPIUS_MEM_MNEMONIC` does not fail `--strict`: `author_seed_hex`
/// alone answers the member-key check.
#[test]
fn strict_passes_with_an_unusable_mnemonic() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let publish = hippius_mem(home.path(), "ab", &["admin", "keycheck", "publish"])?;
    assert!(publish.status.success(), "{}", stderr(&publish));

    let doctor = command(home.path(), &["doctor", "--strict"])
        .env("HIPPIUS_MEM_MNEMONIC", "not a phrase")
        .output()?;

    let err = stderr(&doctor);
    assert!(doctor.status.success(), "{err}");
    assert!(err.contains("ignoring HIPPIUS_MEM_MNEMONIC"), "{err}");
    Ok(())
}

/// `--strict` fails when a check could not read what it needs, and a plain run
/// names the check and passes.
///
/// Regression test: the member key checks passed over a failed read in silence.
#[cfg(unix)]
#[test]
fn strict_fails_when_a_member_key_check_cannot_read() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir()?;
    let publish = hippius_mem(home.path(), "ab", &["admin", "keycheck", "publish"])?;
    assert!(publish.status.success(), "{}", stderr(&publish));
    let clean = hippius_mem(home.path(), "ab", &["doctor", "--strict"])?;
    assert!(clean.status.success(), "{}", stderr(&clean));

    let member_keys = home.path().join("vault/trial/_memberkeys");
    std::fs::create_dir_all(&member_keys)?;
    std::fs::set_permissions(&member_keys, std::fs::Permissions::from_mode(0o000))?;
    if std::fs::read_dir(&member_keys).is_ok() {
        return Ok(()); // root ignores directory modes
    }
    let plain = hippius_mem(home.path(), "ab", &["doctor"])?;
    let strict = hippius_mem(home.path(), "ab", &["doctor", "--strict"])?;
    std::fs::set_permissions(&member_keys, std::fs::Permissions::from_mode(0o700))?;

    let err = stderr(&plain);
    assert!(plain.status.success(), "{err}");
    assert!(
        err.contains("could not run the post-quantum member key check"),
        "{err}"
    );
    assert!(!strict.status.success(), "{}", stderr(&strict));
    Ok(())
}
