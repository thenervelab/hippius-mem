//! `hippius-mem mint-token --out`: an output file that cannot be written is
//! refused before any console call, so no sub-token is minted that the
//! command could not then store.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use crate::support;

/// The console URL points at a closed loopback port: the old order (sign in,
/// mint, then open the file) fails there with a connection error, the new
/// order fails on the existing file first and never reaches the console.
#[test]
fn mint_token_refuses_an_existing_out_file_before_minting() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempfile::TempDir::new()?;
    let out = tmp.path().join("creds.toml");
    std::fs::write(&out, "keep me")?;
    let output = support::binary()
        .args([
            "mint-token",
            "--bucket",
            "team-bucket",
            "--name",
            "ci",
            "--out",
        ])
        .arg(&out)
        .env("HOME", tmp.path())
        .env("HIPPIUS_MEM_API_TOKEN", "fake-api-token")
        .env("HIPPIUS_MEM_CONSOLE_URL", "http://127.0.0.1:1")
        .env("HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL", "1")
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("already exists"), "{stderr}");
    assert!(!stderr.contains("fake-api-token"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&out)?, "keep me");
    Ok(())
}
