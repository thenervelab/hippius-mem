//! The edit hook's `taste_lang_key` must name the same language as
//! `hippius_mem_core::taste::language_for_path` for every file.
//!
//! The hook keys its once-per-session taste seen-list by that name, so a
//! mismatch either asks the daemon for a language it never detects (wasted
//! lookups) or treats two languages as one (taste never delivered for the
//! second). The two tables live in different languages with nothing else
//! keeping them in step: this test compares them statically (every case arm
//! of the bash function against `LANGUAGE_EXTENSIONS` / `LANGUAGE_FILENAMES`,
//! both directions) and dynamically (the extracted function run by bash over
//! sample paths, including well-known names and the single-dot dotfile rule).

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use hippius_mem_core::taste::{LANGUAGE_EXTENSIONS, LANGUAGE_FILENAMES, language_for_path};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// What `taste_lang_key` prints for a file with no detected language.
const NO_LANGUAGE: &str = "_none";

/// The committed preflight hook, the same file `hippius-mem init` installs.
fn preflight_hook() -> Result<String, Box<dyn std::error::Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../.claude/hooks/hippius-mem-recall-preflight.sh");
    Ok(std::fs::read_to_string(path)?)
}

/// The source of `taste_lang_key() { ... }`, through its closing `}` line.
fn taste_lang_key_source(hook: &str) -> Result<&str, Box<dyn std::error::Error>> {
    let start = hook
        .find("taste_lang_key() {")
        .ok_or("taste_lang_key() not found in the preflight hook")?;
    let len = hook[start..]
        .find("\n}\n")
        .ok_or("taste_lang_key() has no closing brace line")?;
    Ok(&hook[start..start + len + 3])
}

/// The `printf '<lang>'` case arms of `taste_lang_key`, split into
/// `*.ext` patterns (keyed by extension) and literal file-name patterns.
/// Glob patterns other than `*.ext` (the dotfile and fallback arms) are
/// covered by the dynamic test instead.
struct BashTable {
    extensions: BTreeMap<String, String>,
    filenames: BTreeMap<String, String>,
    dockerfile_prefix: Option<String>,
}

fn parse_bash_table(function: &str) -> Result<BashTable, Box<dyn std::error::Error>> {
    let mut table = BashTable {
        extensions: BTreeMap::new(),
        filenames: BTreeMap::new(),
        dockerfile_prefix: None,
    };
    for line in function.lines() {
        let Some((patterns, action)) = line.trim().split_once(')') else {
            continue;
        };
        let Some(lang) = action
            .trim()
            .strip_prefix("printf '")
            .and_then(|rest| rest.split_once('\''))
            .map(|(lang, _)| lang)
        else {
            continue;
        };
        if lang == NO_LANGUAGE {
            continue;
        }
        for pattern in patterns.split('|').map(str::trim) {
            let previous = if let Some(ext) = pattern.strip_prefix("*.") {
                assert!(
                    !ext.contains(['*', '?', '[']),
                    "unexpected glob in hook pattern `{pattern}`"
                );
                table.extensions.insert(ext.to_owned(), lang.to_owned())
            } else if pattern == "dockerfile.*" {
                table.dockerfile_prefix.replace(lang.to_owned())
            } else {
                assert!(
                    !pattern.contains(['*', '?', '[']),
                    "unexpected glob in hook pattern `{pattern}`"
                );
                table.filenames.insert(pattern.to_owned(), lang.to_owned())
            };
            assert!(
                previous.is_none(),
                "hook pattern `{pattern}` is listed twice"
            );
        }
    }
    Ok(table)
}

fn rust_table(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|&(key, lang)| (key.to_owned(), lang.to_owned()))
        .collect()
}

#[test]
fn hook_language_table_matches_the_rust_tables() -> TestResult {
    let hook = preflight_hook()?;
    let table = parse_bash_table(taste_lang_key_source(&hook)?)?;
    assert_eq!(
        table.extensions,
        rust_table(LANGUAGE_EXTENSIONS),
        "taste_lang_key's extensions drifted from taste::LANGUAGE_EXTENSIONS"
    );
    assert_eq!(
        table.filenames,
        rust_table(LANGUAGE_FILENAMES),
        "taste_lang_key's file names drifted from taste::LANGUAGE_FILENAMES"
    );
    assert_eq!(
        table.dockerfile_prefix.as_deref(),
        language_for_path("Dockerfile.prod"),
        "taste_lang_key's `dockerfile.*` arm drifted from language_for_path"
    );
    Ok(())
}

/// Sample paths run through both implementations: every table entry in
/// several spellings, plus the edge cases each side special-cases.
fn sample_paths() -> Vec<String> {
    let mut paths = Vec::new();
    for &(ext, _) in LANGUAGE_EXTENSIONS {
        paths.push(format!("/repo/src/file.{ext}"));
        paths.push(format!("/repo/src/FILE.{}", ext.to_ascii_uppercase()));
        paths.push(format!("/repo/archive.tar.{ext}"));
        // A single-dot dotfile has no extension on either side.
        paths.push(format!("/repo/.{ext}"));
        // A dotfile with a second dot does have one.
        paths.push(format!("/repo/.config.{ext}"));
    }
    for &(name, _) in LANGUAGE_FILENAMES {
        paths.push(format!("/repo/{name}"));
        paths.push(format!("/repo/sub/{}", name.to_ascii_uppercase()));
        paths.push(format!("/repo/{name}.unknownext"));
    }
    for extra in [
        "/repo/Dockerfile",
        "/repo/deploy/Dockerfile.prod",
        "/repo/dockerfile.dev.yml",
        "/repo/Makefile",
        "/repo/GNUmakefile",
        "/repo/CMakeLists.txt",
        "/repo/.gitignore",
        "/repo/.eslintrc.json",
        "/repo/.sh",
        "/repo/README",
        "/repo/trailing.",
        "/repo/dir.d/file",
        "/repo/src/",
        "/repo/x.unknownext",
    ] {
        paths.push(extra.to_owned());
    }
    paths
}

fn tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn hook_taste_lang_key_agrees_with_language_for_path() -> TestResult {
    // The hook lowercases with jq and degrades to a visible pass without it, so
    // both are required for the function to mean anything.
    if !tool_available("bash") || !tool_available("jq") {
        writeln!(
            std::io::stderr(),
            "skipping: bash and jq are required to run taste_lang_key"
        )?;
        return Ok(());
    }
    let hook = preflight_hook()?;
    let script = format!(
        "{}\nwhile IFS= read -r p; do taste_lang_key \"$p\"; printf '\\n'; done\n",
        taste_lang_key_source(&hook)?
    );
    let paths = sample_paths();
    let mut child = Command::new("bash")
        .args(["-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = child.stdin.take().ok_or("bash stdin was not piped")?;
        for path in &paths {
            writeln!(stdin, "{path}")?;
        }
    }
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "bash failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    let keys: Vec<&str> = stdout.lines().collect();
    assert_eq!(keys.len(), paths.len(), "one key per sample path");

    let mismatches: Vec<String> = paths
        .iter()
        .zip(&keys)
        .filter_map(|(path, &hook_key)| {
            let rust_key = language_for_path(path).unwrap_or(NO_LANGUAGE);
            (rust_key != hook_key).then(|| format!("{path}: rust `{rust_key}`, hook `{hook_key}`"))
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "taste_lang_key disagrees with language_for_path:\n{}",
        mismatches.join("\n")
    );
    Ok(())
}
