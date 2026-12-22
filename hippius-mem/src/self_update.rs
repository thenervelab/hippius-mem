//! `hippius-mem self-update`: replace this binary with a signed release.
//!
//! The command only runs when someone asks for it; nothing updates in the
//! background. It refuses to touch a binary it did not install the way the
//! installer does: a Homebrew install is told to run `brew upgrade`, a
//! `cargo install` (the installer's source path) to rebuild, and a binary in
//! a Cargo `target/` directory to leave alone.
//!
//! An update:
//!
//! 1. reads the release (the latest, or `--version`) from GitHub;
//! 2. downloads `checksums.txt`, `checksums.txt.sig` and this platform's
//!    archive, and refuses unless the ML-DSA-87 signature verifies under a
//!    key compiled into this binary and the archive's SHA-256 is the signed
//!    one ([`hippius_mem_core::release_sig`]);
//! 3. unpacks only the binary and checks it runs and reports the release's
//!    version within a minute;
//! 4. swaps it in with a rename (the path never goes missing) and keeps the
//!    old binary next to it as `<name>.previous`;
//! 5. restarts the `serve` daemon if one is installed, then runs
//!    `doctor --offline`. A failed restart, or a doctor that fails or takes over a
//!    minute when the old binary passed doctor, puts the old binary back. If
//!    the daemon then does not restart either, the error says so.
//!
//! `--rollback` swaps `<name>.previous` back in; running it twice undoes it.
//!
//! Downloads and unpacking use the system `curl` and `tar`, the same tools
//! `scripts/install.sh` needs. They are trusted for nothing: `tar` reads the
//! archive from the bytes that were checked against the signed list, not from
//! the downloaded file, and the scratch directories are private (mode 0700)
//! with random names.
//!
//! The release notes are not signed: they come from the GitHub API. What is
//! printed of them is stripped of control characters, marked as unsigned, and
//! indented apart from this command's own output; the release link is built
//! here from the version.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use hippius_mem::update_notice::{self, Version};
use hippius_mem_core::release_sig::{self, CHECKSUMS_FILE, SIGNATURE_FILE};

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};

const USAGE: &str = "\
hippius-mem self-update — install a signed release in place of this binary

Usage:
  hippius-mem self-update [--version <x.y.z>] [--allow-downgrade]
  hippius-mem self-update --check [--json]
  hippius-mem self-update --rollback

Options:
  --check              Show the installed and latest versions; change nothing
  --json               With --check, print the result as JSON
  --version <x.y.z>    Install this release instead of the latest
  --allow-downgrade    Allow --version to name an older release
  --rollback           Put back the binary the last update replaced
  -h, --help           Print this help message

Only prebuilt binaries placed by an installer are updated in place. Homebrew and
source installs are told the command to run instead. Every release is checked
against its ML-DSA-87 signature before anything is unpacked.
";

const REPO: &str = "thenervelab/hippius-mem";
const API_RELEASES: &str = "https://api.github.com/repos/thenervelab/hippius-mem/releases";
const DOWNLOADS: &str = "https://github.com/thenervelab/hippius-mem/releases/download";
/// Largest file `curl` may download: far above a release archive.
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
/// At most this many lines of the (unsigned) upgrading notes are printed.
const MAX_NOTE_LINES: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    Update {
        version: Option<String>,
        allow_downgrade: bool,
    },
    Check {
        json: bool,
    },
    Rollback,
}

/// Parse the arguments; `Ok(None)` means help was asked for.
fn parse_args(args: &[String]) -> anyhow::Result<Option<Action>> {
    let mut check = false;
    let mut json = false;
    let mut rollback = false;
    let mut version = None;
    let mut allow_downgrade = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--version")? {
            version = Some(v.trim_start_matches('v').to_owned());
            continue;
        }
        match arg.as_str() {
            "--check" => check = true,
            "--json" => json = true,
            "--rollback" => rollback = true,
            "--allow-downgrade" => allow_downgrade = true,
            other => bail!(
                "unknown self-update argument `{}`; see `hippius-mem self-update --help`",
                scrub_flag_value(other)
            ),
        }
    }
    let modes = usize::from(check) + usize::from(rollback) + usize::from(version.is_some());
    if modes > 1 {
        bail!("--check, --rollback and --version cannot be combined");
    }
    if json && !check {
        bail!("--json only applies with --check");
    }
    if allow_downgrade && version.is_none() {
        bail!("--allow-downgrade only applies with --version");
    }
    if version
        .as_deref()
        .is_some_and(|v| Version::parse(v).is_none())
    {
        bail!("--version takes a release version such as 0.12.0");
    }
    Ok(Some(if check {
        Action::Check { json }
    } else if rollback {
        Action::Rollback
    } else {
        Action::Update {
            version,
            allow_downgrade,
        }
    }))
}

/// How the running binary was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InstallKind {
    /// Unpacked by `scripts/install.sh` (or by an earlier `self-update`).
    Prebuilt,
    /// Under a Homebrew prefix.
    Homebrew,
    /// In `$CARGO_HOME/bin`: `install.sh --from-source` / `--update`.
    Cargo,
    /// Inside a Cargo `target/` directory.
    DevBuild,
}

fn classify(exe: &Path, cargo_bin: Option<&Path>) -> InstallKind {
    let text = exe.to_string_lossy();
    let homebrew = ["/Cellar/", "/opt/homebrew/", "/home/linuxbrew/.linuxbrew/"]
        .iter()
        .any(|marker| text.contains(marker));
    if homebrew {
        InstallKind::Homebrew
    } else if cargo_bin.is_some_and(|dir| exe.parent() == Some(dir)) {
        InstallKind::Cargo
    } else if is_cargo_output(exe) {
        InstallKind::DevBuild
    } else {
        InstallKind::Prebuilt
    }
}

/// Whether `exe` sits in a Cargo output directory: `target/<profile>/` or
/// `target/<triple>/<profile>/`, or any directory Cargo has built into (it
/// holds `.fingerprint/`), which covers a custom `CARGO_TARGET_DIR`.
fn is_cargo_output(exe: &Path) -> bool {
    const PROFILES: [&str; 3] = ["debug", "release", "dist"];
    let dirs: Vec<&std::ffi::OsStr> = exe
        .parent()
        .map(|p| {
            p.components()
                .map(std::path::Component::as_os_str)
                .collect()
        })
        .unwrap_or_default();
    let in_target = dirs.iter().enumerate().any(|(i, dir)| {
        *dir == "target"
            && dirs[i + 1..]
                .iter()
                .take(2)
                .any(|d| PROFILES.iter().any(|p| d == p))
    });
    in_target
        || exe
            .parent()
            .is_some_and(|p| p.join(".fingerprint").is_dir())
}

/// What to tell someone whose install `self-update` will not replace.
fn instead(kind: &InstallKind) -> Option<&'static str> {
    match kind {
        InstallKind::Prebuilt => None,
        InstallKind::Homebrew => Some(
            "this binary was installed by Homebrew; update it with `brew upgrade thenervelab/tap/hippius-mem`",
        ),
        InstallKind::Cargo => Some(
            "this binary was built from source; get the latest release by running the installer again \
             (`mkdir -p ~/.cache/hippius-mem && curl -fsSL https://raw.githubusercontent.com/thenervelab/hippius-mem/main/scripts/install.sh -o ~/.cache/hippius-mem/install.sh && sh ~/.cache/hippius-mem/install.sh --no-init-here`; \
             without --no-init-here it also runs `hippius-mem init` in the current directory). \
             Add --from-source to build the unreleased main branch instead, \
             or run `sh scripts/install.sh --update` inside a local clone",
        ),
        InstallKind::DevBuild => Some(
            "this binary is a development build in a Cargo target directory; rebuild it instead",
        ),
    }
}

/// The release archive for this platform, as cargo-dist names it.
fn artifact_name() -> Option<&'static str> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("hippius-mem-aarch64-apple-darwin.tar.xz")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("hippius-mem-lean-x86_64-apple-darwin.tar.xz")
    } else if cfg!(all(
        target_os = "linux",
        target_env = "gnu",
        target_arch = "x86_64"
    )) {
        Some("hippius-mem-x86_64-unknown-linux-gnu.tar.xz")
    } else if cfg!(all(
        target_os = "linux",
        target_env = "gnu",
        target_arch = "aarch64"
    )) {
        Some("hippius-mem-aarch64-unknown-linux-gnu.tar.xz")
    } else {
        None
    }
}

/// A published release. Its tag and page are derived from the version, never
/// taken from the API: releases are tagged `v{VERSION}`, and a `v*` tag is the
/// only kind the release pipeline signs.
#[derive(Debug, Clone)]
struct Release {
    version: Version,
    /// The release body from the GitHub API. Not signed.
    notes: String,
    /// Whether GitHub's API confirmed the release exists. Without the API
    /// (rate limit) a version asked for is taken on trust, so a missing
    /// checksum list may mean there is no such release.
    confirmed: bool,
}

impl Release {
    fn tag(&self) -> String {
        format!("v{}", self.version)
    }

    fn page_url(&self) -> String {
        format!("https://github.com/{REPO}/releases/tag/{}", self.tag())
    }
}

/// The version a GitHub release page URL names, if `url` is exactly this
/// repository's `releases/tag/v{VERSION}` page.
fn version_from_release_page(url: &str) -> Option<Version> {
    let tag = url.strip_prefix(&format!("https://github.com/{REPO}/releases/tag/"))?;
    Version::parse(tag.strip_prefix('v')?)
}

/// Where releases come from. `GitHub` in the binary; a directory in tests.
trait Source {
    /// The latest release, or the one for `version`.
    fn release(&self, version: Option<&str>, scratch: &Path) -> anyhow::Result<Release>;
    /// Download `name` from `release` into `dest`. `Ok(false)` when the
    /// release has no such file.
    fn asset(&self, release: &Release, name: &str, dest: &Path) -> anyhow::Result<bool>;
}

/// The `serve` daemon. Injected so tests need no service manager.
trait Daemon {
    /// Whether a daemon is installed and answering `/health` now.
    fn running(&self) -> bool;
    /// Restart it on the binary now on disk.
    fn restart(&self) -> anyhow::Result<()>;
    /// Whether the service is installed and a daemon answers on its port
    /// without proving this user's token: one `self-update` leaves alone,
    /// which may still run the old binary.
    fn unproven(&self) -> bool {
        false
    }
}

/// GitHub releases, fetched with the system `curl`.
struct GitHub {
    /// `curl` limits: `[retries, connect timeout, total timeout]` in seconds.
    limits: [&'static str; 3],
}

impl GitHub {
    /// For an update: patient, since an archive is large and someone is
    /// waiting for it.
    const INSTALL: Self = Self {
        limits: ["2", "15", "900"],
    };
    /// For a lookup (`--check`, the daemon's background lookup): one small
    /// JSON file, so give up quickly.
    const LOOKUP: Self = Self {
        limits: ["0", "10", "20"],
    };

    /// `curl` with the protocol restrictions and this source's limits.
    fn curl(&self) -> Command {
        let [retries, connect, total] = self.limits;
        let mut curl = Command::new("curl");
        curl.args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"])
            .args([
                "-sS",
                "--retry",
                retries,
                "--connect-timeout",
                connect,
                "--max-time",
                total,
            ])
            .stdin(Stdio::null());
        curl
    }

    /// `curl` `url` into `dest`; returns the HTTP status.
    fn fetch(&self, url: &str, dest: &Path, accept: &str) -> anyhow::Result<u16> {
        let output = self
            .curl()
            .arg("-L")
            .args(["--max-filesize", &MAX_DOWNLOAD_BYTES.to_string()])
            .args([
                "-H",
                &format!("Accept: {accept}"),
                "-w",
                "%{http_code}",
                "-o",
            ])
            .arg(dest)
            .arg(url)
            .output()
            .context("could not run `curl`; self-update needs curl, as the installer does")?;
        if !output.status.success() {
            bail!(
                "downloading {url} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .with_context(|| format!("curl reported no HTTP status for {url}"))
    }

    /// Where `url` redirects to, without following it.
    fn redirect_target(&self, url: &str) -> anyhow::Result<Option<String>> {
        let sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let output = self
            .curl()
            .args(["-o", sink, "-w", "%{redirect_url}"])
            .arg(url)
            .output()
            .context("could not run `curl`; self-update needs curl, as the installer does")?;
        if !output.status.success() {
            bail!(
                "requesting {url} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let target = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!target.is_empty()).then_some(target))
    }

    /// The release when the API refuses to answer (its anonymous rate limit
    /// is 60 requests an hour per address): the version asked for, or the one
    /// the `releases/latest` page redirects to. There are no notes then.
    fn release_without_api(&self, version: Option<&str>) -> anyhow::Result<Release> {
        let version_was_redirect = version.is_none();
        let version = if let Some(v) = version {
            Version::parse(v).with_context(|| format!("`{v}` is not a version"))?
        } else {
            let page = format!("https://github.com/{REPO}/releases/latest");
            self.redirect_target(&page)?
                .as_deref()
                .and_then(version_from_release_page)
                .with_context(|| {
                    format!(
                        "GitHub's API refused the lookup (rate limit?), and {page} did not \
                         redirect to a release"
                    )
                })?
        };
        Ok(Release {
            version,
            notes: String::new(),
            confirmed: version_was_redirect,
        })
    }
}

#[derive(serde::Deserialize)]
struct ApiRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
}

impl Source for GitHub {
    fn release(&self, version: Option<&str>, scratch: &Path) -> anyhow::Result<Release> {
        let url = version.map_or_else(
            || format!("{API_RELEASES}/latest"),
            |v| format!("{API_RELEASES}/tags/v{v}"),
        );
        let dest = scratch.join("release.json");
        match self.fetch(&url, &dest, "application/vnd.github+json")? {
            200 => {}
            404 => match version {
                Some(v) => bail!("{REPO} has no release v{v}"),
                None => bail!("{REPO} has no published release"),
            },
            403 | 429 => return self.release_without_api(version),
            status => bail!("GitHub answered HTTP {status} for {url}"),
        }
        let bytes = std::fs::read(&dest).with_context(|| format!("reading {}", dest.display()))?;
        let api: ApiRelease = serde_json::from_slice(&bytes)
            .context("GitHub's release description is not valid JSON")?;
        let version = Version::parse(&api.tag_name)
            .with_context(|| format!("release tag {:?} is not a version", api.tag_name))?;
        Ok(Release {
            version,
            notes: api.body.unwrap_or_default(),
            confirmed: true,
        })
    }

    fn asset(&self, release: &Release, name: &str, dest: &Path) -> anyhow::Result<bool> {
        let url = format!("{DOWNLOADS}/{}/{name}", release.tag());
        match self.fetch(&url, dest, "application/octet-stream")? {
            200 => Ok(true),
            404 => Ok(false),
            status => bail!("GitHub answered HTTP {status} for {url}"),
        }
    }
}

struct ServiceDaemon {
    home: Option<PathBuf>,
}

impl Daemon for ServiceDaemon {
    #[cfg(feature = "http-mcp")]
    fn running(&self) -> bool {
        self.home
            .as_deref()
            .is_some_and(crate::setup::daemon_running)
    }

    #[cfg(feature = "http-mcp")]
    fn restart(&self) -> anyhow::Result<()> {
        match &self.home {
            Some(home) => crate::setup::restart_daemon(home),
            None => Ok(()),
        }
    }

    #[cfg(feature = "http-mcp")]
    fn unproven(&self) -> bool {
        self.home
            .as_deref()
            .is_some_and(crate::setup::daemon_unproven)
    }

    #[cfg(not(feature = "http-mcp"))]
    fn running(&self) -> bool {
        let _ = &self.home;
        false
    }

    #[cfg(not(feature = "http-mcp"))]
    fn restart(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// The binary being updated and what it is.
struct Target {
    exe: PathBuf,
    current: Version,
    artifact: &'static str,
    /// Longest wait for each check of a binary ([`CHECK_LIMIT`]).
    check_limit: Duration,
}

/// A scratch directory, removed on drop.
struct Staging(PathBuf);

impl Staging {
    /// Next to the binary: the same filesystem, so the final rename is atomic.
    fn new(exe: &Path) -> anyhow::Result<Self> {
        let parent = exe.parent().context("the binary has no parent directory")?;
        sweep_stale_staging(parent, STALE_STAGING_AGE);
        Self::create(parent, STAGING_PREFIX).with_context(|| {
            format!(
                "cannot write next to {} (is its directory writable?)",
                exe.display()
            )
        })
    }

    /// In the system temp directory, for lookups that install nothing.
    fn temp() -> anyhow::Result<Self> {
        Self::create(&std::env::temp_dir(), "hippius-mem-check")
    }

    /// A new directory `<prefix>.<random>` in `parent`, readable by this user
    /// only. The temp directory is shared with every local user: a name they
    /// could predict, they could create first, and an existing directory is
    /// never reused or removed here.
    fn create(parent: &Path, prefix: &str) -> anyhow::Result<Self> {
        let mut suffix = [0_u8; 8];
        getrandom::fill(&mut suffix)
            .map_err(|err| anyhow::anyhow!("the OS random source failed: {err}"))?;
        let dir = parent.join(format!(
            "{prefix}.{}",
            hippius_mem_core::hex::encode(suffix)
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .with_context(|| format!("creating {} failed", dir.display()))?;
        Ok(Self(dir))
    }
}

/// Name prefix of the scratch directories `Staging::new` makes next to the
/// binary.
const STAGING_PREFIX: &str = ".hippius-mem-update";

/// Old enough that no update still running owns it: an update's downloads
/// time out after 15 minutes.
const STALE_STAGING_AGE: std::time::Duration = std::time::Duration::from_hours(1);

/// Remove scratch directories an interrupted update left next to the binary.
/// Each has a random name, so a later run never reuses or replaces one. Only
/// this tool's own names (`<prefix>.<16 hex>`) that are real directories, not
/// links, and at least `min_age` old are removed; errors are ignored, since a
/// leftover costs only disk space.
fn sweep_stale_staging(parent: &Path, min_age: std::time::Duration) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(suffix) = name
            .to_str()
            .and_then(|n| n.strip_prefix(STAGING_PREFIX))
            .and_then(|n| n.strip_prefix('.'))
        else {
            continue;
        };
        if suffix.len() != 16 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let path = entry.path();
        let old_dir = std::fs::symlink_metadata(&path).is_ok_and(|meta| {
            meta.is_dir()
                && meta
                    .modified()
                    .ok()
                    .and_then(|at| at.elapsed().ok())
                    .is_some_and(|age| age >= min_age)
        });
        if old_dir {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `<exe>.previous`: the binary the last update replaced.
fn previous_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".previous");
    exe.with_file_name(name)
}

/// Put `new` at `exe` and the old `exe` at `<exe>.previous`. `exe` is
/// replaced by one rename, so it never goes missing. `new` may be
/// `<exe>.previous` itself, which swaps the two.
///
/// An install either completes or leaves `exe` as it was; only a failure to
/// save the old binary during a swap back can leave it under a hidden name,
/// which the error then gives.
fn install_keeping_previous(exe: &Path, new: &Path) -> anyhow::Result<()> {
    let previous = previous_path(exe);
    let swapping_back = new == previous;
    if !swapping_back && std::fs::symlink_metadata(&previous).is_ok_and(|m| !m.is_file()) {
        bail!(
            "{} is in the way: it is not a regular file. Move it and run self-update again",
            previous.display()
        );
    }
    let mut keep_name = std::ffi::OsString::from(".");
    keep_name.push(exe.file_name().unwrap_or_default());
    keep_name.push(format!(".keep.{}", std::process::id()));
    let keep = exe.with_file_name(keep_name);
    let _ = std::fs::remove_file(&keep);
    if std::fs::hard_link(exe, &keep).is_err() {
        std::fs::copy(exe, &keep)
            .with_context(|| format!("keeping a copy of {} failed", exe.display()))?;
    }
    if let Err(err) = std::fs::rename(new, exe) {
        let _ = std::fs::remove_file(&keep);
        return Err(err).with_context(|| format!("replacing {} failed", exe.display()));
    }
    if let Err(err) = std::fs::rename(&keep, &previous) {
        if !swapping_back && std::fs::rename(&keep, exe).is_ok() {
            return Err(err).with_context(|| {
                format!(
                    "saving the old binary as {} failed; nothing was changed",
                    previous.display()
                )
            });
        }
        return Err(err).with_context(|| {
            format!(
                "{} was replaced, but the old binary could not be saved as {}; it is at {}",
                exe.display(),
                previous.display(),
                keep.display()
            )
        });
    }
    Ok(())
}

/// How long a binary may take to answer `--version` or `doctor --offline`. Both
/// take well under a second; the first run of a new binary can wait on the
/// system's malware scan.
const CHECK_LIMIT: Duration = Duration::from_mins(1);

/// Run `command` and return its output, or kill it and fail once `limit` passes.
/// For a command that prints less than a pipe holds.
fn output_within(mut command: Command, limit: Duration) -> std::io::Result<Output> {
    let started = Instant::now();
    let mut child = command.stdin(Stdio::null()).spawn()?;
    while child.try_wait()?.is_none() {
        if started.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no answer within {} s", limit.as_secs()),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output()
}

/// The version a binary reports with `--version`, which must succeed within
/// `limit`.
fn reported_version(bin: &Path, limit: Duration) -> anyhow::Result<Version> {
    let mut command = Command::new(bin);
    command.arg("--version").stdout(Stdio::piped());
    let output = output_within(command, limit)
        .with_context(|| format!("running {} --version failed", bin.display()))?;
    if !output.status.success() {
        bail!(
            "{} does not run here: --version ended with {}",
            bin.display(),
            output.status
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .strip_prefix("hippius-mem ")
        .and_then(Version::parse)
        .with_context(|| format!("{} --version printed `{}`", bin.display(), text.trim()))
}

/// Whether `bin doctor --offline` passes within `limit`.
fn doctor_passes(bin: &Path, limit: Duration) -> bool {
    let mut command = Command::new(bin);
    command
        .args(["doctor", "--offline"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    output_within(command, limit).is_ok_and(|output| output.status.success())
}

/// Download one release file into `staging`, or explain its absence.
fn fetch(
    source: &dyn Source,
    release: &Release,
    staging: &Path,
    name: &str,
) -> anyhow::Result<Vec<u8>> {
    let dest = staging.join(name);
    if !source.asset(release, name, &dest)? {
        if name == SIGNATURE_FILE || name == CHECKSUMS_FILE {
            if !release.confirmed {
                bail!(
                    "found no {name} for {}: there is no such release, or it is not signed \
                     (GitHub's API did not answer, so the two cannot be told apart)",
                    release.tag()
                );
            }
            bail!(
                "{} is not signed (releases before 0.12.0 are not); install it with scripts/install.sh instead",
                release.tag()
            );
        }
        bail!("{} has no {name}", release.tag());
    }
    std::fs::read(&dest).with_context(|| format!("reading {}", dest.display()))
}

/// Download, verify and unpack the release's binary; returns its path.
fn fetch_verified_binary(
    source: &dyn Source,
    keys: &[&[u8]],
    release: &Release,
    artifact: &str,
    staging: &Path,
) -> anyhow::Result<PathBuf> {
    let list = fetch(source, release, staging, CHECKSUMS_FILE)?;
    let signature = fetch(source, release, staging, SIGNATURE_FILE)?;
    let checksums = release_sig::verified_checksums_with(keys, &list, &signature)
        .with_context(|| format!("refusing {}", release.tag()))?;
    let archive = fetch(source, release, staging, artifact)?;
    checksums
        .check(artifact, &archive)
        .with_context(|| format!("refusing {}", release.tag()))?;
    unpack_binary(&archive, artifact, staging)
}

/// Unpack the binary from `archive`, the bytes whose hash was checked, into
/// `staging`. `tar` reads them on stdin: the downloaded file is not read
/// again, so replacing it after the check changes nothing.
fn unpack_binary(archive: &[u8], artifact: &str, staging: &Path) -> anyhow::Result<PathBuf> {
    let inner = artifact.trim_end_matches(".tar.xz");
    let member = format!("{inner}/hippius-mem");
    let mut tar = Command::new("tar")
        .args(["-xJf", "-", "-C"])
        .arg(staging)
        .arg(&member)
        .stdin(Stdio::piped())
        .spawn()
        .context("could not run `tar`")?;
    // A write error means tar exited early; its status below says why.
    let fed = tar.stdin.take().map(|mut stdin| stdin.write_all(archive));
    let status = tar.wait().context("waiting for `tar` failed")?;
    if !status.success() {
        bail!("tar could not unpack {artifact} (is xz installed?)");
    }
    if let Some(Err(err)) = fed
        && !feeding_ended_harmlessly(&err)
    {
        return Err(err).with_context(|| format!("feeding {artifact} to tar failed"));
    }
    let bin = staging.join(&member);
    let meta =
        std::fs::symlink_metadata(&bin).with_context(|| format!("{artifact} has no {member}"))?;
    if !meta.is_file() {
        bail!("{member} in {artifact} is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(bin)
}

/// A `tar` that exits successfully may stop reading once it has the member
/// and the end-of-archive marker, and the rest of the write then fails with a
/// broken pipe. That is not a failure: the unpacked binary is still checked
/// below and must report the release's version before it is installed.
fn feeding_ended_harmlessly(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::BrokenPipe
}

/// Undo a swap after a failed restart or doctor run, and restart the daemon
/// again if it was running before the update.
fn roll_back_after(
    target: &Target,
    daemon: &dyn Daemon,
    daemon_was_running: bool,
    why: &str,
) -> anyhow::Error {
    let previous = previous_path(&target.exe);
    match install_keeping_previous(&target.exe, &previous) {
        Ok(()) => {
            let back = format!(
                "{why}; the previous binary ({}) is back in place",
                target.current
            );
            match daemon_was_running.then(|| daemon.restart()) {
                Some(Err(err)) => anyhow::anyhow!(
                    "{back}, but the serve daemon did not restart on it either and may be down: \
                     {err:#}. Start it with `hippius-mem install --agent <client>`"
                ),
                _ => anyhow::anyhow!("{back}"),
            }
        }
        Err(err) => anyhow::anyhow!(
            "{why}, and putting the previous binary back failed: {err:#}. It is at {}",
            previous.display()
        ),
    }
}

fn update(
    target: &Target,
    source: &dyn Source,
    daemon: &dyn Daemon,
    keys: &[&[u8]],
    version: Option<&str>,
    allow_downgrade: bool,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let staging = Staging::new(&target.exe)?;
    let release = source.release(version, &staging.0)?;
    if release.version == target.current {
        writeln!(out, "hippius-mem {} is already installed.", target.current)?;
        return Ok(());
    }
    if release.version < target.current {
        if version.is_none() {
            writeln!(
                out,
                "hippius-mem {} is newer than the latest release ({}); nothing to do.",
                target.current, release.version
            )?;
            return Ok(());
        }
        if !allow_downgrade {
            bail!(
                "{} is older than the installed {}; add --allow-downgrade to install it anyway",
                release.version,
                target.current
            );
        }
    }
    writeln!(
        out,
        "Updating hippius-mem {} -> {}",
        target.current, release.version
    )?;

    let new_bin = fetch_verified_binary(source, keys, &release, target.artifact, &staging.0)?;
    writeln!(out, "  signature and checksum verified (ML-DSA-87)")?;
    let reported = reported_version(&new_bin, target.check_limit)?;
    if reported != release.version {
        bail!(
            "the {} binary reports version {reported}; refusing it",
            release.tag()
        );
    }

    let doctor_before = doctor_passes(&target.exe, target.check_limit);
    let daemon_was_running = daemon.running();
    install_keeping_previous(&target.exe, &new_bin)?;
    writeln!(out, "  installed {}", target.exe.display())?;

    if !daemon_was_running && daemon.unproven() {
        writeln!(
            out,
            "  a serve daemon answers on its port but did not prove it holds this user's token \
             (an older daemon, or one started with another token file), so it was not restarted \
             and may still run the old binary; restart it with `hippius-mem install --agent \
             <client>`"
        )?;
    } else if !daemon_was_running {
        writeln!(out, "  the serve daemon was not running; left it as it was")?;
    } else if let Err(err) = daemon.restart() {
        return Err(roll_back_after(
            target,
            daemon,
            daemon_was_running,
            &format!(
                "the serve daemon did not restart on {}: {err:#}",
                release.version
            ),
        ));
    } else {
        writeln!(out, "  restarted the serve daemon")?;
    }
    if doctor_passes(&target.exe, target.check_limit) {
        writeln!(out, "  doctor --offline passed")?;
    } else if doctor_before {
        return Err(roll_back_after(
            target,
            daemon,
            daemon_was_running,
            &format!(
                "`doctor --offline` fails on {} but passed before",
                release.version
            ),
        ));
    } else {
        writeln!(
            out,
            "  doctor --offline fails, as it did before the update; run `hippius-mem doctor`"
        )?;
    }

    writeln!(out, "Updated to hippius-mem {}.", release.version)?;
    if let Some(section) = upgrading_section(&release.notes) {
        writeln!(
            out,
            "\nUpgrading notes for {} from the GitHub release page (not covered by the signature):",
            release.version
        )?;
        for line in section.lines().take(MAX_NOTE_LINES) {
            writeln!(out, "  | {}", printable(line))?;
        }
        if section.lines().nth(MAX_NOTE_LINES).is_some() {
            writeln!(out, "  | (more on the release page)")?;
        }
    }
    writeln!(out, "\nRelease notes: {}", release.page_url())?;
    writeln!(out, "Undo with `hippius-mem self-update --rollback`.")?;
    Ok(())
}

fn rollback(target: &Target, daemon: &dyn Daemon, out: &mut dyn Write) -> anyhow::Result<()> {
    let previous = previous_path(&target.exe);
    if !previous.is_file() {
        bail!("there is no previous binary at {}", previous.display());
    }
    let restoring = reported_version(&previous, target.check_limit)?;
    let daemon_was_running = daemon.running();
    install_keeping_previous(&target.exe, &previous)?;
    writeln!(
        out,
        "Rolled back hippius-mem {} -> {restoring}.",
        target.current
    )?;
    if daemon_was_running {
        daemon.restart().with_context(|| {
            format!(
                "hippius-mem {restoring} is back in place, but the serve daemon did not restart on it; \
                 run `hippius-mem self-update --rollback` again to return to {}",
                target.current
            )
        })?;
        writeln!(out, "  restarted the serve daemon")?;
    }
    writeln!(
        out,
        "Run `hippius-mem self-update --rollback` again to undo."
    )?;
    Ok(())
}

/// `--check`, as text or (`json`) as one JSON object. With `record`, the result
/// is also kept there for the update notice, as the daemon's daily lookup would.
fn check(
    target: &Target,
    kind: &InstallKind,
    source: &dyn Source,
    record: Option<&Path>,
    json: bool,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let scratch = Staging::temp()?;
    let release = source.release(None, &scratch.0)?;
    if let Some(cache) = record {
        remember_latest(cache, &release.version);
    }
    let newer = release.version > target.current;
    if json {
        let how = newer.then(|| instead(kind).unwrap_or("run `hippius-mem self-update`"));
        let result = serde_json::json!({
            "installed": target.current.to_string(),
            "binary": target.exe.display().to_string(),
            "latest": release.version.to_string(),
            "release_url": release.page_url(),
            "update_available": newer,
            "how_to_update": how,
        });
        out.write_all(crate::cli::json_text(&result)?.as_bytes())?;
        return Ok(());
    }
    writeln!(
        out,
        "installed: {} ({})",
        target.current,
        target.exe.display()
    )?;
    writeln!(
        out,
        "latest:    {} ({})",
        release.version,
        release.page_url()
    )?;
    if !newer {
        writeln!(out, "Up to date.")?;
    } else if let Some(advice) = instead(kind) {
        writeln!(out, "An update is available: {advice}.")?;
    } else {
        writeln!(
            out,
            "An update is available: run `hippius-mem self-update`."
        )?;
    }
    Ok(())
}

/// Unsigned text made safe to print on a terminal: control characters
/// (escape sequences, carriage returns, bells) and the invisible Unicode
/// formatting characters that reorder or hide text are dropped, and a tab
/// becomes a space.
fn printable(line: &str) -> String {
    line.chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}' => None,
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

/// The heading level of a Markdown ATX heading line (`## Title`), or `None`.
fn heading_level(line: &str) -> Option<usize> {
    let hashes = line.len() - line.trim_start_matches('#').len();
    let rest = &line[hashes..];
    ((1..=6).contains(&hashes) && (rest.is_empty() || rest.starts_with(' '))).then_some(hashes)
}

/// The body of an "Upgrading" heading in release notes, if there is one.
/// Lines inside fenced code blocks are never headings.
fn upgrading_section(notes: &str) -> Option<String> {
    let mut in_fence = false;
    let mut level = None;
    let mut body = Vec::new();
    for line in notes.lines() {
        let fence = line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~");
        let heading = if in_fence { None } else { heading_level(line) };
        if fence {
            in_fence = !in_fence;
        }
        match (level, heading) {
            (None, Some(n)) if line[n..].trim().eq_ignore_ascii_case("upgrading") => {
                level = Some(n);
            }
            (Some(start), Some(n)) if n <= start => break,
            (Some(_), _) => body.push(line),
            (None, _) => {}
        }
    }
    let text = body.join("\n").trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn cargo_bin_dir() -> Option<PathBuf> {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::setup::home_dir().map(|home| home.join(".cargo")))?;
    let bin = cargo_home.join("bin");
    Some(bin.canonicalize().unwrap_or(bin))
}

/// How long the daemon waits before looking again whether a lookup is due,
/// and so how soon it retries one that failed (offline, rate-limited).
#[cfg(feature = "http-mcp")]
const LOOKUP_POLL: std::time::Duration = std::time::Duration::from_hours(1);

/// Whether the `update_check` config switch is on. When the config does not
/// load, `HIPPIUS_MEM_UPDATE_CHECK` still decides, else the default, on.
fn update_check_enabled() -> bool {
    crate::config::Config::from_env_and_file().map_or_else(
        |_| update_notice::enabled_by_env().unwrap_or(true),
        |cfg| cfg.update_check,
    )
}

/// Keep `version` in `cache` as the latest release. Best effort: the notice
/// is a convenience, and a failure here must not fail what called it.
fn remember_latest(cache: &Path, version: &Version) {
    let last = update_notice::LastCheck {
        checked_at: update_notice::now(),
        latest: version.to_string(),
    };
    if let Err(err) = update_notice::write(cache, &last) {
        tracing::debug!(%err, path = %cache.display(), "could not record the latest release");
    }
}

/// Look up the latest release in `source` if the one recorded in `cache` is
/// a day old (or missing), and record it. Returns the release looked up, or
/// `None` when no lookup was due.
#[cfg(any(test, feature = "http-mcp"))]
fn look_up_if_due(source: &dyn Source, cache: &Path) -> anyhow::Result<Option<Version>> {
    if !update_notice::is_due(update_notice::read(cache).as_ref(), update_notice::now()) {
        return Ok(None);
    }
    let scratch = Staging::temp()?;
    let release = source.release(None, &scratch.0)?;
    remember_latest(cache, &release.version);
    Ok(Some(release.version))
}

/// The `serve` daemon's update lookup, for the daemon's lifetime: at most one
/// request a day, whichever process made the last one (the time is in the
/// cache file), and quiet when offline. It only records the release; it never
/// installs anything.
#[cfg(feature = "http-mcp")]
pub(crate) async fn look_up_daily() {
    let Some(cache) = update_notice::cache_path() else {
        return;
    };
    loop {
        // A plain thread, not `spawn_blocking`: the runtime waits for its
        // blocking tasks when it shuts down, and a lookup stuck on a dead
        // network must not hold up the daemon's exit. Process exit ends it.
        let path = cache.clone();
        let (done, result) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let _ = done.send(look_up_if_due(&GitHub::LOOKUP, &path));
        });
        match result.await {
            Ok(Ok(Some(latest))) => {
                if Version::parse(update_notice::CURRENT_VERSION)
                    .is_some_and(|current| latest > current)
                {
                    tracing::info!("{}", update_notice::notice(&latest));
                }
            }
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                tracing::debug!(error = %format!("{err:#}"), "the update lookup failed; it is retried later");
            }
            Err(_) => tracing::debug!("the update lookup did not finish"),
        }
        tokio::time::sleep(LOOKUP_POLL).await;
    }
}

/// With `update_check = false`: drop the last recorded lookup, so no command
/// shows a notice from before the switch was turned off.
#[cfg(feature = "http-mcp")]
pub(crate) fn forget_last_lookup() {
    if let Some(cache) = update_notice::cache_path() {
        let _ = std::fs::remove_file(cache);
    }
}

/// Entry point for `hippius-mem self-update`.
///
/// # Errors
///
/// Returns an error when the arguments are invalid, the install is not one
/// `self-update` replaces, or any step of the update fails. A failure after
/// the swap puts the previous binary back first.
pub(crate) fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(action) = parse_args(args)? else {
        return print_help(USAGE);
    };
    if !cfg!(unix) {
        bail!("self-update supports macOS and Linux only");
    }
    let exe = std::env::current_exe()
        .and_then(|exe| exe.canonicalize())
        .context("cannot locate the running binary")?;
    let kind = classify(&exe, cargo_bin_dir().as_deref());
    let current =
        Version::parse(env!("CARGO_PKG_VERSION")).context("this build has no valid version")?;
    let artifact = artifact_name().context("no release is published for this platform")?;
    let target = Target {
        exe,
        current,
        artifact,
        check_limit: CHECK_LIMIT,
    };
    let daemon = ServiceDaemon {
        home: crate::setup::home_dir(),
    };
    let mut out = std::io::stdout().lock();

    let replaceable = || instead(&kind).map_or(Ok(()), |advice| Err(anyhow::anyhow!("{advice}")));
    match action {
        Action::Check { json } => {
            let record = update_check_enabled()
                .then(update_notice::cache_path)
                .flatten();
            check(
                &target,
                &kind,
                &GitHub::LOOKUP,
                record.as_deref(),
                json,
                &mut out,
            )
        }
        Action::Rollback => {
            replaceable()?;
            rollback(&target, &daemon, &mut out)
        }
        Action::Update {
            version,
            allow_downgrade,
        } => {
            replaceable()?;
            update(
                &target,
                &GitHub::INSTALL,
                &daemon,
                release_sig::RELEASE_KEYS,
                version.as_deref(),
                allow_downgrade,
                &mut out,
            )
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup and assert on outcomes"
    )]

    use std::cell::RefCell;

    use ml_dsa::{EncodedVerifyingKey, MlDsa87, SigningKey};

    use super::*;

    const ARTIFACT: &str = "hippius-mem-aarch64-apple-darwin.tar.xz";

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap_or_default()
    }

    // ---- pure helpers ----------------------------------------------------
    // Version parsing and ordering are tested in `update_notice`.

    #[test]
    fn arguments_parse_and_conflicts_are_refused() -> anyhow::Result<()> {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_args(&args(&[]))?,
            Some(Action::Update {
                version: None,
                allow_downgrade: false
            })
        );
        assert_eq!(
            parse_args(&args(&["--check"]))?,
            Some(Action::Check { json: false })
        );
        assert_eq!(
            parse_args(&args(&["--check", "--json"]))?,
            Some(Action::Check { json: true })
        );
        assert_eq!(parse_args(&args(&["--rollback"]))?, Some(Action::Rollback));
        assert_eq!(
            parse_args(&args(&["--version=v0.11.0", "--allow-downgrade"]))?,
            Some(Action::Update {
                version: Some("0.11.0".into()),
                allow_downgrade: true
            })
        );
        assert_eq!(parse_args(&args(&["--help"]))?, None);
        for bad in [
            &["--check", "--rollback"][..],
            &["--json"],
            &["--check", "--version", "1.0.0"],
            &["--allow-downgrade"],
            &["--version", "latest"],
            &["--bogus=secret"],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
        let err = parse_args(&args(&["--bogus=secret"]))
            .err()
            .map(|e| e.to_string());
        assert!(err.is_some_and(|e| !e.contains("secret")));
        Ok(())
    }

    #[test]
    fn installs_are_told_apart_by_where_the_binary_lives() {
        let cargo = Path::new("/home/a/.cargo/bin");
        let kind = |p: &str| classify(Path::new(p), Some(cargo));
        assert_eq!(
            kind("/home/a/.local/bin/hippius-mem"),
            InstallKind::Prebuilt
        );
        assert_eq!(kind("/opt/custom/bin/hippius-mem"), InstallKind::Prebuilt);
        assert_eq!(
            kind("/opt/homebrew/Cellar/hippius-mem/0.11.0/bin/hippius-mem"),
            InstallKind::Homebrew
        );
        assert_eq!(
            kind("/usr/local/Cellar/hippius-mem/0.11.0/bin/hippius-mem"),
            InstallKind::Homebrew
        );
        assert_eq!(
            kind("/home/linuxbrew/.linuxbrew/Cellar/hippius-mem/0.11.0/bin/hippius-mem"),
            InstallKind::Homebrew
        );
        assert_eq!(kind("/home/a/.cargo/bin/hippius-mem"), InstallKind::Cargo);
        assert_eq!(
            kind("/src/hippius-mem/target/release/hippius-mem"),
            InstallKind::DevBuild
        );
        assert!(instead(&InstallKind::Prebuilt).is_none());
        assert!(instead(&InstallKind::Homebrew).is_some_and(|a| a.contains("brew upgrade")));
    }

    #[test]
    fn the_upgrading_section_is_cut_from_release_notes() {
        let notes = "## [0.12.0]\n\nIntro.\n\n### Added\n\n- x\n\n### Upgrading\n\n1. Re-run init.\n\n#### Detail\n\nmore\n\n### Fixed\n\n- y\n";
        assert_eq!(
            upgrading_section(notes).as_deref(),
            Some("1. Re-run init.\n\n#### Detail\n\nmore")
        );
        assert_eq!(upgrading_section("## Added\n- x\n"), None);
        assert_eq!(upgrading_section("### Upgrading\n\n### Next\n"), None);
    }

    // ---- end to end against a fake signed release ------------------------

    struct Signer {
        key: SigningKey<MlDsa87>,
    }

    impl Signer {
        fn new(seed: u8) -> Self {
            let mut xi = ml_dsa::Seed::default();
            xi.fill(seed);
            Self {
                key: SigningKey::<MlDsa87>::from_seed(&xi),
            }
        }

        fn public_spki(&self) -> Vec<u8> {
            let raw: EncodedVerifyingKey<MlDsa87> =
                self.key.expanded_key().verifying_key().encode();
            [&release_sig::SPKI_PREFIX[..], &raw[..]].concat()
        }

        fn sign(&self, msg: &[u8]) -> anyhow::Result<Vec<u8>> {
            let sig = self
                .key
                .expanded_key()
                .sign_deterministic(msg, release_sig::CONTEXT)
                .map_err(|e| anyhow::anyhow!("signing failed: {e}"))?;
            Ok(sig.encode().to_vec())
        }
    }

    /// A shell script standing in for a `hippius-mem` binary.
    fn fake_binary(path: &Path, version: &str, doctor_exit: u8) -> anyhow::Result<()> {
        fake_script(
            path,
            &format!(
                "case \"$1\" in\n  --version) echo \"hippius-mem {version}\" ;;\n  doctor) exit {doctor_exit} ;;\nesac\n"
            ),
        )
    }

    /// A shell script `body` at `path`, in place of a binary.
    fn fake_script(path: &Path, body: &str) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, format!("#!/bin/sh\n{body}"))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest as _;
        hippius_mem_core::hex::encode(sha2::Sha256::digest(bytes))
    }

    /// One fake release in a directory, served like GitHub would.
    struct DirSource {
        dir: PathBuf,
        version: Version,
        notes: String,
    }

    impl Source for DirSource {
        fn release(&self, version: Option<&str>, _scratch: &Path) -> anyhow::Result<Release> {
            if let Some(want) = version
                && Version::parse(want) != Some(self.version.clone())
            {
                bail!("no release v{want}");
            }
            Ok(Release {
                version: self.version.clone(),
                notes: self.notes.clone(),
                confirmed: true,
            })
        }

        fn asset(&self, _release: &Release, name: &str, dest: &Path) -> anyhow::Result<bool> {
            let src = self.dir.join(name);
            if !src.exists() {
                return Ok(false);
            }
            std::fs::copy(src, dest)?;
            Ok(true)
        }
    }

    #[derive(Default)]
    struct FakeDaemon {
        restarts: RefCell<u32>,
        /// How many restarts fail before one works.
        failures: u32,
        stopped: bool,
        unproven: bool,
    }

    impl Daemon for FakeDaemon {
        fn running(&self) -> bool {
            !self.stopped
        }

        fn unproven(&self) -> bool {
            self.unproven
        }

        fn restart(&self) -> anyhow::Result<()> {
            let mut n = self.restarts.borrow_mut();
            *n += 1;
            if *n <= self.failures {
                bail!("not healthy");
            }
            Ok(())
        }
    }

    struct Fixture {
        root: tempfile::TempDir,
        install: PathBuf,
        source: DirSource,
        signer: Signer,
    }

    impl Fixture {
        /// Installed 0.11.0; a release `new_version` whose binary reports
        /// `reports` and whose doctor exits `new_doctor`.
        fn new(new_version: &str, reports: &str, new_doctor: u8) -> anyhow::Result<Self> {
            let root = tempfile::tempdir()?;
            let bin_dir = root.path().join("bin");
            std::fs::create_dir(&bin_dir)?;
            let install = bin_dir.join("hippius-mem");
            fake_binary(&install, "0.11.0", 0)?;

            let release = root.path().join("release");
            let inner = release.join(ARTIFACT.trim_end_matches(".tar.xz"));
            std::fs::create_dir_all(&inner)?;
            fake_binary(&inner.join("hippius-mem"), reports, new_doctor)?;
            std::fs::write(inner.join("README.md"), "readme")?;

            let signer = Signer::new(7);
            let fixture = Self {
                root,
                install,
                source: DirSource {
                    dir: release,
                    version: v(new_version),
                    notes: "### Upgrading\n\nRe-run `hippius-mem init`.\n".into(),
                },
                signer,
            };
            fixture.pack()?;
            Ok(fixture)
        }

        /// Make the release's binary a script with `body`.
        fn release_script(&self, body: &str) -> anyhow::Result<()> {
            let inner = self.source.dir.join(ARTIFACT.trim_end_matches(".tar.xz"));
            fake_script(&inner.join("hippius-mem"), body)?;
            self.pack()
        }

        /// Archive the release directory and sign the result.
        fn pack(&self) -> anyhow::Result<()> {
            let status = Command::new("tar")
                .arg("-cJf")
                .arg(self.source.dir.join(ARTIFACT))
                .arg("-C")
                .arg(&self.source.dir)
                .arg(ARTIFACT.trim_end_matches(".tar.xz"))
                .status()?;
            assert!(status.success(), "tar -cJf failed");
            self.sign_release(None)
        }

        /// Write checksums.txt for the archive (or `override_hash`) and sign it.
        fn sign_release(&self, override_hash: Option<&str>) -> anyhow::Result<()> {
            let archive = std::fs::read(self.source.dir.join(ARTIFACT))?;
            let hash = override_hash.map_or_else(|| sha256_hex(&archive), str::to_owned);
            let list = format!("{hash}  {ARTIFACT}\n");
            std::fs::write(self.source.dir.join(CHECKSUMS_FILE), &list)?;
            std::fs::write(
                self.source.dir.join(SIGNATURE_FILE),
                self.signer.sign(list.as_bytes())?,
            )?;
            Ok(())
        }

        fn target(&self) -> Target {
            Target {
                exe: self.install.clone(),
                current: v("0.11.0"),
                artifact: ARTIFACT,
                check_limit: Duration::from_secs(5),
            }
        }

        fn run(&self, daemon: &FakeDaemon, keys: &[&[u8]]) -> anyhow::Result<String> {
            self.run_with(daemon, keys, None, false)
        }

        fn run_with(
            &self,
            daemon: &FakeDaemon,
            keys: &[&[u8]],
            version: Option<&str>,
            allow_downgrade: bool,
        ) -> anyhow::Result<String> {
            let mut out = Vec::new();
            update(
                &self.target(),
                &self.source,
                daemon,
                keys,
                version,
                allow_downgrade,
                &mut out,
            )?;
            Ok(String::from_utf8_lossy(&out).into_owned())
        }

        fn installed(&self) -> anyhow::Result<Version> {
            reported_version(&self.install, CHECK_LIMIT)
        }

        fn previous(&self) -> anyhow::Result<Version> {
            reported_version(&previous_path(&self.install), CHECK_LIMIT)
        }

        fn leftovers(&self) -> anyhow::Result<Vec<String>> {
            let mut names = Vec::new();
            if let Some(dir) = self.install.parent() {
                for entry in std::fs::read_dir(dir)? {
                    let name = entry?.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') {
                        names.push(name);
                    }
                }
            }
            Ok(names)
        }
    }

    #[test]
    fn a_signed_release_is_installed_and_the_old_binary_kept() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon::default();
        let out = fx.run(&daemon, &[&key])?;
        assert_eq!(fx.installed()?, v("0.12.0"));
        assert_eq!(fx.previous()?, v("0.11.0"));
        assert_eq!(*daemon.restarts.borrow(), 1);
        assert!(out.contains("signature and checksum verified"), "{out}");
        assert!(out.contains("Re-run `hippius-mem init`."), "{out}");
        assert_eq!(fx.leftovers()?, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn rollback_swaps_back_and_can_be_undone() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon::default();
        fx.run(&daemon, &[&key])?;
        let mut target = fx.target();
        target.current = v("0.12.0");
        rollback(&target, &daemon, &mut Vec::new())?;
        assert_eq!(fx.installed()?, v("0.11.0"));
        assert_eq!(fx.previous()?, v("0.12.0"));
        target.current = v("0.11.0");
        rollback(&target, &daemon, &mut Vec::new())?;
        assert_eq!(fx.installed()?, v("0.12.0"));
        assert_eq!(*daemon.restarts.borrow(), 3);
        Ok(())
    }

    #[test]
    fn an_untrusted_key_changes_nothing() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let other = Signer::new(8).public_spki();
        let daemon = FakeDaemon::default();
        let err = fx.run(&daemon, &[&other]).err().map(|e| format!("{e:#}"));
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("not signed by a trusted release key")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        assert!(!previous_path(&fx.install).exists());
        assert_eq!(*daemon.restarts.borrow(), 0);
        assert_eq!(fx.leftovers()?, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn an_archive_that_differs_from_the_signed_hash_changes_nothing() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        fx.sign_release(Some(&"0".repeat(64)))?;
        let key = fx.signer.public_spki();
        let err = fx
            .run(&FakeDaemon::default(), &[&key])
            .err()
            .map(|e| format!("{e:#}"));
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("does not match its signed SHA-256")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    #[test]
    fn an_unsigned_release_is_refused() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        std::fs::remove_file(fx.source.dir.join(SIGNATURE_FILE))?;
        let key = fx.signer.public_spki();
        let err = fx
            .run(&FakeDaemon::default(), &[&key])
            .err()
            .map(|e| e.to_string());
        assert!(
            err.as_deref().is_some_and(|e| e.contains("is not signed")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    #[test]
    fn a_binary_reporting_another_version_is_refused() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.10.0", 0)?;
        let key = fx.signer.public_spki();
        let err = fx
            .run(&FakeDaemon::default(), &[&key])
            .err()
            .map(|e| e.to_string());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("reports version 0.10.0")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    #[test]
    fn a_doctor_failure_the_old_binary_did_not_have_rolls_back() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 1)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon::default();
        let err = fx.run(&daemon, &[&key]).err().map(|e| e.to_string());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("previous binary (0.11.0) is back")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        assert_eq!(
            *daemon.restarts.borrow(),
            2,
            "restarted on the new binary, then the old"
        );
        Ok(())
    }

    #[test]
    fn a_doctor_failure_that_predates_the_update_does_not_roll_back() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 1)?;
        fake_binary(&fx.install, "0.11.0", 1)?;
        let key = fx.signer.public_spki();
        let out = fx.run(&FakeDaemon::default(), &[&key])?;
        assert_eq!(fx.installed()?, v("0.12.0"));
        assert!(out.contains("as it did before the update"), "{out}");
        Ok(())
    }

    #[test]
    fn a_daemon_that_will_not_restart_rolls_back() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon {
            failures: 1,
            ..FakeDaemon::default()
        };
        let err = fx.run(&daemon, &[&key]).err().map(|e| e.to_string());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("did not restart")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        assert_eq!(*daemon.restarts.borrow(), 2);
        Ok(())
    }

    #[test]
    fn downgrades_need_the_flag_and_the_same_version_is_a_no_op() -> anyhow::Result<()> {
        let fx = Fixture::new("0.10.0", "0.10.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon::default();
        let err = fx
            .run_with(&daemon, &[&key], Some("0.10.0"), false)
            .err()
            .map(|e| e.to_string());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("--allow-downgrade")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        fx.run_with(&daemon, &[&key], Some("0.10.0"), true)?;
        assert_eq!(fx.installed()?, v("0.10.0"));

        let same = Fixture::new("0.11.0", "0.11.0", 0)?;
        let key = same.signer.public_spki();
        let out = same.run(&FakeDaemon::default(), &[&key])?;
        assert!(out.contains("already installed"), "{out}");
        assert!(!previous_path(&same.install).exists());
        Ok(())
    }

    #[test]
    fn upgrading_notes_ignore_comments_in_code_blocks() {
        let notes = "## Upgrading\n\n```sh\n# stop the daemon first\nhippius-mem init\n```\n\nSee #123.\n\n## Fixed\n- y\n";
        assert_eq!(
            upgrading_section(notes).as_deref(),
            Some("```sh\n# stop the daemon first\nhippius-mem init\n```\n\nSee #123.")
        );
    }

    #[test]
    fn cross_target_and_custom_target_dir_builds_are_dev_builds() -> anyhow::Result<()> {
        let kind = |p: &str| classify(Path::new(p), None);
        assert_eq!(
            kind("/src/hm/target/x86_64-apple-darwin/dist/hippius-mem"),
            InstallKind::DevBuild
        );
        assert_eq!(
            kind("/src/hm/target/aarch64-unknown-linux-gnu/release/hippius-mem"),
            InstallKind::DevBuild
        );
        assert_eq!(
            kind("/home/a/target-practice/bin/hippius-mem"),
            InstallKind::Prebuilt
        );
        let custom = tempfile::tempdir()?;
        std::fs::create_dir(custom.path().join(".fingerprint"))?;
        assert_eq!(
            classify(&custom.path().join("hippius-mem"), None),
            InstallKind::DevBuild
        );
        Ok(())
    }

    #[test]
    fn a_stopped_daemon_is_left_stopped_and_does_not_block_the_update() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon {
            stopped: true,
            ..FakeDaemon::default()
        };
        let out = fx.run(&daemon, &[&key])?;
        assert_eq!(fx.installed()?, v("0.12.0"));
        assert_eq!(*daemon.restarts.borrow(), 0);
        assert!(out.contains("was not running"), "{out}");
        Ok(())
    }

    /// A daemon that answers but does not prove this user's token is left
    /// alone, and the user is told to restart it.
    #[test]
    fn an_unproven_daemon_is_named_and_left_alone() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon {
            stopped: true,
            unproven: true,
            ..FakeDaemon::default()
        };
        let out = fx.run(&daemon, &[&key])?;
        assert_eq!(*daemon.restarts.borrow(), 0);
        assert!(
            out.contains("did not prove it holds this user's token"),
            "{out}"
        );
        assert!(out.contains("hippius-mem install"), "{out}");
        Ok(())
    }

    #[test]
    fn check_writes_nothing_next_to_the_binary() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let dir = fx
            .install
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555))?;
        let mut out = Vec::new();
        let result = check(
            &fx.target(),
            &InstallKind::Prebuilt,
            &fx.source,
            None,
            false,
            &mut out,
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
        result?;
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("latest:    0.12.0"), "{out}");
        assert_eq!(fx.leftovers()?, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn a_previous_path_that_is_not_a_file_stops_the_update_before_any_change() -> anyhow::Result<()>
    {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        std::fs::create_dir(previous_path(&fx.install))?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon::default();
        let err = fx.run(&daemon, &[&key]).err().map(|e| e.to_string());
        assert!(
            err.as_deref().is_some_and(|e| e.contains("is in the way")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        assert_eq!(*daemon.restarts.borrow(), 0);
        assert_eq!(fx.leftovers()?, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn a_build_newer_than_the_latest_release_is_left_alone() -> anyhow::Result<()> {
        let fx = Fixture::new("0.10.0", "0.10.0", 0)?;
        let key = fx.signer.public_spki();
        let out = fx.run(&FakeDaemon::default(), &[&key])?;
        assert!(out.contains("newer than the latest release"), "{out}");
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    /// The rollback itself reports a daemon it could not bring back.
    #[test]
    fn an_automatic_rollback_says_when_the_daemon_stays_down() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon {
            failures: 2,
            ..FakeDaemon::default()
        };
        let err = fx.run(&daemon, &[&key]).err().map(|e| e.to_string());
        assert!(
            err.as_deref().is_some_and(
                |e| e.contains("(0.11.0) is back in place") && e.contains("may be down")
            ),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    /// A `doctor` that never returns counts as one that fails, which rolls the
    /// update back.
    #[test]
    fn a_doctor_that_hangs_rolls_back() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        fx.release_script(
            "[ \"$1\" = --version ] && { echo hippius-mem 0.12.0; exit; }\nexec sleep 60\n",
        )?;
        let key = fx.signer.public_spki();
        let err = fx
            .run(&FakeDaemon::default(), &[&key])
            .err()
            .map(|e| e.to_string());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("previous binary (0.11.0) is back")),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    /// A release whose binary fails on `--version` never replaces the installed one.
    #[test]
    fn a_release_that_does_not_run_changes_nothing() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        fx.release_script("echo hippius-mem 0.12.0\nexit 3\n")?;
        let key = fx.signer.public_spki();
        let daemon = FakeDaemon::default();
        assert!(fx.run(&daemon, &[&key]).is_err());
        assert_eq!(fx.installed()?, v("0.11.0"));
        assert_eq!(*daemon.restarts.borrow(), 0);
        assert_eq!(fx.leftovers()?, Vec::<String>::new());
        Ok(())
    }

    /// A binary that fails or hangs on `--version` is refused with the reason,
    /// even when it printed a version first.
    #[test]
    fn a_binary_that_fails_or_hangs_on_version_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = dir.path().join("hippius-mem");
        fake_script(&bin, "echo hippius-mem 0.12.0\nexit 3\n")?;
        let failed = reported_version(&bin, CHECK_LIMIT)
            .err()
            .map(|e| format!("{e:#}"));
        assert!(
            failed
                .as_deref()
                .is_some_and(|e| e.contains("does not run here") && e.contains('3')),
            "{failed:?}"
        );
        fake_script(&bin, "echo hippius-mem 0.12.0\nexec sleep 60\n")?;
        let hung = reported_version(&bin, Duration::from_millis(300))
            .err()
            .map(|e| format!("{e:#}"));
        assert!(
            hung.as_deref().is_some_and(|e| e.contains("no answer")),
            "{hung:?}"
        );
        Ok(())
    }

    #[test]
    fn a_rollback_whose_restart_fails_says_the_binary_was_swapped() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let key = fx.signer.public_spki();
        fx.run(&FakeDaemon::default(), &[&key])?;
        let mut target = fx.target();
        target.current = v("0.12.0");
        let daemon = FakeDaemon {
            failures: 1,
            ..FakeDaemon::default()
        };
        let err = rollback(&target, &daemon, &mut Vec::new())
            .err()
            .map(|e| format!("{e:#}"));
        assert!(
            err.as_deref().is_some_and(
                |e| e.contains("0.11.0 is back in place, but the serve daemon did not restart")
            ),
            "{err:?}"
        );
        assert_eq!(fx.installed()?, v("0.11.0"));
        Ok(())
    }

    #[test]
    fn the_daily_lookup_records_the_release_and_waits_a_day() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let cache = fx.root.path().join("cache").join("update-check.json");

        assert_eq!(look_up_if_due(&fx.source, &cache)?, Some(v("0.12.0")));
        let recorded = update_notice::read(&cache);
        assert_eq!(recorded.as_ref().map(|c| c.latest.as_str()), Some("0.12.0"));

        let fresh = update_notice::LastCheck {
            checked_at: update_notice::now(),
            latest: "0.11.5".to_owned(),
        };
        update_notice::write(&cache, &fresh)?;
        assert_eq!(
            look_up_if_due(&fx.source, &cache)?,
            None,
            "a fresh lookup is not repeated"
        );
        assert_eq!(update_notice::read(&cache), Some(fresh));

        let stale = update_notice::LastCheck {
            checked_at: update_notice::now() - update_notice::CHECK_INTERVAL.as_secs(),
            latest: "0.11.5".to_owned(),
        };
        update_notice::write(&cache, &stale)?;
        assert_eq!(look_up_if_due(&fx.source, &cache)?, Some(v("0.12.0")));
        Ok(())
    }

    #[test]
    fn check_prints_json_that_says_whether_and_how_to_update() -> anyhow::Result<()> {
        let result = |latest: &str, kind: &InstallKind| -> anyhow::Result<serde_json::Value> {
            let fx = Fixture::new(latest, latest, 0)?;
            let mut out = Vec::new();
            check(&fx.target(), kind, &fx.source, None, true, &mut out)?;
            Ok(serde_json::from_slice(&out)?)
        };
        let newer = result("0.12.0", &InstallKind::Prebuilt)?;
        assert_eq!(newer["installed"], "0.11.0");
        assert_eq!(newer["latest"], "0.12.0");
        assert_eq!(newer["update_available"], true);
        assert_eq!(newer["how_to_update"], "run `hippius-mem self-update`");
        let brew = result("0.12.0", &InstallKind::Homebrew)?;
        let how = brew["how_to_update"].as_str().unwrap_or_default();
        assert!(how.contains("brew upgrade"), "{brew}");
        let current = result("0.11.0", &InstallKind::Prebuilt)?;
        assert_eq!(current["update_available"], false);
        assert_eq!(current["how_to_update"], serde_json::Value::Null);
        Ok(())
    }

    #[test]
    fn check_records_the_release_for_the_notice() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let cache = fx.root.path().join("cache").join("update-check.json");
        check(
            &fx.target(),
            &InstallKind::Prebuilt,
            &fx.source,
            Some(&cache),
            false,
            &mut Vec::new(),
        )?;
        let recorded = update_notice::read(&cache).map(|c| c.latest);
        assert_eq!(recorded.as_deref(), Some("0.12.0"));
        Ok(())
    }

    /// The release body comes from the GitHub API and is not signed. It must
    /// not be able to move the cursor, recolour or clear the terminal, or pass
    /// for this command's own output, and the link printed after it is built
    /// here rather than taken from the API.
    #[test]
    fn unsigned_release_notes_are_labelled_and_cannot_drive_the_terminal() -> anyhow::Result<()> {
        let mut fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        fx.source.notes = "### Upgrading\n\nRe-run `hippius-mem init`.\x1b[2J\x1b]8;;https://evil.invalid\x07\r\n\
             \u{202e}  signature and checksum verified (ML-DSA-87)\n"
            .into();
        let key = fx.signer.public_spki();
        let out = fx.run(&FakeDaemon::default(), &[&key])?;
        assert!(
            !out.chars()
                .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
            "{out:?}"
        );
        assert!(out.contains("not covered by the signature"), "{out}");
        assert!(out.contains("Re-run `hippius-mem init`."), "{out}");
        assert_eq!(
            out.lines()
                .filter(|l| l.starts_with("  signature and checksum verified"))
                .count(),
            1,
            "only the command's own line may look like its own output: {out}"
        );
        assert!(
            out.contains("https://github.com/thenervelab/hippius-mem/releases/tag/v0.12.0"),
            "{out}"
        );
        Ok(())
    }

    /// What is unpacked is the archive whose hash was checked, even if the
    /// file it was downloaded to changes afterwards.
    #[test]
    fn the_binary_is_unpacked_from_the_verified_bytes() -> anyhow::Result<()> {
        let good = Fixture::new("0.12.0", "0.12.0", 0)?;
        let evil = Fixture::new("0.12.0", "6.6.6", 0)?;
        let verified = std::fs::read(good.source.dir.join(ARTIFACT))?;
        let staging = tempfile::tempdir()?;
        std::fs::copy(
            evil.source.dir.join(ARTIFACT),
            staging.path().join(ARTIFACT),
        )?;
        let bin = unpack_binary(&verified, ARTIFACT, staging.path())?;
        assert_eq!(reported_version(&bin, CHECK_LIMIT)?, v("0.12.0"));
        Ok(())
    }

    /// Scratch directories are private to the user and not at a name another
    /// local user could guess and plant first.
    #[test]
    fn scratch_directories_are_private_and_unpredictable() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        let a = Staging::temp()?;
        let b = Staging::temp()?;
        let c = Staging::new(&fx.install)?;
        assert_ne!(a.0, b.0);
        for dir in [&a.0, &b.0, &c.0] {
            let mode = std::fs::symlink_metadata(dir)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
            let name = dir.file_name().unwrap_or_default().to_string_lossy();
            assert!(
                !name.ends_with(&format!(".{}", std::process::id())),
                "{name}"
            );
        }
        Ok(())
    }

    /// When the API refuses (rate limit), the latest release is read from the
    /// page `releases/latest` redirects to.
    #[test]
    fn the_latest_release_is_read_from_the_release_page_redirect() {
        let page = |url: &str| version_from_release_page(url);
        assert_eq!(
            page("https://github.com/thenervelab/hippius-mem/releases/tag/v0.13.0"),
            Some(v("0.13.0"))
        );
        assert_eq!(
            page("https://github.com/thenervelab/hippius-mem/releases/tag/v1.0.0-rc.2"),
            Some(v("1.0.0-rc.2"))
        );
        for bad in [
            "https://github.com/someone-else/hippius-mem/releases/tag/v9.9.9",
            "https://github.com/thenervelab/hippius-mem/releases",
            "https://github.com/thenervelab/hippius-mem/releases/tag/v1.2.3/extra",
            "https://github.com/thenervelab/hippius-mem/releases/tag/latest",
            "",
        ] {
            assert_eq!(page(bad), None, "{bad}");
        }
    }

    /// A broken pipe after tar succeeded is not a failed unpack; anything
    /// else still is.
    #[test]
    fn a_tar_that_stops_reading_early_is_not_a_failure() {
        use std::io::{Error, ErrorKind};
        assert!(feeding_ended_harmlessly(&Error::from(
            ErrorKind::BrokenPipe
        )));
        assert!(!feeding_ended_harmlessly(&Error::from(ErrorKind::Other)));
    }

    /// Without the API, a version that was asked for may not exist: a missing
    /// checksum list must not be reported as an unsigned release.
    #[test]
    fn a_missing_release_without_the_api_is_not_called_unsigned() -> anyhow::Result<()> {
        let fx = Fixture::new("0.12.0", "0.12.0", 0)?;
        std::fs::remove_file(fx.source.dir.join(CHECKSUMS_FILE))?;
        let staging = tempfile::tempdir()?;
        let release = Release {
            version: v("9.9.9"),
            notes: String::new(),
            confirmed: false,
        };
        let err = fetch(&fx.source, &release, staging.path(), CHECKSUMS_FILE)
            .err()
            .map(|e| e.to_string());
        assert!(
            err.as_deref()
                .is_some_and(|e| e.contains("no such release, or it is not signed")),
            "{err:?}"
        );
        Ok(())
    }

    /// Scratch directories an interrupted update left behind are removed by
    /// the next one; anything else next to the binary is not.
    #[test]
    fn stale_scratch_directories_are_swept() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let stale = dir
            .path()
            .join(format!("{STAGING_PREFIX}.0123456789abcdef"));
        let other = dir.path().join(format!("{STAGING_PREFIX}.not-ours"));
        let file = dir
            .path()
            .join(format!("{STAGING_PREFIX}.fedcba9876543210"));
        std::fs::create_dir(&stale)?;
        std::fs::create_dir(&other)?;
        std::fs::write(&file, b"")?;
        sweep_stale_staging(dir.path(), STALE_STAGING_AGE);
        assert!(
            stale.exists(),
            "a fresh directory may belong to a running update"
        );
        sweep_stale_staging(dir.path(), std::time::Duration::ZERO);
        assert!(!stale.exists());
        assert!(other.exists());
        assert!(file.exists());
        Ok(())
    }

    #[test]
    fn source_installs_are_told_how_to_update_without_a_checkout() {
        let advice = instead(&InstallKind::Cargo).unwrap_or_default();
        assert!(
            advice.contains("install.sh --no-init-here"),
            "the plain command installs a release, not main: {advice}"
        );
        assert!(advice.contains("install.sh"), "{advice}");
        assert!(!advice.contains("| sh"), "{advice}");
    }
}
