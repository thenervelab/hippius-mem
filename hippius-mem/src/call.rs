//! `hippius-mem call`, `recall`, `get` and `remember`: the memory tools from a
//! command line.
//!
//! Each sends one request to the loopback daemon (`hippius-mem serve`), which
//! runs the same tool an agent's MCP call runs, and prints the JSON result.
//!
//! They go through the daemon and never build a store of their own. A second
//! process writing under the same identity while the daemon runs can fork that
//! author's op chain on an S3 vault (only the local trial vault takes a lock),
//! and a store built per command would also pay a model load and an op-log
//! sync each time. So with no daemon these commands fail and say so.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::time::Duration;

use anyhow::Context as _;
use serde_json::{Value, json};

use crate::config::Config;
use crate::daemon_client::{self, Request, percent_encode};
use crate::resolver::{self, GitRemoteReader, RemoteReader as _};
use crate::setup::mcp::DEFAULT_HTTP_PORT;

/// Longest wait on one socket read. A daemon that has just started holds a
/// read until its first sync ends (the server's `WARMUP_READ_WAIT`, 90 s), and
/// a write then talks to the gateway; arbitrary headroom over that.
const READ_TIMEOUT: Duration = Duration::from_secs(150);

const USAGE: &str = "\
usage:
  hippius-mem call <tool> [<json-arguments> | -]   any memory tool; `-` reads the JSON from stdin
  hippius-mem recall [--repo <name>] [--k <n>] [--type <note_type>] [--tag <tag>]...
                     [--author <ss58>] [--since <YYYY-MM-DD>] [--until <YYYY-MM-DD>] [--] <text>
  hippius-mem get <mem_id>...
  hippius-mem remember --type <note_type> --summary <text> --repo <name> [--body <text>]
                       [--tag <tag>]... [--force]
                       (the body is read from stdin when --body is omitted or `-`)
all take [--port <n>] [--token-file <path>] [--team <name>] (the token file `serve --token-file` was given).
`--repo` defaults to the repository of the current directory;
pass `--repo global` for team-wide. Outside a repository, `recall` and `remember` need `--repo`.";

/// Command-line arguments split into flags and positional words.
#[derive(Debug, Default)]
struct Parsed {
    /// Whether `-h` or `--help` appeared before `--`.
    help: bool,
    /// `--flag value` pairs, in order (a flag may repeat).
    values: Vec<(String, String)>,
    /// `--flag` switches that take no value.
    switches: Vec<String>,
    /// Everything else, and everything after a bare `--`.
    words: Vec<String>,
}

impl Parsed {
    /// The last value given for `flag`.
    fn value(&self, flag: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(name, _)| name == flag)
            .map(|(_, value)| value.as_str())
    }

    /// Every value given for `flag`.
    fn all(&self, flag: &str) -> Vec<&str> {
        self.values
            .iter()
            .filter(|(name, _)| name == flag)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

/// Split `args` for a command that takes the flags `value_flags` (each
/// followed by a value) and `switch_flags`.
///
/// One parser for every command, so they agree: a flag's value is taken as it
/// is, even when it starts with `--`; any other argument starting with `--`
/// is an error, not text; and a bare `--` ends the flags, for text that does
/// start with `--`.
fn parse(args: &[String], value_flags: &[&str], switch_flags: &[&str]) -> anyhow::Result<Parsed> {
    let mut parsed = Parsed::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            parsed.words.extend(iter.cloned());
            break;
        }
        if arg == "-h" || arg == "--help" {
            parsed.help = true;
        } else if let Some((flag, value)) = arg.strip_prefix("--").and_then(|_| arg.split_once('='))
        {
            if value_flags.contains(&flag) {
                parsed.values.push((flag.to_owned(), value.to_owned()));
            } else if switch_flags.contains(&flag) {
                anyhow::bail!("{flag} takes no value\n{USAGE}");
            } else {
                let scrubbed = crate::cli::scrub_flag_value(arg);
                anyhow::bail!("unknown argument `{scrubbed}`\n{USAGE}");
            }
        } else if value_flags.contains(&arg.as_str()) {
            let value = iter
                .next()
                .with_context(|| format!("{arg} requires a value\n{USAGE}"))?;
            parsed.values.push((arg.clone(), value.clone()));
        } else if switch_flags.contains(&arg.as_str()) {
            parsed.switches.push(arg.clone());
        } else if arg.starts_with("--") {
            let scrubbed = crate::cli::scrub_flag_value(arg);
            anyhow::bail!("unknown argument `{scrubbed}`\n{USAGE}");
        } else {
            parsed.words.push(arg.clone());
        }
    }
    Ok(parsed)
}

/// Where the daemon listens, its token file, and the optional team profile to
/// route the request to.
#[derive(Debug)]
struct Daemon {
    port: u16,
    token_file: std::path::PathBuf,
    team: Option<String>,
}

/// The tool to call, its JSON arguments, and the daemon to ask, for `command`,
/// or `None` when `-h` / `--help` was requested.
fn request(command: &str, args: &[String]) -> anyhow::Result<Option<(String, Value, Daemon)>> {
    let (tool, arguments, parsed) = match command {
        "call" => {
            let parsed = parse(args, &["--port", "--token-file", "--team"], &[])?;
            if parsed.help {
                return Ok(None);
            }
            let (tool, arguments) = call_arguments(&parsed.words)?;
            (tool, arguments, parsed)
        }
        "recall" => {
            let parsed = parse(
                args,
                &[
                    "--port",
                    "--token-file",
                    "--team",
                    "--repo",
                    "--k",
                    "--type",
                    "--tag",
                    "--author",
                    "--since",
                    "--until",
                ],
                &[],
            )?;
            if parsed.help {
                return Ok(None);
            }
            ("recall".to_owned(), recall_arguments(&parsed)?, parsed)
        }
        "get" => {
            let parsed = parse(args, &["--port", "--token-file", "--team"], &[])?;
            if parsed.help {
                return Ok(None);
            }
            let arguments = match parsed.words.as_slice() {
                [] => anyhow::bail!("{USAGE}"),
                [id] => json!({ "id": id }),
                ids => json!({ "ids": ids }),
            };
            ("get".to_owned(), arguments, parsed)
        }
        "remember" => {
            let parsed = parse(
                args,
                &[
                    "--port",
                    "--token-file",
                    "--team",
                    "--type",
                    "--summary",
                    "--body",
                    "--repo",
                    "--tag",
                ],
                &["--force"],
            )?;
            if parsed.help {
                return Ok(None);
            }
            ("remember".to_owned(), remember_arguments(&parsed)?, parsed)
        }
        _ => anyhow::bail!("{USAGE}"),
    };
    let port = match parsed.value("--port") {
        Some(value) => value
            .parse()
            .with_context(|| format!("invalid --port value `{value}`"))?,
        None => DEFAULT_HTTP_PORT,
    };
    if let Some(path) = parsed.value("--token-file") {
        anyhow::ensure!(!path.is_empty(), "--token-file requires a path\n{USAGE}");
    }
    let token_file = daemon_client::token_path(parsed.value("--token-file"));
    let team = match parsed.value("--team") {
        Some(value) => {
            anyhow::ensure!(!value.is_empty(), "--team requires a name\n{USAGE}");
            Some(value.to_owned())
        }
        None => None,
    };
    Ok(Some((
        tool,
        arguments,
        Daemon {
            port,
            token_file,
            team,
        },
    )))
}

/// Run one of the four commands; `command` is the subcommand name.
///
/// # Errors
///
/// Returns an error for malformed arguments, when the daemon cannot be
/// reached, and when the tool itself fails (with the tool's message).
pub(crate) fn run(command: &str, args: &[String]) -> anyhow::Result<()> {
    let Some((
        tool,
        arguments,
        Daemon {
            port,
            token_file,
            team,
        },
    )) = request(command, args)?
    else {
        writeln!(std::io::stdout(), "{USAGE}")?;
        return Ok(());
    };
    let team = match team {
        Some(explicit) => Some(explicit),
        None => match Config::from_env_and_file() {
            Ok(cfg) => {
                let (profile, _) = resolver::resolve_cwd(&cfg, &GitRemoteReader).with_context(
                    || "pass `--team <name>` to target a specific team profile directly",
                )?;
                Some(profile.name.clone())
            }
            Err(_) => None,
        },
    };
    let token = daemon_client::token(&token_file)?;
    let mut target = format!("/call/{}", percent_encode(&tool));
    if let Some(team) = team {
        let _ = write!(target, "?team={}", percent_encode(&team));
    }
    let body = arguments.to_string();
    let (status, answer) = daemon_client::send(
        &Request {
            port,
            target: &target,
            body: Some(&body),
            read_timeout: READ_TIMEOUT,
        },
        &token,
    )
    .with_context(|| format!("{tool}: the request to the daemon failed"))?;
    anyhow::ensure!(
        status == 200,
        "{tool}: the daemon answered {status}: {}",
        answer.trim()
    );

    let value: Value = serde_json::from_str(&answer).context("the daemon's answer is not JSON")?;
    let mut text = serde_json::to_string_pretty(&value)?;
    text.push('\n');
    // A failed write is an error: a script reading the result must not take a
    // truncated or missing document for success.
    std::io::stdout().write_all(text.as_bytes())?;
    // A `get` of several ids answers with what it could read.
    let unread = value["errors"].as_array().map_or(0, Vec::len);
    anyhow::ensure!(
        tool != "get" || unread == 0,
        "get: {unread} of the notes could not be read; `errors` in the output says why"
    );
    let left = value["omitted"].as_array().map_or(0, Vec::len);
    anyhow::ensure!(
        tool != "get" || left == 0,
        "get: {left} of the notes did not fit in one answer; get the ids in `omitted` again"
    );
    Ok(())
}

/// Everything on stdin, for `what`. Refused when stdin is a terminal: the
/// command would sit waiting for input nobody knows to type.
fn read_stdin(what: &str) -> anyhow::Result<String> {
    let mut stdin = std::io::stdin();
    anyhow::ensure!(
        !stdin.is_terminal(),
        "{what} is read from stdin, and stdin is a terminal; pipe it in or pass it as an argument"
    );
    let mut text = String::new();
    stdin.read_to_string(&mut text)?;
    Ok(text)
}

/// `call <tool> [<json> | -]`.
fn call_arguments(words: &[String]) -> anyhow::Result<(String, Value)> {
    let (tool, json) = match words {
        [tool] => (tool, None),
        [tool, json] => (tool, Some(json.as_str())),
        _ => anyhow::bail!("{USAGE}"),
    };
    let arguments = match json {
        None => json!({}),
        Some("-") => serde_json::from_str(&read_stdin("the JSON")?).context("stdin is not JSON")?,
        Some(text) => serde_json::from_str(text).context("the arguments are not JSON")?,
    };
    Ok((tool.clone(), arguments))
}

/// The repository of the current directory: from its `origin` remote when
/// configured, else from `git rev-parse --show-toplevel`'s directory basename
/// for local `git init` repositories without `origin`.
///
/// # Errors
///
/// Returns an error when the repository is named `global`; see
/// [`repo_for_dir`].
fn launch_repo() -> anyhow::Result<Option<String>> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(None);
    };
    repo_for_dir(&cwd)
}

/// Resolve the repository name for `dir` from `origin`, falling back to
/// [`crate::brief::git_toplevel_basename`] when `origin` is absent.
///
/// # Errors
///
/// A name that is `global` in any case is refused rather than used: in
/// `repo` it means team-wide, so the caller must name the repository with
/// `--repo` (see [`reserved_repo_error`]).
fn repo_for_dir(dir: &std::path::Path) -> anyhow::Result<Option<String>> {
    let name = if let Some(remote) = GitRemoteReader.origin_url(dir)
        && let Some(coord) = resolver::normalize_remote(&remote)
    {
        Some(coord.repo)
    } else {
        crate::brief::git_toplevel_basename(dir)
    };
    match name {
        Some(name) if hippius_mem::server::is_reserved_repo_name(&name) => {
            Err(reserved_repo_error(&name))
        }
        name => Ok(name),
    }
}

/// The error for a repository whose derived name is `name`, which is
/// `global` in some case: it is never used as a default, because in `repo`
/// it always means team-wide.
pub(crate) fn reserved_repo_error(name: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "this repository's name is `{name}`, which as a repository always means team-wide, so \
         it is not used as the default: pass --repo <name> to name this repository, or \
         --repo global for team-wide"
    )
}

/// `recall [--repo <name>] [--k <n>] [filters] <text>`. Defaults `repo` to the current
/// directory's repository (`origin` or git toplevel basename); outside one, the
/// daemon requires `--repo`.
fn recall_arguments(parsed: &Parsed) -> anyhow::Result<Value> {
    anyhow::ensure!(!parsed.words.is_empty(), "{USAGE}");
    let k = match parsed.value("--k") {
        Some(value) => Some(
            value
                .parse::<usize>()
                .with_context(|| format!("invalid --k value `{value}`"))?,
        ),
        None => None,
    };
    let repo = match parsed.value("--repo") {
        Some(repo) => Some(repo.to_owned()),
        None => launch_repo()?,
    };
    let mut arguments = json!({ "text": parsed.words.join(" "), "repo": repo, "k": k });
    // Only what was given, so a daemon that predates the filters still answers
    // an unfiltered recall.
    for (flag, field) in [
        ("--type", "note_type"),
        ("--author", "author"),
        ("--since", "updated_since"),
        ("--until", "updated_until"),
    ] {
        if let Some(value) = parsed.value(flag) {
            arguments[field] = json!(value);
        }
    }
    let tags = parsed.all("--tag");
    if !tags.is_empty() {
        arguments["tags"] = json!(tags);
    }
    Ok(arguments)
}

/// `remember --type <t> --summary <s> [--body <b>] [--repo <r>] [--tag <t>]... [--force]`.
///
/// Outside a repository `--repo` is required. Falling back to team-wide there
/// would put a note in the pool every repository reads because of where a
/// shell happened to be.
fn remember_arguments(parsed: &Parsed) -> anyhow::Result<Value> {
    anyhow::ensure!(
        parsed.words.is_empty(),
        "unexpected `{}`\n{USAGE}",
        parsed.words.join(" ")
    );
    let (Some(note_type), Some(summary)) = (parsed.value("--type"), parsed.value("--summary"))
    else {
        anyhow::bail!("{USAGE}");
    };
    let repo = match parsed.value("--repo") {
        Some(repo) => Some(repo.to_owned()),
        None => launch_repo()?,
    }
    .context(
        "this directory is not inside a git repository; pass --repo <name>, or --repo global \
         for a team-wide note",
    )?;
    let body = if let Some(body) = parsed.value("--body").filter(|&body| body != "-") {
        body.to_owned()
    } else {
        let body = read_stdin("the note body")?;
        anyhow::ensure!(
            !body.trim().is_empty(),
            "the note body on stdin is empty; pass --body \"\" to store an empty body"
        );
        body
    };
    Ok(json!({
        "note_type": note_type,
        "summary": summary,
        "body": body,
        "repo": repo,
        "tags": parsed.all("--tag"),
        "force": parsed.switches.iter().any(|switch| switch == "--force"),
    }))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes"
    )]

    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|&arg| arg.to_owned()).collect()
    }

    /// The filter flags reach the tool under its own parameter names, and
    /// several ids become one batch.
    #[test]
    fn filters_and_several_ids_are_passed_on() -> anyhow::Result<()> {
        let arguments = |command: &str, args: &[&str]| -> anyhow::Result<Value> {
            let (_, arguments, _) = request(command, &strings(args))?
                .ok_or_else(|| anyhow::anyhow!("expected request"))?;
            Ok(arguments)
        };
        assert_eq!(
            arguments(
                "recall",
                &[
                    "--repo=widget",
                    "--type=gotcha",
                    "--tag=db",
                    "--tag=s3",
                    "--author=5F",
                    "--since=2026-01-01",
                    "--until=2026-02-01",
                    "lock",
                ],
            )?,
            json!({
                "text": "lock", "repo": "widget", "k": null, "note_type": "gotcha",
                "tags": ["db", "s3"], "author": "5F",
                "updated_since": "2026-01-01", "updated_until": "2026-02-01",
            })
        );
        assert_eq!(
            arguments("recall", &["--repo=widget", "lock"])?,
            json!({ "text": "lock", "repo": "widget", "k": null })
        );
        assert_eq!(arguments("get", &["mem_a"])?, json!({ "id": "mem_a" }));
        assert_eq!(
            arguments("get", &["mem_a", "mem_b"])?,
            json!({ "ids": ["mem_a", "mem_b"] })
        );
        Ok(())
    }

    /// A flag's value is taken as written, an unknown flag is an error and not
    /// search text, and `--` ends the flags. The bugs this catches: `--port`
    /// stripped out of a query's text, a mistyped `--rpo widget` searched for
    /// as words, and `--body "--port"` read as a flag.
    #[test]
    fn flags_values_and_text_are_told_apart() -> anyhow::Result<()> {
        let (tool, arguments, port) = request(
            "recall",
            &strings(&[
                "writer", "--port", "9", "lock", "--repo", "widget", "--k", "3",
            ]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected request"))?;
        assert_eq!((tool.as_str(), port.port), ("recall", 9));
        assert_eq!(
            arguments,
            json!({ "text": "writer lock", "repo": "widget", "k": 3 })
        );

        assert!(request("recall", &strings(&["foo", "--rpo", "widget"])).is_err());

        let (_, dashed, _) = request(
            "recall",
            &strings(&["--repo", "widget", "--", "what", "does", "--port", "do"]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected request"))?;
        assert_eq!(dashed["text"], "what does --port do");

        let (_, stored, port) = request(
            "remember",
            &strings(&[
                "--type",
                "gotcha",
                "--summary",
                "s",
                "--body",
                "--port",
                "--repo",
                "global",
            ]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected request"))?;
        assert_eq!(stored["body"], "--port");
        assert_eq!(port.port, DEFAULT_HTTP_PORT);
        Ok(())
    }

    #[test]
    fn equals_flags_and_help_are_supported() -> anyhow::Result<()> {
        for cmd in ["call", "recall", "get", "remember"] {
            assert!(request(cmd, &strings(&["-h"]))?.is_none(), "{cmd} -h");
            assert!(
                request(cmd, &strings(&["--help"]))?.is_none(),
                "{cmd} --help"
            );
        }

        let (_, recall_args, daemon) = request(
            "recall",
            &strings(&[
                "--port=9",
                "--token-file=/tmp/tok",
                "--repo=widget",
                "--k=3",
                "writer",
                "lock",
            ]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected recall request"))?;
        assert_eq!(daemon.port, 9);
        assert_eq!(daemon.token_file, std::path::Path::new("/tmp/tok"));
        assert_eq!(
            recall_args,
            json!({ "text": "writer lock", "repo": "widget", "k": 3 })
        );

        let (_, rem_args, daemon) = request(
            "remember",
            &strings(&[
                "--port=11",
                "--token-file=/tmp/tok2",
                "--type=gotcha",
                "--summary=sum=1",
                "--body=body=2",
                "--repo=global",
                "--tag=path:src",
                "--tag=db",
            ]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected remember request"))?;
        assert_eq!(daemon.port, 11);
        assert_eq!(daemon.token_file, std::path::Path::new("/tmp/tok2"));
        assert_eq!(
            rem_args,
            json!({
                "note_type": "gotcha",
                "summary": "sum=1",
                "body": "body=2",
                "repo": "global",
                "tags": ["path:src", "db"],
                "force": false,
            })
        );
        Ok(())
    }

    #[test]
    fn remember_needs_a_type_and_a_summary() {
        let no_type = ["--summary", "s", "--body", "b", "--repo", "global"];
        let no_summary = ["--type", "gotcha", "--body", "b", "--repo", "global"];
        assert!(request("remember", &strings(&no_type)).is_err());
        assert!(request("remember", &strings(&no_summary)).is_err());
    }

    #[test]
    fn remember_collects_every_tag() -> anyhow::Result<()> {
        let (_, arguments, _) = request(
            "remember",
            &strings(&[
                "--type",
                "gotcha",
                "--summary",
                "s",
                "--body",
                "b",
                "--repo",
                "global",
                "--tag",
                "path:src",
                "--tag",
                "db",
                "--force",
            ]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected request"))?;
        assert_eq!(
            arguments,
            json!({
                "note_type": "gotcha", "summary": "s", "body": "b", "repo": "global",
                "tags": ["path:src", "db"], "force": true,
            })
        );
        Ok(())
    }

    #[test]
    fn unknown_flag_scrubs_equals_value_and_local_git_init_repo_resolves() -> anyhow::Result<()> {
        let err = request("recall", &strings(&["--secret=SENTINEL_CALL", "query"]))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("--secret"), "{err}");
        assert!(!err.contains("SENTINEL_CALL"), "{err}");

        let tmp = tempfile::tempdir()?;
        assert_eq!(repo_for_dir(tmp.path())?, None, "non-git dir has no repo");

        let local_repo = tmp.path().join("local-widget");
        std::fs::create_dir(&local_repo)?;
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&local_repo)
            .args(["init", "-q"])
            .status()?;
        assert!(status.success(), "git init must succeed");
        let sub = local_repo.join("src");
        std::fs::create_dir(&sub)?;
        assert_eq!(
            repo_for_dir(&sub)?.as_deref(),
            Some("local-widget"),
            "a git-init repo with no origin falls back to its toplevel directory basename"
        );

        // A checkout named `global` gives no default: `global` means team-wide.
        let reserved = tmp.path().join("Global");
        std::fs::create_dir(&reserved)?;
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&reserved)
            .args(["init", "-q"])
            .status()?;
        assert!(status.success(), "git init must succeed");
        let Err(err) = repo_for_dir(&reserved) else {
            anyhow::bail!("a checkout named global has no default");
        };
        assert!(err.to_string().contains("pass --repo <name>"), "{err}");
        assert!(err.to_string().contains("`Global`"), "{err}");
        Ok(())
    }

    #[test]
    fn team_flag_is_parsed_and_empty_value_is_rejected() -> anyhow::Result<()> {
        let (_, _, daemon) = request(
            "recall",
            &strings(&["--team", "hippius", "--repo", "global", "query"]),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected request"))?;
        assert_eq!(daemon.team.as_deref(), Some("hippius"));

        assert!(
            request("recall", &strings(&["--team=", "--repo", "global", "q"])).is_err(),
            "empty --team= must fail instead of silently falling back"
        );
        Ok(())
    }
}
