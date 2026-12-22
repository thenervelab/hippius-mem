//! `hippius-mem hook`: run a hook that ships inside this binary.
//!
//! A provisioned repository holds one shim per hook (see `crate::setup`'s
//! hook module). The shim calls `hook run <name>`, which runs the embedded
//! script with the hook's stdin, stdout and stderr and exits with its status,
//! so the agent sees exactly what it saw when the script itself was the hook.
//! `hook supports <name>` lets a shim ask whether this binary has the hook
//! before relying on it.
//!
//! Hooks must never break a session: everything that goes wrong here (no
//! `bash`, an unknown hook, a repository that cannot be named) exits 0 with a
//! line on stderr, which lets the edit or stop go ahead.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// The environment variable that names the repository a hook runs for. The
/// shim sets it from its own location; the scripts read it.
pub(crate) const REPO_ROOT_ENV: &str = "HIPPIUS_MEM_HOOK_REPO_ROOT";
/// The environment variable that names this binary to the script, so the
/// script calls back into the same binary that is running it.
const BIN_ENV: &str = "HIPPIUS_MEM_HOOK_BIN";

/// The most of a session-start hook's stdin read to find its session id; the
/// hook still receives all of it.
const SESSION_START_INPUT_LIMIT: u64 = 1024 * 1024;

const USAGE: &str = "\
usage:
  hippius-mem hook run <name>        run a hook for the repository named by
                                     HIPPIUS_MEM_HOOK_REPO_ROOT, passing stdin through
  hippius-mem hook supports <name>   exit 0 when this binary has the hook
  hippius-mem hook list              print the hook names

Hook shims in .claude/hooks/ call these; `hippius-mem init` writes the shims.";

/// Run the `hook` subcommand. `run` does not return when the hook ran: the
/// process exits with the hook's status.
///
/// # Errors
///
/// Returns an error for an unknown action or a missing hook name.
pub(crate) fn run(args: &[String]) -> anyhow::Result<()> {
    let mut out = std::io::stdout();
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => writeln!(out, "{USAGE}")?,
        Some("list") => {
            for name in crate::setup::hook_names() {
                writeln!(out, "{name}")?;
            }
        }
        Some("supports") => {
            let name = hook_name(args)?;
            if crate::setup::hook_script(name).is_none() {
                exit_with(1);
            }
        }
        Some("run") => run_hook(hook_name(args)?),
        Some(other) => anyhow::bail!(
            "unknown `hook` action `{}`\n{USAGE}",
            crate::cli::shown_subcommand(other)
        ),
    }
    Ok(())
}

/// The hook name after the action, or an error naming the usage.
fn hook_name(args: &[String]) -> anyhow::Result<&str> {
    args.get(1)
        .map(String::as_str)
        .ok_or_else(|| anyhow::anyhow!("`hook` needs a hook name\n{USAGE}"))
}

/// Run the hook called `name` and exit with its status. Returns only when
/// there was nothing to run.
fn run_hook(name: &str) {
    let Some(script) = crate::setup::hook_script(name) else {
        note(&format!("this binary has no `{name}` hook; nothing run"));
        return;
    };
    let repo_root = std::env::var_os(REPO_ROOT_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let Some(repo_root) = repo_root else {
        note(&format!("{REPO_ROOT_ENV} is not set; `{name}` not run"));
        return;
    };
    // Once per session start, before the session's own hooks run, bring this
    // repository's shims and instruction blocks up to this binary. A
    // session-start hook's input is read here for its session id and handed
    // to the script unchanged.
    let input = if crate::setup::hook_runs_at_session_start(name) {
        let mut input = Vec::new();
        let _ = std::io::stdin()
            .take(SESSION_START_INPUT_LIMIT)
            .read_to_end(&mut input);
        if crate::setup::hook_refreshes_repo(name, &repo_root, &session_id(&input)) {
            crate::setup::refresh_repo_from_session_hook(&repo_root);
        }
        Some(input)
    } else {
        None
    };
    let mut command = Command::new("bash");
    command
        .arg("-c")
        .arg(script.as_ref())
        .arg(format!("hippius-mem-{name}.sh"))
        .env(REPO_ROOT_ENV, &repo_root);
    if let Ok(exe) = std::env::current_exe() {
        command.env(BIN_ENV, exe);
    }
    let status = match input {
        None => command.status(),
        Some(input) => command.stdin(Stdio::piped()).spawn().and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                // The script may exit without reading its input.
                let _ = stdin.write_all(&input);
                // Anything past the limit goes on to the script as it was.
                let _ = std::io::copy(&mut std::io::stdin(), &mut stdin);
            }
            child.wait()
        }),
    };
    match status {
        // A hook killed by a signal has no code; let the session go on.
        Ok(status) => exit_with(status.code().unwrap_or(0)),
        Err(err) => note(&format!("cannot start bash for the `{name}` hook: {err}")),
    }
}

/// The session identity in a hook's JSON input, derived as the hook scripts
/// derive it: `session_id`, `sessionId` or `conversationId`, else
/// `transcript:` followed by `transcript_path` (or `transcriptPath`); empty
/// when there is none.
fn session_id(input: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(input) else {
        return String::new();
    };
    let field = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| {
                value
                    .get(*key)
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_owned)
    };
    field(&["session_id", "sessionId", "conversationId"])
        .or_else(|| {
            field(&["transcript_path", "transcriptPath"]).map(|path| format!("transcript:{path}"))
        })
        .unwrap_or_default()
}

/// Exit with `code`. `main` maps every error to exit status 1 and prints it;
/// a hook's own status (2 blocks an edit) and a silent "no" from `supports`
/// have to be set directly. Nothing is left to flush: the child wrote to the
/// inherited stdout itself.
#[expect(
    clippy::exit,
    reason = "a hook runner must exit with the hook's status; see the doc comment"
)]
fn exit_with(code: i32) -> ! {
    std::process::exit(code)
}

/// One line on stderr. With exit 0 an agent host ignores it; it is there for a
/// person running the shim by hand.
fn note(message: &str) {
    let _ = writeln!(std::io::stderr(), "hippius-mem hook: {message}");
}

#[cfg(test)]
mod tests {
    use super::session_id;

    /// Review round 2, issue 4: the refresh claim is keyed like the scripts'
    /// per-session state, so two transcript-only sessions do not share a key.
    #[test]
    fn the_refresh_claim_uses_the_scripts_session_identity() {
        assert_eq!(
            session_id(br#"{"session_id":"a","transcript_path":"/t"}"#),
            "a"
        );
        assert_eq!(session_id(br#"{"sessionId":"b"}"#), "b");
        assert_eq!(session_id(br#"{"conversationId":"c"}"#), "c");
        assert_eq!(
            session_id(br#"{"transcript_path":"/t/1.jsonl"}"#),
            "transcript:/t/1.jsonl"
        );
        assert_eq!(
            session_id(br#"{"transcriptPath":"/t/2.jsonl"}"#),
            "transcript:/t/2.jsonl"
        );
        assert_ne!(
            session_id(br#"{"transcript_path":"/t/1.jsonl"}"#),
            session_id(br#"{"transcript_path":"/t/2.jsonl"}"#)
        );
        assert_eq!(session_id(br#"{"cwd":"/r"}"#), "");
        assert_eq!(session_id(b"not json"), "");
    }
}
