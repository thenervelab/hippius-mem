//! The usage texts in `src/` and `docs/REFERENCE.md` name the same commands and
//! flags, so neither can gain or lose one without the other.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::collections::BTreeSet;
use std::path::Path;

const REFERENCE: &str = include_str!("../../../docs/REFERENCE.md");

/// Commands whose first word only opens a group: the second word belongs to
/// the name.
const GROUPS: [&str; 3] = ["admin", "team", "taste"];

/// Every usage text of the crate: the constants named `*USAGE` or `*HELP` that
/// show a command line.
fn usage_texts(dir: &Path, found: &mut Vec<String>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            usage_texts(&path, found)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = std::fs::read_to_string(&path)?;
            for opening in ["USAGE: &str =", "HELP: &str ="] {
                for text in source.split(opening).skip(1) {
                    let text = text.trim_start().trim_start_matches('"');
                    let end = text.find("\";").unwrap_or(text.len());
                    let text = text[..end].replace("\\n", "\n").replace("\\x20", " ");
                    if !commands(&text).is_empty() {
                        found.push(text);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The commands `text` shows a line for, such as `doctor` or `admin rekey`.
/// A line can show several, as in `usage: admin quarantine .. | admin reseal`.
fn commands(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim_start();
        let synopsis = line
            .strip_prefix("Usage: ")
            .or_else(|| line.strip_prefix("usage: "));
        let shown = synopsis.unwrap_or(line).trim_start();
        let shown = match (shown.strip_prefix("hippius-mem "), synopsis) {
            (Some(shown), _) => shown,
            (None, Some(_)) => shown,
            (None, None) => continue,
        };
        found.extend(command(shown));
        found.extend(
            shown
                .match_indices("| admin ")
                .filter_map(|(at, _)| command(&shown[at + 2..])),
        );
    }
    found
}

/// The command `shown` starts with.
fn command(shown: &str) -> Option<String> {
    let mut words = shown.split_whitespace();
    let first = words.next().filter(|word| is_word(word))?;
    let second = words.next().filter(|word| is_word(word));
    Some(match second {
        Some(second) if GROUPS.contains(&first) => format!("{first} {second}"),
        _ => first.to_owned(),
    })
}

/// Whether the reference entry with this `heading` is about `command`: it names
/// it, or it is the entry of the group (`taste <list|get|..>`) that has it.
fn is_about(heading: &str, command: &str) -> bool {
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| !(c.is_ascii_lowercase() || c == '-'))
            .filter(|word| !word.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    let (heading_words, command_words) = (words(heading), words(command));
    if command_words.len() == 1 {
        return heading
            .split('`')
            .skip(1)
            .step_by(2)
            .any(|code| words(code).first() == command_words.first());
    }
    heading_words.first() == command_words.first()
        && (heading_words.get(1) == command_words.get(1)
            || heading.contains(" <") && heading_words.contains(&command_words[1])
            || heading.contains("<subcommand>"))
}

/// The reference's entries: each heading with the text under it.
fn entries() -> Vec<(&'static str, &'static str)> {
    REFERENCE
        .split("\n- **")
        .skip(1)
        .map(|entry| {
            let entry = entry.split("\n#").next().unwrap_or(entry);
            (entry.split("**").next().unwrap_or_default(), entry)
        })
        .collect()
}

fn is_word(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_lowercase())
        && text.chars().all(|c| c.is_ascii_lowercase() || c == '-')
}

/// The long flags in `text`.
fn flags(text: &str) -> BTreeSet<&str> {
    text.match_indices("--")
        .filter(|(at, _)| !text[..*at].ends_with(|c: char| c.is_alphanumeric() || c == '-'))
        .filter_map(|(at, _)| {
            let flag = &text[at..];
            let end = flag[2..]
                .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
                .map_or(flag.len(), |end| end + 2);
            (end > 2).then(|| flag[..end].trim_end_matches('-'))
        })
        .collect()
}

/// Every flag a usage text shows is in the reference entry of a command the
/// text is about. `--features` is Cargo's.
#[test]
fn every_usage_flag_is_in_the_reference() -> anyhow::Result<()> {
    let mut texts = Vec::new();
    usage_texts(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut texts,
    )?;
    assert!(texts.len() >= 35, "found only {} usage texts", texts.len());

    let entries = entries();
    let mut missing = Vec::new();
    for text in &texts {
        let commands = commands(text);
        let about: Vec<&str> = entries
            .iter()
            .filter(|(heading, _)| commands.iter().any(|command| is_about(heading, command)))
            .map(|(_, entry)| *entry)
            .collect();
        // A command without an entry of its own is described in running text.
        let documented: BTreeSet<&str> = if about.is_empty() {
            flags(REFERENCE)
        } else {
            about.iter().flat_map(|entry| flags(entry)).collect()
        };
        for flag in flags(text) {
            if !["--help", "--features"].contains(&flag) && !documented.contains(flag) {
                missing.push(format!("{flag} of {commands:?}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "docs/REFERENCE.md does not mention: {missing:#?}"
    );
    Ok(())
}

/// Every flag in the heading of a reference entry is in the usage text of a
/// command the entry is about. The program's own usage text lists every
/// command, so it is not evidence for any one of them.
#[test]
fn every_reference_heading_flag_is_in_a_usage_text() -> anyhow::Result<()> {
    let mut texts = Vec::new();
    usage_texts(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut texts,
    )?;
    texts.retain(|text| commands(text).len() < 20);
    let mut checked = 0;
    let mut unknown = Vec::new();
    for (heading, _) in entries() {
        let shown: BTreeSet<&str> = texts
            .iter()
            .filter(|text| {
                commands(text)
                    .iter()
                    .any(|command| is_about(heading, command))
            })
            .flat_map(|text| flags(text))
            .collect();
        if shown.is_empty() {
            continue;
        }
        checked += 1;
        for flag in flags(heading) {
            if !shown.contains(flag) {
                unknown.push(format!("{flag} of {heading}"));
            }
        }
    }
    assert!(checked >= 25, "checked only {checked} reference entries");
    assert!(
        unknown.is_empty(),
        "docs/REFERENCE.md headings show flags no usage text has: {unknown:#?}"
    );
    Ok(())
}
