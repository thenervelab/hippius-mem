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
fn commands(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start().trim_start_matches("Usage: ").trim_start();
            let mut words = line.strip_prefix("hippius-mem ")?.split_whitespace();
            let first = words.next().filter(|word| is_word(word))?;
            let second = words.next().filter(|word| is_word(word));
            Some(match second {
                Some(second) if GROUPS.contains(&first) => format!("{first} {second}"),
                _ => first.to_owned(),
            })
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

/// Every flag a usage text shows is in the reference, in a passage that names
/// one of the commands the text is about.
#[test]
fn every_usage_flag_is_in_the_reference() -> anyhow::Result<()> {
    let mut texts = Vec::new();
    usage_texts(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut texts,
    )?;
    assert!(texts.len() >= 25, "found only {} usage texts", texts.len());

    let passages: Vec<&str> = REFERENCE
        .split("\n- **")
        .flat_map(|part| part.split("\n#"))
        .collect();
    let mut missing = Vec::new();
    for text in &texts {
        let commands = commands(text);
        let documented: BTreeSet<&str> = passages
            .iter()
            .filter(|passage| commands.iter().any(|command| passage.contains(command)))
            .flat_map(|passage| flags(passage))
            .collect();
        for flag in flags(text) {
            if flag != "--help" && !documented.contains(flag) {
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

/// Every flag in the heading of a command's reference entry is in a usage text
/// that is about that command.
#[test]
fn every_reference_heading_flag_is_in_a_usage_text() -> anyhow::Result<()> {
    let mut texts = Vec::new();
    usage_texts(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut texts,
    )?;
    let mut checked = 0;
    let mut unknown = Vec::new();
    for entry in REFERENCE.split("\n- **`").skip(1) {
        let heading = entry.split("`**").next().unwrap_or_default();
        let name = heading.split_whitespace().next().unwrap_or_default();
        let shown: BTreeSet<&str> = texts
            .iter()
            .filter(|text| {
                commands(text)
                    .iter()
                    .any(|command| command.split(' ').next() == Some(name))
            })
            .flat_map(|text| flags(text))
            .collect();
        if shown.is_empty() {
            continue;
        }
        checked += 1;
        for flag in flags(heading) {
            if !shown.contains(flag) {
                unknown.push(format!("{flag} of `{name}`"));
            }
        }
    }
    assert!(checked >= 20, "checked only {checked} reference entries");
    assert!(
        unknown.is_empty(),
        "docs/REFERENCE.md headings show flags no usage text has: {unknown:#?}"
    );
    Ok(())
}
