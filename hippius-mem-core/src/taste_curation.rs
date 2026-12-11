//! Curation of coding-taste profiles: per-rule rationale, auto-maintained
//! summaries, and a read-only consolidation report.
//!
//! Everything here is a pure, deterministic function of a profile's topic,
//! scope and markdown body: no store access and no model calls, so the same
//! body always yields the same summary and the same report on every machine.
//!
//! # Rationale format
//!
//! A rule's one-line "why" is stored inline, at the end of its bullet:
//!
//! ```text
//! - Never call unwrap in library code (why: a panic takes the daemon down)
//! ```
//!
//! Inline keeps the rule and its reason on one line, so every line-based body
//! operation (truncating the oldest rules on delivery, `remove`, folding
//! duplicate profiles, a hand-edited `set`) carries or drops the two together,
//! and delivery shows the reason at no extra line cost. Rule equality
//! ([`crate::taste::rule_key`]) ignores the rationale, so a reworded or added
//! reason never turns one rule into two.
//!
//! # Auto-maintained summaries
//!
//! A profile whose summary nobody chose is regenerated from its body on every
//! write ([`auto_summary`]). Such a profile carries the tag
//! [`AUTO_SUMMARY_TAG`]; a profile still holding the historical default
//! (`Coding taste for <topic>`) counts as auto too. Passing a summary
//! explicitly removes the tag, and from then on the summary is never touched
//! (see [`resolve_summary`]).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::Serialize;

use crate::brief::single_line;
use crate::domain::{NoteId, RepoScope};
use crate::index::estimate_tokens;
use crate::taste::{
    AppendResult, TasteNoteView, TasteTopic, append_rule_to_body, body_rules, fenced_mask,
    heading_title, normalize_rule_text, normalized_bullet_text, render_taste_for_file, rule_key,
    strip_list_marker,
};

/// Opening marker of an inline rule rationale (`(why: <reason>)`), matched
/// ASCII case-insensitively.
pub const RATIONALE_MARKER: &str = "(why:";

/// Longest rationale kept, in characters; a longer one is cut at a word
/// boundary and ends with `…`, so one reason cannot crowd rules out of the
/// delivery budget.
pub const MAX_RATIONALE_CHARS: usize = 240;

/// Tag marking a taste profile whose summary is generated from its body (see
/// [`resolve_summary`]). Deliberately not under `taste:`, so it is never read
/// as a topic.
pub const AUTO_SUMMARY_TAG: &str = "taste-summary:auto";

/// Longest generated summary, in characters (the store allows 512).
pub const MAX_AUTO_SUMMARY_CHARS: usize = 300;

/// Longest single rule quoted in a generated summary, in characters.
const MAX_SUMMARY_RULE_CHARS: usize = 80;

/// Most rules quoted in a generated summary.
const SUMMARY_RULES: usize = 3;

/// Content-token Jaccard similarity at or above which two rules about the
/// same subject are reported (as near-duplicates, or as contradictions when
/// their polarity or preference direction differs).
pub const SIMILARITY_THRESHOLD: f64 = 0.6;

/// Most findings of one kind a [`ConsolidationReport`] lists.
pub const MAX_FINDINGS: usize = 50;

/// Split a trailing `(why: <reason>)` off a rule's text.
///
/// Returns the rule text before the marker and the trimmed reason (`None`
/// when there is no marker, or it is empty). The marker must follow
/// whitespace and close the text; text that is only a marker is returned
/// whole, as a rule.
#[must_use]
pub fn split_rationale(text: &str) -> (&str, Option<&str>) {
    let trimmed = text.trim_end();
    let Some(without_close) = trimmed.strip_suffix(')') else {
        return (text, None);
    };
    // ASCII lowercasing keeps every byte offset, so `open` indexes the original.
    let lowered = without_close.to_ascii_lowercase();
    let Some(open) = lowered.rfind(RATIONALE_MARKER) else {
        return (text, None);
    };
    let before = &without_close[..open];
    let rule = before.trim_end();
    if rule.is_empty() || !before.ends_with(char::is_whitespace) {
        return (text, None);
    }
    let why = without_close[open + RATIONALE_MARKER.len()..].trim();
    (rule, (!why.is_empty()).then_some(why))
}

/// Normalize a user/agent-supplied rationale onto one clean line: control and
/// invisible format characters removed, whitespace collapsed, a leading
/// `why:` dropped, any nested `(why:` defused, and the result cut to
/// [`MAX_RATIONALE_CHARS`]. `None` when nothing remains.
#[must_use]
pub fn normalize_rationale(raw: &str) -> Option<String> {
    let collapsed = single_line(raw)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut text = collapsed.as_str();
    if text
        .get(..4)
        .is_some_and(|head| head.eq_ignore_ascii_case("why:"))
    {
        text = text[4..].trim_start();
    }
    // ASCII lowercasing keeps every byte offset, so one lowered copy serves
    // every search (lowering the rest again per match was quadratic).
    let lowered = text.to_ascii_lowercase();
    let mut defused = String::with_capacity(text.len());
    let mut from = 0;
    for (at, _) in lowered.match_indices(RATIONALE_MARKER) {
        defused.push_str(&text[from..at]);
        defused.push_str("(why");
        from = at + RATIONALE_MARKER.len();
    }
    defused.push_str(&text[from..]);
    let cleaned = defused.trim();
    (!cleaned.is_empty()).then(|| truncate_clean(cleaned, MAX_RATIONALE_CHARS))
}

/// Cut `text` to at most `max` characters, at a word boundary when one falls
/// in the second half, ending with `…` when anything was cut.
fn truncate_clean(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let keep: String = text.chars().take(max.saturating_sub(1)).collect();
    let cut = keep
        .rfind(char::is_whitespace)
        .filter(|&at| keep[..at].chars().count() >= max / 2)
        .map_or(keep.as_str(), |at| &keep[..at]);
    format!("{}…", cut.trim_end())
}

/// The bullet text of `rule` with its rationale: the rule normalized with
/// [`normalize_rule_text`], followed by ` (why: <reason>)` when `rationale`
/// (or, failing that, a rationale already written inline in `rule`) holds
/// one. `None` when the rule is empty.
#[must_use]
pub fn rule_with_rationale(rule: &str, rationale: Option<&str>) -> Option<String> {
    let line = normalize_rule_text(rule)?;
    let (bare, inline) = split_rationale(&line);
    let bare = normalize_rule_text(bare)?;
    let why = rationale
        .and_then(normalize_rationale)
        .or_else(|| inline.and_then(normalize_rationale));
    Some(match why {
        Some(why) => format!("{bare} (why: {why})"),
        None => bare,
    })
}

/// Append `rule` (which may end with an inline `(why: …)`) to a taste
/// profile body, like [`append_rule_to_body`].
///
/// When the profile already holds the rule (compared without rationale) and
/// `rule` carries a rationale the existing bullet lacks or words differently,
/// the existing bullet's rationale is replaced in place, keeping its position,
/// marker and rule wording; the result is then not `deduplicated`. Without a
/// rationale an existing rule is left exactly as it is.
#[must_use]
pub fn append_taste_rule(body: &str, rule: &str, section: Option<&str>) -> AppendResult {
    let Some(full) = rule_with_rationale(rule, None) else {
        return append_rule_to_body(body, rule, section);
    };
    if let (bare, Some(why)) = split_rationale(&full)
        && let Some(key) = rule_key(bare)
        && let Some(updated) = set_existing_rationale(body, &key, why)
    {
        return updated;
    }
    append_rule_to_body(body, &full, section)
}

/// Give every bullet of `body` whose rule key is `key` the rationale `why`.
/// `None` when no bullet holds that rule.
fn set_existing_rationale(body: &str, key: &str, why: &str) -> Option<AppendResult> {
    let lines: Vec<&str> = body.lines().collect();
    let fenced = fenced_mask(&lines);
    let mut found = false;
    let mut changed = false;
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for (&line, &is_fenced) in lines.iter().zip(&fenced) {
        if !is_fenced && normalized_bullet_text(line).as_deref() == Some(key) {
            found = true;
            let trimmed = line.trim_start();
            let indent = &line[..line.len() - trimmed.len()];
            let item = trimmed.trim_end();
            if let Some(content) = strip_list_marker(item) {
                let marker = &item[..item.len() - content.len()];
                let (bare, existing) = split_rationale(content);
                if existing.and_then(normalize_rationale).as_deref() != Some(why) {
                    out.push(format!("{indent}{marker}{} (why: {why})", bare.trim()));
                    changed = true;
                    continue;
                }
            }
        }
        out.push(line.to_owned());
    }
    if !found {
        return None;
    }
    if !changed {
        return Some(AppendResult {
            body: body.to_owned(),
            deduplicated: true,
        });
    }
    let mut joined = out.join("\n");
    if body.ends_with('\n') {
        joined.push('\n');
    }
    Some(AppendResult {
        body: joined,
        deduplicated: false,
    })
}

/// The bare rules of `body` (rationale removed), in body order.
fn bare_rules(body: &str) -> Vec<String> {
    body_rules(body)
        .into_iter()
        .filter_map(|(rule, _)| normalize_rule_text(split_rationale(&rule).0))
        .collect()
}

/// A one-line summary generated from a profile body: the rule count, then up
/// to three rules quoted from the end of the body (where `append` adds them),
/// each cut cleanly, then how many more there are. For example
/// `12 rules: Prefer thiserror in libraries; Never unwrap; Use let-else (+9 more)`.
///
/// Rationales are left out. A body with no bullet rule yields the topic's
/// default summary. The result is a single line of at most
/// [`MAX_AUTO_SUMMARY_CHARS`] characters.
#[must_use]
pub fn auto_summary(topic: &TasteTopic, body: &str) -> String {
    let rules = bare_rules(body);
    let total = rules.len();
    if total == 0 {
        return topic.default_summary();
    }
    let mut out = if total == 1 {
        "1 rule: ".to_owned()
    } else {
        format!("{total} rules: ")
    };
    let mut shown = 0_usize;
    for rule in rules.iter().rev().take(SUMMARY_RULES) {
        let piece = truncate_clean(&single_line(rule), MAX_SUMMARY_RULE_CHARS);
        let separator = if shown == 0 { "" } else { "; " };
        let left_after = total - shown - 1;
        let more = if left_after == 0 {
            0
        } else {
            format!(" (+{left_after} more)").chars().count()
        };
        let length = out.chars().count() + separator.len() + piece.chars().count() + more;
        if shown > 0 && length > MAX_AUTO_SUMMARY_CHARS {
            break;
        }
        out.push_str(separator);
        out.push_str(&piece);
        shown += 1;
    }
    if shown < total {
        let _ = write!(out, " (+{} more)", total - shown);
    }
    out
}

/// Whether a profile's current summary is generated rather than chosen: it
/// carries [`AUTO_SUMMARY_TAG`], or it is still the topic's default summary.
#[must_use]
pub fn is_auto_summary(topic: &TasteTopic, summary: &str, tags: &BTreeSet<String>) -> bool {
    tags.contains(AUTO_SUMMARY_TAG) || summary.trim() == topic.default_summary()
}

/// The summary a taste write stores, from [`resolve_summary`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SummaryChoice {
    /// The one-line summary to store.
    pub summary: String,
    /// Whether it is generated, so the profile must carry
    /// [`AUTO_SUMMARY_TAG`] (see [`set_auto_summary_tag`]).
    pub auto: bool,
}

/// Decide the summary of a profile being written with body `body`.
///
/// `existing` is the profile's current summary and tags (`None` when the
/// write creates it); `explicit` is a summary the caller passed.
///
/// - An explicit summary wins and makes the summary user-chosen, except that
///   one equal to the current summary (a client echoing back what it read)
///   changes nothing, and one equal to the topic's default stays generated.
/// - Without one, a user-chosen summary is kept unchanged, and a generated
///   (or default) one is regenerated with [`auto_summary`].
#[must_use]
pub fn resolve_summary(
    topic: &TasteTopic,
    existing: Option<(&str, &BTreeSet<String>)>,
    explicit: Option<&str>,
    body: &str,
) -> SummaryChoice {
    let generated = || SummaryChoice {
        summary: auto_summary(topic, body),
        auto: true,
    };
    let chosen = |text: &str| SummaryChoice {
        summary: text.to_owned(),
        auto: false,
    };
    let existing_auto =
        existing.is_none_or(|(summary, tags)| is_auto_summary(topic, summary, tags));
    let explicit = explicit.map(str::trim).filter(|s| !s.is_empty());
    match (explicit, existing) {
        (Some(text), Some((current, _))) if text == current.trim() => {
            if existing_auto {
                generated()
            } else {
                chosen(text)
            }
        }
        (Some(text), _) if text == topic.default_summary() => generated(),
        (Some(text), _) => chosen(text),
        (None, Some((current, _))) if !existing_auto => chosen(current),
        _ => generated(),
    }
}

/// Add or remove [`AUTO_SUMMARY_TAG`] in `tags` to match `auto`.
pub fn set_auto_summary_tag(tags: &mut BTreeSet<String>, auto: bool) {
    if auto {
        tags.insert(AUTO_SUMMARY_TAG.to_owned());
    } else {
        tags.remove(AUTO_SUMMARY_TAG);
    }
}

/// Estimated tokens the edit hook spends delivering this one profile in full:
/// [`render_taste_for_file`] of it alone, block header and footer included,
/// with no budget limit. Comparable with
/// [`crate::taste::DEFAULT_TASTE_INJECTION_BUDGET`], which every profile that
/// applies to a file (its language plus the cross-cutting topics) shares.
#[must_use]
pub fn delivery_tokens(topic: &TasteTopic, repo: &RepoScope, body: &str) -> usize {
    let view = TasteNoteView {
        id: NoteId::new(),
        topic: topic.clone(),
        repo: repo.clone(),
        summary: String::new(),
        body: Some(body.to_owned()),
    };
    render_taste_for_file("", None, &[view], usize::MAX).map_or(0, |text| estimate_tokens(&text))
}

/// One rule a [`ConsolidationReport`] finding points at.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct RuleRef {
    /// Zero-based position among the profile's rules, in body order.
    pub index: usize,
    /// The rule as written, rationale included.
    pub rule: String,
    /// The `## ` section it sits under, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

/// What a pair of rules has in common.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FindingKind {
    /// The same rule twice (equal ignoring list marker, case, whitespace and
    /// rationale).
    Exact,
    /// Different wording with mostly the same content words.
    Near,
    /// The same subject with opposite polarity (`always`/`use` against
    /// `never`/`avoid`/`don't`).
    AlwaysNever,
    /// Opposite preferences (`prefer A over B` against `prefer B over A`).
    PreferenceReversed,
}

/// Two rules a [`ConsolidationReport`] flags together.
#[derive(Clone, PartialEq, Debug, Serialize)]
pub struct RulePair {
    /// Why they are flagged.
    pub kind: FindingKind,
    /// Content-word Jaccard similarity of the compared parts, 0 to 1 (two
    /// decimals).
    pub similarity: f64,
    /// The earlier rule.
    pub a: RuleRef,
    /// The later rule.
    pub b: RuleRef,
}

/// A heading with nothing under it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct EmptySection {
    /// The heading's title.
    pub heading: String,
    /// One-based line number of the heading in the body.
    pub line: usize,
}

/// Candidate problems in one taste profile, for an agent (or the owner) to
/// act on: a read-only report that changes nothing.
///
/// The heuristics are cheap and deterministic, so treat findings as
/// candidates to judge, not verdicts: content words are compared after
/// lowercasing, dropping stopwords, polarity words and a plural `s`.
#[derive(Clone, PartialEq, Debug, Serialize)]
pub struct ConsolidationReport {
    /// How many bullet rules the profile holds.
    pub rule_count: usize,
    /// Estimated tokens delivering the whole profile costs
    /// ([`delivery_tokens`]).
    pub estimated_tokens: usize,
    /// The edit hook's per-file taste budget it is measured against.
    pub token_budget: usize,
    /// Whether the profile alone exceeds `token_budget`: delivery then drops
    /// its oldest rules.
    pub over_budget: bool,
    /// Rules that say the same thing (exactly, or in other words).
    pub near_duplicates: Vec<RulePair>,
    /// Rules that look like they contradict each other.
    pub contradictions: Vec<RulePair>,
    /// Headings with no rule or text under them.
    pub empty_sections: Vec<EmptySection>,
    /// Whether a findings list was cut at [`MAX_FINDINGS`].
    pub truncated: bool,
}

impl ConsolidationReport {
    /// Whether nothing was found and the profile fits its budget.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.over_budget
            && self.near_duplicates.is_empty()
            && self.contradictions.is_empty()
            && self.empty_sections.is_empty()
    }
}

/// Words dropped before rules are compared: function words, the polarity and
/// preference words parsed separately, and `use`, which most rules open with.
const STOPWORDS: &[&str] = &[
    "a",
    "always",
    "an",
    "and",
    "are",
    "as",
    "at",
    "avoid",
    "be",
    "by",
    "do",
    "don't",
    "dont",
    "for",
    "from",
    "in",
    "instead",
    "into",
    "is",
    "it",
    "its",
    "must",
    "mustn't",
    "never",
    "no",
    "not",
    "of",
    "on",
    "or",
    "over",
    "prefer",
    "rather",
    "should",
    "shouldn't",
    "than",
    "that",
    "the",
    "this",
    "to",
    "use",
    "using",
    "when",
    "with",
];

/// Leading word sequences that make a rule negative.
const NEGATIVE_LEADS: &[&[&str]] = &[
    &["never"],
    &["don't"],
    &["dont"],
    &["do", "not"],
    &["avoid"],
    &["no"],
    &["must", "not"],
    &["mustn't"],
    &["should", "not"],
    &["shouldn't"],
    &["not"],
];

/// Leading words that make a rule explicitly positive.
const POSITIVE_LEADS: &[&[&str]] = &[&["always"], &["do"], &["must"], &["should"]];

/// Lowercased words of `text`, split on anything but letters, digits, `_`
/// and an inner apostrophe.
fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !(c.is_alphanumeric() || c == '\'' || c == '_'))
        .map(|w| w.trim_matches('\''))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `word` without a plural `s`.
fn stem(word: &str) -> &str {
    if word.len() > 3 && word.ends_with('s') && !word.ends_with("ss") {
        &word[..word.len() - 1]
    } else {
        word
    }
}

/// The content words of `words`: stopwords dropped, plurals stemmed.
fn content(words: &[String]) -> BTreeSet<String> {
    words
        .iter()
        .filter(|w| !STOPWORDS.contains(&w.as_str()))
        .map(|w| stem(w).to_owned())
        .collect()
}

/// Jaccard similarity of two sets, `0.0` when either is empty.
fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let shared = a.intersection(b).count();
    let union = a.union(b).count();
    #[expect(
        clippy::cast_precision_loss,
        reason = "rule word counts are tiny, far below f64's exact integer range"
    )]
    let ratio = shared as f64 / union as f64;
    ratio
}

/// `value` rounded to two decimals.
fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Whether `words` starts with `lead`.
fn starts_with_lead(words: &[String], lead: &[&str]) -> bool {
    words.len() >= lead.len() && words.iter().zip(lead).all(|(w, l)| w == l)
}

/// A rule's parsed shape for the contradiction heuristics.
struct RuleShape {
    /// Its [`rule_key`], for exact duplicates.
    key: Option<String>,
    /// Content words of the whole rule.
    all: BTreeSet<String>,
    /// `true` for a negative rule.
    negative: bool,
    /// Content words of what the rule is about: after the polarity lead, or
    /// the preferred side of a preference.
    subject: BTreeSet<String>,
    /// `(preferred, over)` content words of a `prefer A over B` (or
    /// `use A instead of B`) rule.
    preference: Option<(BTreeSet<String>, BTreeSet<String>)>,
}

impl RuleShape {
    fn parse(rule: &str) -> Self {
        let bare = split_rationale(rule).0;
        let all_words = words(bare);
        let mut rest: &[String] = &all_words;
        let mut negative = false;
        if let Some(lead) = NEGATIVE_LEADS
            .iter()
            .find(|lead| starts_with_lead(rest, lead))
        {
            negative = true;
            rest = &rest[lead.len()..];
        } else if let Some(lead) = POSITIVE_LEADS
            .iter()
            .find(|lead| starts_with_lead(rest, lead))
        {
            rest = &rest[lead.len()..];
        }
        let preference = (!negative).then(|| preference_of(rest)).flatten();
        let subject = preference
            .as_ref()
            .map_or_else(|| content(rest), |(preferred, _)| preferred.clone());
        Self {
            key: rule_key(bare),
            all: content(&all_words),
            negative,
            subject,
            preference,
        }
    }
}

/// `(preferred, over)` content words of `prefer A over|to|instead of|rather
/// than B`, or `use A over|instead of|rather than B`.
fn preference_of(words: &[String]) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    let (first, rest) = words.split_first()?;
    let allows_to = match first.as_str() {
        "prefer" => true,
        "use" => false,
        _ => return None,
    };
    let (at, width) = rest.iter().enumerate().find_map(|(idx, word)| {
        let next = rest.get(idx + 1).map(String::as_str);
        match (word.as_str(), next) {
            ("over", _) => Some((idx, 1)),
            ("to", _) if allows_to => Some((idx, 1)),
            ("instead", Some("of")) | ("rather", Some("than")) => Some((idx, 2)),
            _ => None,
        }
    })?;
    let preferred = content(&rest[..at]);
    let over = content(&rest[at + width..]);
    (!preferred.is_empty() && !over.is_empty()).then_some((preferred, over))
}

/// The contradiction between two parsed rules, if any, with its similarity.
fn contradiction(a: &RuleShape, b: &RuleShape) -> Option<(FindingKind, f64)> {
    if let (Some((a_pref, a_over)), Some((b_pref, b_over))) = (&a.preference, &b.preference) {
        let similarity = jaccard(a_pref, b_over).min(jaccard(a_over, b_pref));
        return (similarity >= SIMILARITY_THRESHOLD)
            .then_some((FindingKind::PreferenceReversed, similarity));
    }
    if a.negative == b.negative {
        return None;
    }
    let similarity = jaccard(&a.subject, &b.subject);
    (similarity >= SIMILARITY_THRESHOLD).then_some((FindingKind::AlwaysNever, similarity))
}

/// Headings of `body` with no content before the next heading of the same or
/// a higher level (a sub-heading alone is not content; a fenced block is).
fn empty_sections(body: &str) -> Vec<EmptySection> {
    let lines: Vec<&str> = body.lines().collect();
    let fenced = fenced_mask(&lines);
    let heading_at = |idx: usize| {
        if fenced[idx] {
            None
        } else {
            heading_title(lines[idx])
        }
    };
    let mut out = Vec::new();
    for idx in 0..lines.len() {
        let Some((level, title)) = heading_at(idx) else {
            continue;
        };
        let mut has_content = false;
        for next in idx + 1..lines.len() {
            match heading_at(next) {
                Some((sub, _)) if sub <= level => break,
                Some(_) => {}
                None => {
                    if fenced[next] || !lines[next].trim().is_empty() {
                        has_content = true;
                        break;
                    }
                }
            }
        }
        if !has_content {
            out.push(EmptySection {
                heading: single_line(title),
                line: idx + 1,
            });
        }
    }
    out
}

/// Report candidate problems in the profile `topic` (in `repo`) whose body
/// is `body`, measured against `token_budget` (normally
/// [`crate::taste::DEFAULT_TASTE_INJECTION_BUDGET`]).
///
/// Pairs are compared once each, in body order. A pair that looks
/// contradictory is reported only as a contradiction, never also as a
/// near-duplicate. Each list holds at most [`MAX_FINDINGS`] entries.
#[must_use]
pub fn consolidation_report(
    topic: &TasteTopic,
    repo: &RepoScope,
    body: &str,
    token_budget: usize,
) -> ConsolidationReport {
    let rules = body_rules(body);
    let shapes: Vec<RuleShape> = rules
        .iter()
        .map(|(rule, _)| RuleShape::parse(rule))
        .collect();
    let rule_ref = |index: usize| RuleRef {
        index,
        rule: rules[index].0.clone(),
        section: rules[index].1.clone(),
    };
    let mut near_duplicates = Vec::new();
    let mut contradictions = Vec::new();
    let mut truncated = false;
    for (i, a) in shapes.iter().enumerate() {
        for (j, b) in shapes.iter().enumerate().skip(i + 1) {
            let finding = if a.key.is_some() && a.key == b.key {
                Some((FindingKind::Exact, 1.0))
            } else if let Some(found) = contradiction(a, b) {
                Some(found)
            } else {
                let similarity = jaccard(&a.all, &b.all);
                (similarity >= SIMILARITY_THRESHOLD).then_some((FindingKind::Near, similarity))
            };
            let Some((kind, similarity)) = finding else {
                continue;
            };
            let list = match kind {
                FindingKind::Exact | FindingKind::Near => &mut near_duplicates,
                FindingKind::AlwaysNever | FindingKind::PreferenceReversed => &mut contradictions,
            };
            if list.len() >= MAX_FINDINGS {
                truncated = true;
                continue;
            }
            list.push(RulePair {
                kind,
                similarity: round2(similarity),
                a: rule_ref(i),
                b: rule_ref(j),
            });
        }
    }
    let estimated_tokens = delivery_tokens(topic, repo, body);
    ConsolidationReport {
        rule_count: rules.len(),
        estimated_tokens,
        token_budget,
        over_budget: estimated_tokens > token_budget,
        near_duplicates,
        contradictions,
        empty_sections: empty_sections(body),
        truncated,
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup and assert on outcomes"
    )]

    use super::*;
    use crate::taste::{DEFAULT_TASTE_INJECTION_BUDGET, remove_rule_from_body};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn rust() -> Result<TasteTopic, Box<dyn std::error::Error>> {
        Ok(TasteTopic::parse("rust")?)
    }

    fn report(body: &str) -> Result<ConsolidationReport, Box<dyn std::error::Error>> {
        Ok(consolidation_report(
            &rust()?,
            &RepoScope::Global,
            body,
            DEFAULT_TASTE_INJECTION_BUDGET,
        ))
    }

    #[test]
    fn split_rationale_reads_the_trailing_marker_only() {
        assert_eq!(
            split_rationale("Never unwrap (why: panics kill the daemon)"),
            ("Never unwrap", Some("panics kill the daemon"))
        );
        assert_eq!(
            split_rationale("Cite issues (WHY: see (#12))"),
            ("Cite issues", Some("see (#12)"))
        );
        assert_eq!(
            split_rationale("Use Option (not null)"),
            ("Use Option (not null)", None)
        );
        assert_eq!(split_rationale("(why: alone)"), ("(why: alone)", None));
        assert_eq!(split_rationale("glued(why: x)"), ("glued(why: x)", None));
        assert_eq!(
            split_rationale("Empty reason (why: )"),
            ("Empty reason", None)
        );
    }

    #[test]
    fn normalize_rationale_cleans_and_caps() {
        assert_eq!(
            normalize_rationale("  why: panics\n take   prod down "),
            Some("panics take prod down".to_owned())
        );
        assert_eq!(normalize_rationale(" \n "), None);
        assert_eq!(
            normalize_rationale("nested (why: x)"),
            Some("nested (why x)".to_owned())
        );
        let long = "word ".repeat(100);
        let capped = normalize_rationale(&long).unwrap_or_default();
        assert!(capped.chars().count() <= MAX_RATIONALE_CHARS);
        assert!(capped.ends_with('…'));
    }

    #[test]
    fn rationale_is_stored_inline_and_ignored_by_dedupe() {
        let first = append_taste_rule("", "Never unwrap (why: panics)", Some("Errors"));
        assert_eq!(first.body, "## Errors\n- Never unwrap (why: panics)\n");
        assert!(!first.deduplicated);

        // The same rule without a reason is a duplicate and keeps the reason.
        let again = append_taste_rule(&first.body, "never  UNWRAP", None);
        assert!(again.deduplicated);
        assert_eq!(again.body, first.body);
        let plain = append_rule_to_body(&first.body, "Never unwrap", None);
        assert!(plain.deduplicated);

        // The same rule with the same reason is unchanged too.
        let same = append_taste_rule(&first.body, "Never unwrap (why: panics)", None);
        assert!(same.deduplicated);
    }

    #[test]
    fn a_new_rationale_replaces_the_old_one_in_place() {
        let body = "## Errors\n* Never unwrap\n- Use thiserror\n";
        let added = append_taste_rule(
            body,
            &rule_with_rationale("never unwrap", Some("prod")).unwrap_or_default(),
            None,
        );
        assert!(!added.deduplicated);
        assert_eq!(
            added.body,
            "## Errors\n* Never unwrap (why: prod)\n- Use thiserror\n"
        );
        let reworded = append_taste_rule(&added.body, "Never unwrap (why: daemon)", None);
        assert_eq!(
            reworded.body,
            "## Errors\n* Never unwrap (why: daemon)\n- Use thiserror\n"
        );
    }

    #[test]
    fn remove_takes_the_rationale_with_the_rule() {
        let body = "- Never unwrap (why: panics)\n- Use thiserror\n";
        let removed = remove_rule_from_body(body, "never unwrap");
        assert_eq!(removed.removed, 1);
        assert_eq!(removed.body, "- Use thiserror\n");
        let by_full_text = remove_rule_from_body(body, "Never unwrap (why: other)");
        assert_eq!(by_full_text.removed, 1);
    }

    #[test]
    fn rule_key_and_body_rules_round_trip_through_set() {
        // A `set` body written by hand keeps rationale text; rule keys ignore it.
        let body = "## Style\n- Prefer enums (why: readable)\n";
        let rules = body_rules(body);
        assert_eq!(rules[0].0, "Prefer enums (why: readable)");
        assert_eq!(rule_key(&rules[0].0), rule_key("prefer enums"));
    }

    #[test]
    fn numbered_list_profiles_are_visible_to_curation() -> TestResult {
        let body = "### Errors\n1. Never unwrap\n2) Prefer thiserror (why: typed)\n\n```\n3. fenced example\n```\n";
        let rules = body_rules(body);
        assert_eq!(
            rules,
            vec![
                ("Never unwrap".to_owned(), Some("Errors".to_owned())),
                (
                    "Prefer thiserror (why: typed)".to_owned(),
                    Some("Errors".to_owned())
                ),
            ]
        );
        assert_eq!(report(body)?.rule_count, 2);
        assert_eq!(
            auto_summary(&rust()?, body),
            "2 rules: Prefer thiserror; Never unwrap"
        );
        Ok(())
    }

    #[test]
    fn rule_with_rationale_prefers_the_explicit_reason() {
        assert_eq!(
            rule_with_rationale("- Use let-else (why: old)", Some("new")),
            Some("Use let-else (why: new)".to_owned())
        );
        assert_eq!(
            rule_with_rationale("Use let-else (why: kept)", None),
            Some("Use let-else (why: kept)".to_owned())
        );
        assert_eq!(rule_with_rationale("  ", Some("x")), None);
    }

    #[test]
    fn auto_summary_counts_and_quotes_the_latest_rules() -> TestResult {
        let topic = rust()?;
        assert_eq!(auto_summary(&topic, ""), "Coding taste for rust");
        assert_eq!(
            auto_summary(&topic, "prose only\n"),
            "Coding taste for rust"
        );
        assert_eq!(
            auto_summary(&topic, "- Never unwrap (why: panics)\n"),
            "1 rule: Never unwrap"
        );
        let body = "- A one\n- B two\n## X\n- C three\n- D four\n- E five\n";
        assert_eq!(
            auto_summary(&topic, body),
            "5 rules: E five; D four; C three (+2 more)"
        );
        let long_rule = format!("- {}\n", "lengthy ".repeat(60));
        let summary = auto_summary(&topic, &long_rule);
        assert!(summary.chars().count() <= MAX_AUTO_SUMMARY_CHARS);
        assert!(summary.ends_with('…'));
        assert!(!summary.contains('\n'));
        let many = (0..40)
            .map(|i| format!("- rule number {i} {}\n", "x".repeat(70)))
            .collect::<Vec<_>>()
            .concat();
        let summary = auto_summary(&topic, &many);
        assert!(summary.chars().count() <= MAX_AUTO_SUMMARY_CHARS);
        assert!(summary.starts_with("40 rules: rule number 39"));
        assert!(summary.ends_with("more)"));
        Ok(())
    }

    #[test]
    fn resolve_summary_never_overwrites_a_chosen_summary() -> TestResult {
        let topic = rust()?;
        let body = "- Never unwrap\n";
        let none = BTreeSet::new();
        let auto_tags: BTreeSet<String> = [AUTO_SUMMARY_TAG.to_owned()].into();

        // New profile, no summary given: generated.
        let created = resolve_summary(&topic, None, None, body);
        assert_eq!(
            created,
            SummaryChoice {
                summary: "1 rule: Never unwrap".to_owned(),
                auto: true
            }
        );
        // Legacy default summary counts as generated.
        let legacy = resolve_summary(&topic, Some(("Coding taste for rust", &none)), None, body);
        assert!(legacy.auto);
        assert_eq!(legacy.summary, "1 rule: Never unwrap");
        // Tagged generated summary is regenerated.
        let tagged = resolve_summary(&topic, Some(("3 rules: old", &auto_tags)), None, body);
        assert_eq!(tagged.summary, "1 rule: Never unwrap");
        // A chosen summary survives every write that does not pass one.
        let chosen = resolve_summary(&topic, Some(("Our Rust house style", &none)), None, body);
        assert_eq!(
            chosen,
            SummaryChoice {
                summary: "Our Rust house style".to_owned(),
                auto: false
            }
        );
        // An explicit summary becomes chosen...
        let explicit = resolve_summary(
            &topic,
            Some(("3 rules: old", &auto_tags)),
            Some(" Mine "),
            body,
        );
        assert_eq!(
            explicit,
            SummaryChoice {
                summary: "Mine".to_owned(),
                auto: false
            }
        );
        // ...unless it only echoes the current generated one, or is the default.
        let echoed = resolve_summary(
            &topic,
            Some(("3 rules: old", &auto_tags)),
            Some("3 rules: old"),
            body,
        );
        assert!(echoed.auto);
        let defaulted = resolve_summary(&topic, None, Some("Coding taste for rust"), body);
        assert!(defaulted.auto);
        let echoed_chosen = resolve_summary(&topic, Some(("Mine", &none)), Some("Mine"), body);
        assert!(!echoed_chosen.auto);

        let mut tags = none.clone();
        set_auto_summary_tag(&mut tags, true);
        assert!(tags.contains(AUTO_SUMMARY_TAG));
        set_auto_summary_tag(&mut tags, false);
        assert!(tags.is_empty());
        Ok(())
    }

    #[test]
    fn report_finds_exact_and_near_duplicates() -> TestResult {
        let found = report(
            "- Use thiserror for library errors\n\
             - Use thiserror for library errors and anyhow for binaries\n\
             - use THISERROR for library errors (why: typed)\n\
             - Keep functions short\n",
        )?;
        assert_eq!(found.rule_count, 4);
        let kinds: Vec<(FindingKind, usize, usize)> = found
            .near_duplicates
            .iter()
            .map(|p| (p.kind, p.a.index, p.b.index))
            .collect();
        assert!(kinds.contains(&(FindingKind::Exact, 0, 2)));
        assert!(kinds.contains(&(FindingKind::Near, 0, 1)));
        assert!(
            found
                .near_duplicates
                .iter()
                .all(|p| p.a.index != 3 && p.b.index != 3)
        );
        assert!(found.contradictions.is_empty());
        assert!(!found.is_clean());
        Ok(())
    }

    #[test]
    fn report_finds_always_never_contradictions() -> TestResult {
        let found = report(
            "## Errors\n- Always use unwrap in tests\n- Never use unwrap in tests\n\
             - Avoid panics\n- Panics in tests are fine\n- Do not use unwrap in production\n",
        )?;
        assert_eq!(found.contradictions.len(), 1);
        let pair = &found.contradictions[0];
        assert_eq!(pair.kind, FindingKind::AlwaysNever);
        assert_eq!((pair.a.index, pair.b.index), (0, 1));
        assert_eq!(pair.a.section.as_deref(), Some("Errors"));
        // Same polarity, same subject: a duplicate, not a contradiction.
        let same = report("- Never use unwrap\n- Don't use unwrap\n")?;
        assert!(same.contradictions.is_empty());
        assert_eq!(same.near_duplicates.len(), 1);
        Ok(())
    }

    #[test]
    fn report_finds_reversed_preferences() -> TestResult {
        let found = report(
            "- Prefer enums over boolean flags\n- Prefer boolean flags to enums\n\
             - Use iterators instead of index loops\n- Prefer early returns over nesting\n",
        )?;
        assert_eq!(found.contradictions.len(), 1);
        assert_eq!(
            found.contradictions[0].kind,
            FindingKind::PreferenceReversed
        );
        assert_eq!(
            (
                found.contradictions[0].a.index,
                found.contradictions[0].b.index
            ),
            (0, 1)
        );
        // A ban of what another rule prefers contradicts it too.
        let banned = report("- Prefer anyhow over thiserror\n- Never use anyhow\n")?;
        assert_eq!(banned.contradictions.len(), 1);
        assert_eq!(banned.contradictions[0].kind, FindingKind::AlwaysNever);
        Ok(())
    }

    #[test]
    fn report_finds_empty_sections() -> TestResult {
        let found = report(
            "## Errors\n\n## Naming\n- Use snake_case\n## Parent\n### Child\n\n# Top\n```\ncode\n```\n",
        )?;
        let headings: Vec<(&str, usize)> = found
            .empty_sections
            .iter()
            .map(|s| (s.heading.as_str(), s.line))
            .collect();
        assert_eq!(headings, vec![("Errors", 1), ("Parent", 5), ("Child", 6)]);
        Ok(())
    }

    #[test]
    fn report_flags_a_profile_over_the_delivery_budget() -> TestResult {
        let small = report("- Never unwrap\n")?;
        assert!(!small.over_budget);
        assert!(small.estimated_tokens > 0);
        assert_eq!(small.token_budget, DEFAULT_TASTE_INJECTION_BUDGET);
        assert!(small.is_clean());

        let big = (0..200)
            .map(|i| format!("- distinct rule {i} about topic{i} and thing{i}\n"))
            .collect::<Vec<_>>()
            .concat();
        let large = report(&big)?;
        assert!(large.over_budget);
        assert!(large.estimated_tokens > DEFAULT_TASTE_INJECTION_BUDGET);
        Ok(())
    }

    #[test]
    fn report_caps_each_list() -> TestResult {
        let body = "- Never unwrap\n".repeat(20);
        let found = report(&body)?;
        assert_eq!(found.near_duplicates.len(), MAX_FINDINGS);
        assert!(found.truncated);
        Ok(())
    }

    #[test]
    fn report_serializes_kinds_in_snake_case() -> TestResult {
        let found = report("- Prefer a1 over b1\n- Prefer b1 over a1\n")?;
        let json = serde_json::to_value(&found)?;
        assert_eq!(json["contradictions"][0]["kind"], "preference_reversed");
        assert_eq!(json["over_budget"], false);
        Ok(())
    }
}
