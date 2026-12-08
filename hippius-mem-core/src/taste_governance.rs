//! Owner governance for coding taste: only the team owner's signed writes
//! count as taste, and teammates propose rules the owner accepts or denies.
//!
//! # Why the read side enforces it
//!
//! Every member can write to the shared bucket and can `Edit` or `Forget` any
//! note: convergence is last-writer-wins, so the index record of a profile
//! carries whoever wrote last. No server can refuse such a write. Ownership is
//! therefore enforced where taste is READ: a profile counts only in the
//! version its owner signed.
//!
//! The owner is the team's founder key: the founder of the signed member
//! manifest in force, or the pinned founder when no manifest exists yet. The
//! recovery key does not count. A team with neither is *open*: every member's
//! write is taste, as before this module existed.
//!
//! [`TasteAuthority`] is that read-side view. The store builds it
//! (`MemoryStore::taste_authority`) by converging only the owner's own signed
//! ops: a teammate's `Edit` of an owner's profile, a `Forget` of it, or a
//! relation that would demote it are simply not in that op set, so they can
//! neither replace, hide nor delete the owner's version. They stay visible as
//! [`UnsanctionedTaste`] instead, and the rules they add become proposals.
//!
//! # Proposals
//!
//! A proposal is an ordinary note of type [`NoteType::Context`] carrying a
//! reserved `taste-proposal:<topic>` tag and a `taste-rule:<digest>` tag, with
//! a small `key: value` body ([`ProposalBody`]). No new `NoteType` variant and
//! no new op kind: older binaries read a proposal as a context note, which
//! their brief lists only in its one-line index, never as a convention.
//!
//! The owner decides by editing the proposal note into `status: accepted` or
//! `status: denied`. Like the profiles, a decision counts only in a version the
//! owner signed, so a member cannot forge one by editing the note: the
//! proposal stays pending.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::brief::single_line;
use crate::crypto::content_hash;
use crate::domain::{NoteId, NoteType, RepoScope, Ss58, Timestamp};
use crate::index::IndexRecord;
use crate::taste::{TasteTopic, body_rules, normalize_rule_text, rule_key, taste_topic_of};

/// Reserved tag prefix of a taste proposal note (`taste-proposal:<topic>`).
pub const TASTE_PROPOSAL_TAG_PREFIX: &str = "taste-proposal:";

/// Reserved tag prefix carrying a digest of a proposal's change and rule
/// (`taste-rule:<hex>`), so an identical pending proposal is found from the
/// index without opening every proposal body.
pub const TASTE_RULE_TAG_PREFIX: &str = "taste-rule:";

/// Longest rationale or decision reason kept on a proposal, in characters.
pub const MAX_PROPOSAL_NOTE_CHARS: usize = 1000;

/// Longest rule excerpt put in a proposal's one-line summary, in characters.
const SUMMARY_RULE_CHARS: usize = 300;

/// What a proposal asks the owner to change in a profile.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProposalChange {
    /// Add the rule to the profile.
    Add,
    /// Remove the rule from the profile.
    Remove,
}

impl ProposalChange {
    /// The wire spelling (`"add"` / `"remove"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "add" => Some(Self::Add),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

impl fmt::Display for ProposalChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a proposal stands.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProposalStatus {
    /// Waiting for the owner.
    Pending,
    /// The owner applied it to the profile.
    Accepted,
    /// The owner declined it.
    Denied,
}

impl ProposalStatus {
    /// The wire spelling (`"pending"`, `"accepted"`, `"denied"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Denied => "denied",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "accepted" => Self::Accepted,
            "denied" => Self::Denied,
            _ => Self::Pending,
        }
    }
}

impl fmt::Display for ProposalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The structured body of a taste proposal note.
///
/// Rendered as one `key: value` line per field ([`ProposalBody::render`]) so
/// a person reading the note with `get` sees plain text, and parsed back with
/// [`ProposalBody::parse`]. Every value is kept on one line.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProposalBody {
    /// Add or remove.
    pub change: ProposalChange,
    /// The rule, normalized with [`normalize_rule_text`].
    pub rule: String,
    /// The `## ` section an accepted `add` goes under, if any.
    pub section: Option<String>,
    /// Why the proposer wants it.
    pub rationale: Option<String>,
    /// Where it stands. Only meaningful in a version the owner signed: a
    /// proposer's own `status` line is ignored.
    pub status: ProposalStatus,
    /// The owner's reason for a decision (always worth giving on a deny).
    pub reason: Option<String>,
    /// Who proposed it. Recorded so a decision version, which the owner signs,
    /// still names the proposer.
    pub proposer: Option<Ss58>,
}

/// Clamp `text` to one line of at most `max` characters, or `None` when blank.
fn clean_field(text: Option<&str>, max: usize) -> Option<String> {
    let one = single_line(text?);
    let collapsed = one.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    Some(collapsed.chars().take(max).collect())
}

impl ProposalBody {
    /// A new pending proposal, or `None` when `rule` is empty once normalized.
    #[must_use]
    pub fn pending(
        change: ProposalChange,
        rule: &str,
        section: Option<&str>,
        rationale: Option<&str>,
        proposer: Option<Ss58>,
    ) -> Option<Self> {
        Some(Self {
            change,
            rule: normalize_rule_text(rule)?,
            section: clean_field(section, MAX_PROPOSAL_NOTE_CHARS)
                .map(|s| s.trim_start_matches('#').trim().to_owned())
                .filter(|s| !s.is_empty()),
            rationale: clean_field(rationale, MAX_PROPOSAL_NOTE_CHARS),
            status: ProposalStatus::Pending,
            reason: None,
            proposer,
        })
    }

    /// This proposal decided as `status` with an optional `reason`.
    #[must_use]
    pub fn decided(&self, status: ProposalStatus, reason: Option<&str>) -> Self {
        Self {
            status,
            reason: clean_field(reason, MAX_PROPOSAL_NOTE_CHARS),
            ..self.clone()
        }
    }

    /// Render as the note body: a header line, then one `key: value` line per
    /// field that has a value.
    #[must_use]
    pub fn render(&self, topic: &TasteTopic) -> String {
        let mut out = format!(
            "Proposed change to taste:{topic}, {}: owner review decides whether it applies.\n\n",
            self.status
        );
        let mut field = |key: &str, value: &str| {
            out.push_str(key);
            out.push_str(": ");
            out.push_str(&single_line(value));
            out.push('\n');
        };
        field("change", self.change.as_str());
        field("rule", &self.rule);
        if let Some(section) = &self.section {
            field("section", section);
        }
        if let Some(rationale) = &self.rationale {
            field("rationale", rationale);
        }
        if let Some(proposer) = &self.proposer {
            field("proposer", proposer.as_str());
        }
        field("status", self.status.as_str());
        if let Some(reason) = &self.reason {
            field("reason", reason);
        }
        out
    }

    /// Parse a body written by [`ProposalBody::render`]. The first line for
    /// each key wins; unknown lines are ignored. `None` without a usable
    /// `rule:` line.
    #[must_use]
    pub fn parse(body: &str) -> Option<Self> {
        let mut fields: HashMap<&str, &str> = HashMap::new();
        for line in body.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            if matches!(
                key,
                "change" | "rule" | "section" | "rationale" | "proposer" | "status" | "reason"
            ) {
                fields.entry(key).or_insert(value.trim());
            }
        }
        let rule = normalize_rule_text(fields.get("rule")?)?;
        Some(Self {
            change: fields
                .get("change")
                .and_then(|raw| ProposalChange::parse(raw))
                .unwrap_or(ProposalChange::Add),
            rule,
            section: clean_field(fields.get("section").copied(), MAX_PROPOSAL_NOTE_CHARS),
            rationale: clean_field(fields.get("rationale").copied(), MAX_PROPOSAL_NOTE_CHARS),
            status: fields
                .get("status")
                .map_or(ProposalStatus::Pending, |raw| ProposalStatus::parse(raw)),
            reason: clean_field(fields.get("reason").copied(), MAX_PROPOSAL_NOTE_CHARS),
            proposer: fields
                .get("proposer")
                .and_then(|raw| Ss58::new((*raw).to_owned()).ok()),
        })
    }
}

/// The `taste-rule:<hex>` tag of a `change` of `rule`, or `None` for an empty
/// rule. Two proposals carry the same tag exactly when they make the same
/// change to the same rule (compared like [`rule_key`]).
#[must_use]
pub fn proposal_rule_tag(change: ProposalChange, rule: &str) -> Option<String> {
    let key = rule_key(rule)?;
    let digest = content_hash(format!("{change}\n{key}").as_bytes()).to_hex();
    Some(format!("{TASTE_RULE_TAG_PREFIX}{}", &digest[..32]))
}

/// The tag set of a new proposal note.
#[must_use]
pub fn proposal_tags(topic: &TasteTopic, change: ProposalChange, rule: &str) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    tags.insert(format!("{TASTE_PROPOSAL_TAG_PREFIX}{topic}"));
    if let Some(tag) = proposal_rule_tag(change, rule) {
        tags.insert(tag);
    }
    tags
}

/// The one-line summary of a new proposal note.
#[must_use]
pub fn proposal_summary(topic: &TasteTopic, change: ProposalChange, rule: &str) -> String {
    let excerpt: String = single_line(rule).chars().take(SUMMARY_RULE_CHARS).collect();
    format!("Taste proposal ({change}) for taste:{topic}: {excerpt}")
}

/// The topic of a taste proposal note, or `None` when `record` is not one.
///
/// Only a [`NoteType::Context`] note is a proposal, so a convention or gotcha
/// that happens to carry the tag stays what it is.
#[must_use]
pub fn proposal_topic_of(record: &IndexRecord) -> Option<TasteTopic> {
    if record.note_type != NoteType::Context {
        return None;
    }
    record
        .tags
        .iter()
        .filter_map(|tag| tag.strip_prefix(TASTE_PROPOSAL_TAG_PREFIX))
        .find_map(|raw| TasteTopic::parse(raw).ok())
}

/// Whether `record` is a taste proposal note.
#[must_use]
pub fn is_taste_proposal_record(record: &IndexRecord) -> bool {
    proposal_topic_of(record).is_some()
}

/// A decision the owner signed on a proposal note.
#[derive(Clone, Debug)]
pub struct ProposalDecision {
    /// The proposal note.
    pub id: NoteId,
    /// The profile topic it concerns.
    pub topic: TasteTopic,
    /// The scope of the profile it concerns.
    pub scope: RepoScope,
    /// The owner-signed body: `status` is [`ProposalStatus::Accepted`] or
    /// [`ProposalStatus::Denied`].
    pub body: ProposalBody,
    /// When the owner signed it.
    pub decided: Timestamp,
}

/// A taste profile version no owner signed: a teammate's profile note, or a
/// teammate's edit sitting on top of an owner's profile.
#[derive(Clone, Debug)]
pub struct UnsanctionedTaste {
    /// The index record of that version (its `author` is the teammate).
    pub record: IndexRecord,
    /// The profile topic.
    pub topic: TasteTopic,
    /// `Some(id)` when it is an edit of the owner's profile `id` (the same
    /// note), `None` when it is a note no owner ever signed.
    pub shadows: Option<NoteId>,
}

/// The read-side view of which taste counts: see the module docs.
#[derive(Clone, Debug, Default)]
pub struct TasteAuthority {
    /// The owner whose signature makes taste authoritative, or `None` for an
    /// open team.
    pub owner: Option<Ss58>,
    /// The owner-signed version of every live taste profile, as index records
    /// (`object_key`/`cid` name that version, `relations` are the owner's
    /// own). Empty for an open team: there every indexed profile counts (see
    /// [`TasteAuthority::taste_records`]).
    pub profiles: Vec<IndexRecord>,
    /// Owner-signed decisions, by proposal note.
    pub decisions: BTreeMap<NoteId, ProposalDecision>,
    /// Taste profile versions no owner signed.
    pub unsanctioned: Vec<UnsanctionedTaste>,
    /// `true` when the op-log could not be read and this view fell back to the
    /// index alone: profiles whose current version the owner wrote. A
    /// teammate's edit then hides the owner's version instead of being
    /// ignored, and decisions are not known.
    pub degraded: bool,
}

impl TasteAuthority {
    /// The view of an open team (no owner): every indexed profile counts.
    #[must_use]
    pub fn open() -> Self {
        Self::default()
    }

    /// The fallback view built from the index alone, for when the op-log
    /// cannot be read: only profiles whose current version `owner` wrote
    /// count. Strictly safe (it never counts a teammate's write), but a
    /// teammate's edit of an owner profile hides it until the op-log is read.
    #[must_use]
    pub fn index_only(records: &[IndexRecord], owner: Ss58) -> Self {
        let mut profiles = Vec::new();
        let mut unsanctioned = Vec::new();
        for record in records {
            let Some(topic) = taste_topic_of(record) else {
                continue;
            };
            if record.author == owner {
                profiles.push(record.clone());
            } else {
                unsanctioned.push(UnsanctionedTaste {
                    record: record.clone(),
                    topic,
                    shadows: None,
                });
            }
        }
        Self {
            owner: Some(owner),
            profiles,
            decisions: BTreeMap::new(),
            unsanctioned,
            degraded: true,
        }
    }

    /// Whether the team has no owner, so every member's taste write counts.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.owner.is_none()
    }

    /// Whether `who` may change taste directly: the owner, or anyone in an
    /// open team.
    #[must_use]
    pub fn may_write(&self, who: &Ss58) -> bool {
        self.owner.as_ref().is_none_or(|owner| owner == who)
    }

    /// The records taste lookups ([`crate::taste::taste_records_in_scope`] and
    /// friends) should run over: `index` itself for an open team, the
    /// owner-signed [`TasteAuthority::profiles`] otherwise.
    #[must_use]
    pub fn taste_records<'a>(&'a self, index: &'a [IndexRecord]) -> &'a [IndexRecord] {
        if self.is_open() {
            index
        } else {
            &self.profiles
        }
    }

    /// The authoritative record of profile note `id`, if it is one.
    #[must_use]
    pub fn profile(&self, id: NoteId) -> Option<&IndexRecord> {
        self.profiles.iter().find(|record| record.note_id == id)
    }

    /// Whether an owner decision already covers a `change` of `rule` to
    /// `topic` in `scope`.
    #[must_use]
    pub fn decided(
        &self,
        scope: &RepoScope,
        topic: &TasteTopic,
        change: ProposalChange,
        rule: &str,
    ) -> bool {
        let Some(key) = rule_key(rule) else {
            return false;
        };
        self.decisions.values().any(|decision| {
            decision.scope == *scope
                && decision.topic == *topic
                && decision.body.change == change
                && rule_key(&decision.body.rule).as_deref() == Some(key.as_str())
        })
    }
}

/// Where a pending proposal comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalSource {
    /// A proposal note, written by `taste append` (or `remove`/`set`) by a
    /// non-owner.
    Proposal,
    /// A rule a teammate wrote straight into a profile (an older client, or a
    /// direct `edit`): never authoritative, so it waits for the owner too.
    DirectWrite,
}

/// One change waiting for the owner.
#[derive(Clone, Debug)]
pub struct PendingProposal {
    /// The proposal note, or for [`ProposalSource::DirectWrite`] the profile
    /// note the teammate wrote (pass `rule` too when accepting or denying it).
    pub id: NoteId,
    /// Where it comes from.
    pub source: ProposalSource,
    /// The profile topic.
    pub topic: TasteTopic,
    /// The profile scope.
    pub scope: RepoScope,
    /// The change, rule, section and rationale.
    pub body: ProposalBody,
    /// Who proposed it (the author of the version it was read from).
    pub proposer: Ss58,
    /// Distinct teammates who seconded it (proposer and owner excluded).
    pub seconders: Vec<Ss58>,
    /// When it was last written.
    pub updated: Timestamp,
}

/// The changes a teammate's direct write `member_body` makes to the owner's
/// version `base_body` it was written over: every rule it adds, and, when it
/// is an edit of that very note (`shadows`), every rule it drops.
///
/// Only changes still open against the profile in force (`current_body`, the
/// owner's live version of the same slot) are kept: an addition the profile
/// already holds, or a removal of a rule it no longer holds, is left out, and
/// so is a change an owner decision already covers.
#[must_use]
pub fn direct_write_proposals(
    authority: &TasteAuthority,
    unsanctioned: &UnsanctionedTaste,
    member_body: &str,
    base_body: Option<&str>,
    current_body: Option<&str>,
) -> Vec<PendingProposal> {
    let current_keys: BTreeSet<String> = current_body
        .map(body_rules)
        .unwrap_or_default()
        .iter()
        .filter_map(|(rule, _)| rule_key(rule))
        .collect();
    let owner_rules = base_body.map(body_rules).unwrap_or_default();
    let owner_keys: BTreeSet<String> = owner_rules
        .iter()
        .filter_map(|(rule, _)| rule_key(rule))
        .collect();
    let member_rules = body_rules(member_body);
    let member_keys: BTreeSet<String> = member_rules
        .iter()
        .filter_map(|(rule, _)| rule_key(rule))
        .collect();
    let record = &unsanctioned.record;
    let scope = &record.scope.repo;
    let topic = &unsanctioned.topic;

    let mut changes: Vec<(ProposalChange, String, Option<String>)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (rule, section) in member_rules {
        let Some(key) = rule_key(&rule) else {
            continue;
        };
        if !owner_keys.contains(&key) && seen.insert(key) {
            changes.push((ProposalChange::Add, rule, section));
        }
    }
    if unsanctioned.shadows.is_some() {
        for (rule, section) in owner_rules {
            let Some(key) = rule_key(&rule) else {
                continue;
            };
            if !member_keys.contains(&key) && seen.insert(key) {
                changes.push((ProposalChange::Remove, rule, section));
            }
        }
    }

    changes
        .into_iter()
        .filter(|(change, rule, _)| {
            let present = rule_key(rule).is_some_and(|key| current_keys.contains(&key));
            match change {
                ProposalChange::Add => !present,
                ProposalChange::Remove => present,
            }
        })
        .filter(|(change, rule, _)| !authority.decided(scope, topic, *change, rule))
        .filter_map(|(change, rule, section)| {
            let body = ProposalBody::pending(
                change,
                &rule,
                section.as_deref(),
                None,
                Some(record.author.clone()),
            )?;
            Some(PendingProposal {
                id: record.note_id,
                source: ProposalSource::DirectWrite,
                topic: topic.clone(),
                scope: scope.clone(),
                body,
                proposer: record.author.clone(),
                seconders: Vec::new(),
                updated: record.updated,
            })
        })
        .collect()
}

/// The seconders of a proposal: distinct reinforcing authors other than the
/// proposer and the owner.
#[must_use]
pub fn seconders_of(record: &IndexRecord, owner: Option<&Ss58>) -> Vec<Ss58> {
    record
        .reinforcers
        .iter()
        .filter(|who| **who != record.author && Some(*who) != owner)
        .cloned()
        .collect()
}

/// A digest of everything in `records` an owner-signed taste view depends
/// on: every record `owner` wrote and every record carrying a `taste` tag, by
/// id, version, author and relations. A store caches its
/// [`TasteAuthority`] under this digest, so an unchanged index costs no
/// op-log read.
///
/// A teammate's `Edit` or `Forget` of an owner note changes or removes an
/// owner-authored record, so it changes the digest too.
#[must_use]
pub fn taste_fingerprint(records: &[IndexRecord], owner: Option<&Ss58>) -> crate::Blake3Hash {
    let mut relevant: Vec<&IndexRecord> = records
        .iter()
        .filter(|record| {
            Some(&record.author) == owner || record.tags.iter().any(|tag| tag.starts_with("taste"))
        })
        .collect();
    relevant.sort_by_key(|record| record.note_id);
    let mut buf = Vec::with_capacity(relevant.len() * 96 + 64);
    if let Some(owner) = owner {
        buf.extend_from_slice(owner.as_str().as_bytes());
    }
    buf.push(0);
    for record in relevant {
        buf.extend_from_slice(record.note_id.to_string().as_bytes());
        buf.extend_from_slice(record.cid.as_bytes());
        buf.extend_from_slice(record.author.as_str().as_bytes());
        for link in &record.relations {
            buf.extend_from_slice(link.to.to_string().as_bytes());
            buf.push(link.rel.wire_tag());
        }
        buf.push(0);
    }
    content_hash(&buf)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup and assert on outcomes"
    )]

    use super::*;
    use crate::domain::{Blake3Hash, Scope};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn ss58(c: char) -> Result<Ss58, Box<dyn std::error::Error>> {
        Ok(Ss58::new(c.to_string().repeat(48))?)
    }

    fn record(author: &Ss58, note_type: NoteType, tags: &[&str]) -> IndexRecord {
        IndexRecord {
            note_id: NoteId::new(),
            object_key: "team/global/mem/ver_0".to_owned(),
            cid: Blake3Hash::new([1_u8; 32]),
            scope: Scope {
                team: "team".to_owned(),
                repo: RepoScope::Global,
            },
            note_type,
            author: author.clone(),
            updated: Timestamp::new(1),
            lamport: 0,
            key_epoch: 0,
            tags: tags.iter().map(|&t| t.to_owned()).collect(),
            summary: "s".to_owned(),
            relations: Vec::new(),
            reinforcers: BTreeSet::new(),
            last_reinforced: None,
            embedding: None,
        }
    }

    #[test]
    fn proposal_body_round_trips_and_ignores_unknown_lines() -> TestResult {
        let topic = TasteTopic::parse("rust")?;
        let proposer = ss58('5')?;
        let body = ProposalBody::pending(
            ProposalChange::Add,
            "- Never use unwrap\nin prod",
            Some("## Errors"),
            Some("panics took prod down"),
            Some(proposer.clone()),
        )
        .ok_or("pending")?;
        assert_eq!(body.rule, "Never use unwrap in prod");
        assert_eq!(body.section.as_deref(), Some("Errors"));
        let rendered = body.render(&topic);
        assert!(rendered.contains("rule: Never use unwrap in prod\n"));
        assert_eq!(ProposalBody::parse(&rendered), Some(body.clone()));

        let denied = body.decided(ProposalStatus::Denied, Some("we use expect"));
        let parsed = ProposalBody::parse(&denied.render(&topic)).ok_or("parse")?;
        assert_eq!(parsed.status, ProposalStatus::Denied);
        assert_eq!(parsed.reason.as_deref(), Some("we use expect"));
        assert_eq!(parsed.proposer, Some(proposer));

        assert!(ProposalBody::parse("no rule here\nstatus: accepted").is_none());
        assert!(ProposalBody::pending(ProposalChange::Add, " - ", None, None, None).is_none());
        Ok(())
    }

    #[test]
    fn rule_tag_matches_equivalent_rules_and_separates_changes() {
        let a = proposal_rule_tag(ProposalChange::Add, "- Prefer  enums");
        assert_eq!(a, proposal_rule_tag(ProposalChange::Add, "prefer enums"));
        assert_ne!(a, proposal_rule_tag(ProposalChange::Remove, "prefer enums"));
        assert!(a.is_some_and(|tag| tag.len() <= 128));
        assert!(proposal_rule_tag(ProposalChange::Add, " ").is_none());
    }

    #[test]
    fn proposal_records_must_be_context_notes() -> TestResult {
        let who = ss58('5')?;
        let proposal = record(&who, NoteType::Context, &["taste-proposal:rs"]);
        assert_eq!(
            proposal_topic_of(&proposal).map(|t| t.to_string()),
            Some("rust".to_owned())
        );
        let convention = record(&who, NoteType::Convention, &["taste-proposal:rust"]);
        assert!(!is_taste_proposal_record(&convention));
        Ok(())
    }

    #[test]
    fn index_only_counts_owner_profiles_and_flags_the_rest() -> TestResult {
        let owner = ss58('5')?;
        let member = ss58('6')?;
        let records = vec![
            record(&owner, NoteType::Convention, &["taste:rust"]),
            record(&member, NoteType::Convention, &["taste:python"]),
            record(&member, NoteType::Gotcha, &["taste:go"]),
        ];
        let view = TasteAuthority::index_only(&records, owner.clone());
        assert!(view.degraded && !view.is_open());
        assert_eq!(view.profiles.len(), 1);
        assert_eq!(view.unsanctioned.len(), 1);
        assert!(view.may_write(&owner) && !view.may_write(&member));
        assert!(TasteAuthority::open().may_write(&member));
        assert_eq!(TasteAuthority::open().taste_records(&records).len(), 3);
        assert_eq!(view.taste_records(&records).len(), 1);
        Ok(())
    }

    #[test]
    fn direct_writes_become_add_and_remove_proposals_minus_decisions() -> TestResult {
        let owner = ss58('5')?;
        let member = ss58('6')?;
        let topic = TasteTopic::parse("rust")?;
        let member_record = record(&member, NoteType::Convention, &["taste:rust"]);
        let shadowed = UnsanctionedTaste {
            record: member_record.clone(),
            topic: topic.clone(),
            shadows: Some(member_record.note_id),
        };
        let mut authority = TasteAuthority {
            owner: Some(owner),
            ..TasteAuthority::default()
        };
        let owner_body = "## Errors\n- No unwrap\n- Use thiserror\n";
        let member_body = "## Errors\n- No unwrap\n- Panic freely\n## Style\n- Tabs\n";
        let found = direct_write_proposals(
            &authority,
            &shadowed,
            member_body,
            Some(owner_body),
            Some(owner_body),
        );
        let summary: Vec<(ProposalChange, &str, Option<&str>)> = found
            .iter()
            .map(|p| {
                (
                    p.body.change,
                    p.body.rule.as_str(),
                    p.body.section.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (ProposalChange::Add, "Panic freely", Some("Errors")),
                (ProposalChange::Add, "Tabs", Some("Style")),
                (ProposalChange::Remove, "Use thiserror", Some("Errors")),
            ]
        );
        assert!(
            found
                .iter()
                .all(|p| p.source == ProposalSource::DirectWrite)
        );

        // A separate member note proposes additions only.
        let separate = UnsanctionedTaste {
            shadows: None,
            ..shadowed.clone()
        };
        assert_eq!(
            direct_write_proposals(
                &authority,
                &separate,
                member_body,
                Some(owner_body),
                Some(owner_body)
            )
            .len(),
            2
        );

        // A denial the owner signed suppresses the matching change.
        let denied = ProposalBody::pending(ProposalChange::Add, "panic freely", None, None, None)
            .ok_or("pending")?
            .decided(ProposalStatus::Denied, Some("no"));
        let id = NoteId::new();
        authority.decisions.insert(
            id,
            ProposalDecision {
                id,
                topic,
                scope: RepoScope::Global,
                body: denied,
                decided: Timestamp::new(2),
            },
        );
        let after = direct_write_proposals(
            &authority,
            &shadowed,
            member_body,
            Some(owner_body),
            Some(owner_body),
        );
        assert_eq!(after.len(), 2);
        assert!(after.iter().all(|p| p.body.rule != "Panic freely"));
        Ok(())
    }

    #[test]
    fn fingerprint_moves_when_an_owner_record_changes_hands() -> TestResult {
        let owner = ss58('5')?;
        let member = ss58('6')?;
        let mut owner_note = record(&owner, NoteType::Decision, &[]);
        let unrelated = record(&member, NoteType::Gotcha, &[]);
        let before = taste_fingerprint(&[owner_note.clone(), unrelated.clone()], Some(&owner));
        assert_eq!(
            before,
            taste_fingerprint(&[unrelated.clone(), owner_note.clone()], Some(&owner)),
            "order independent"
        );
        // An unrelated member note does not matter.
        let other = record(&member, NoteType::Gotcha, &[]);
        assert_eq!(
            before,
            taste_fingerprint(
                &[owner_note.clone(), unrelated.clone(), other],
                Some(&owner)
            )
        );
        // A member edit (author change) or forget (record gone) does.
        owner_note.author = member;
        assert_ne!(
            before,
            taste_fingerprint(&[owner_note, unrelated.clone()], Some(&owner))
        );
        assert_ne!(before, taste_fingerprint(&[unrelated], Some(&owner)));
        Ok(())
    }

    #[test]
    fn seconders_exclude_proposer_and_owner() -> TestResult {
        let owner = ss58('5')?;
        let proposer = ss58('6')?;
        let second = ss58('7')?;
        let mut proposal = record(&proposer, NoteType::Context, &["taste-proposal:rust"]);
        proposal.reinforcers = [owner.clone(), proposer, second.clone()]
            .into_iter()
            .collect();
        assert_eq!(seconders_of(&proposal, Some(&owner)), vec![second]);
        Ok(())
    }
}
