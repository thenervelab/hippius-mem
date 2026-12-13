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
//! proposal stays pending. When a teammate forgot the proposal note, so it
//! cannot be edited, the owner signs the decision onto a new decision note
//! that supersedes it; that owner-signed relation decides the proposal too.
//!
//! A pending proposal is read the same way, per author: for each teammate
//! who wrote a version of a proposal note, only that teammate's own ops and
//! the owner's are converged. So a third member's `Forget`, `Edit` or tag
//! change of someone else's proposal can neither hide it from the owner nor
//! rewrite its rule, rationale or topic; only its proposer (withdrawing it)
//! or the owner (deciding it) can.
//!
//! A teammate seconds a pending proposal by filing the same change as a
//! proposal note of its own with a `seconds: <id> <proposer>` line naming the
//! version it saw ([`group_seconds`]).
//! Seconding is therefore a deliberate signed write: the usage `Reinforce`
//! that a `recall` followed by `get` appends (on this binary and older ones)
//! does not count, so merely reading a proposal is never a second.
//!
//! # Founder rotation and recovery
//!
//! "The owner's ops" means the ops of every key that was the founder of a
//! manifest version in the reader's verified manifest chain, not only the
//! current founder's: after a founder recovery the predecessor's profiles and
//! decisions keep counting, converged together with the current founder's ops
//! by the usual `(lamport, op_id, author_key)` order, so the current founder
//! can still edit, supersede or forget them. A key that never founded a
//! verified manifest version gains nothing, and with no manifest (a pinned
//! founder only) there is no chain: the pinned founder alone counts.
//!
//! A reader's verified chain starts at its pinned founder, and after a
//! recovery the documented procedure re-pins every machine to the new
//! founder, so most readers never verify the predecessor at all. For them the
//! predecessor's taste counts only once the owner *adopts* it (below).
//!
//! The op-log cannot bound a former founder's authority at the moment it was
//! superseded: an op names no manifest version, and its lamport and op id are
//! chosen by its signer, so a holder of a rotated-away key can sign ops that
//! look older than the rotation. Two things bound it instead:
//!
//! - its ops are read from the member-filtered view, so they count only while
//!   the current manifest still lists that key as a member; removing it drops
//!   everything it ever signed, its taste included;
//! - a founder can sign a *founder bound* note ([`founder_bound_of`]): a
//!   context note tagged `taste-founder:<SS58>` and, optionally,
//!   `taste-through:<op hash>`. That key's ops then count only when they are
//!   that op or one of its ancestors in the key's own hash-linked chain (none
//!   at all without a `taste-through` tag). A chain prefix is fixed by its
//!   head hash, so nothing the key signs later, on a fork or not, enters it.
//!   For a former founder in the reader's chain the note *repudiates*
//!   everything after that op; for any other key (a predecessor the reader
//!   cannot verify) it *adopts* the ops up to it, on the owner's word. Only
//!   the owner and verified founders newer than the target count as signers,
//!   so a rotated-away key can neither bound its successor nor adopt anyone.
//!
//! # Redaction
//!
//! A teammate's `Redact` of an owner profile deletes its ciphertext, so the
//! owner's version can no longer be read. Redaction is absorbing and open to
//! every member (it exists for leaked secrets), so it is not ignored: the
//! profile is reported in [`TasteAuthority::redacted`] with who redacted it,
//! and the slot is free for the owner's next write to recreate.
//!
//! Only a version the reading machine knew to be a taste profile (it read or
//! wrote it before the scrub) is reported: the scrub deletes the only record
//! of the note's kind, so a redacted note of unknown kind is not reported at
//! all, rather than warned about on every taste call for ever when it was an
//! ordinary note.
//!
//! A founder bound whose content is lost (redacted, or its ciphertext
//! deleted or overwritten) is the same problem with a sharper edge: ignoring
//! it would silently lift a repudiation. So a bound is written under a
//! marked note id ([`founder_bound_note_id`]), which every op on it carries:
//! a founder-signed op on a marked id whose version cannot be read is known
//! for a bound on every machine, without its content
//! ([`TasteAuthority::unreadable_bounds`]). A machine that read that version
//! knows what it said (and keeps it across restarts,
//! `MemoryStore::with_taste_state_file`), so there the key it named counts
//! for nothing until the owner bounds it again; elsewhere every founder
//! older than its signer counts for nothing until then. Anyone can mint a
//! marked id, but only a founder's own `Remember` of one makes it a bound: a
//! founder's `Edit` of a note a teammate created under a marked id (a
//! decision on a proposal, say) never does. Failing closed lets any member
//! with bucket write access wipe that taste by deleting a bound's
//! ciphertext, until the owner's next restore; see `docs/SECURITY.md`. The owner
//! restores the bound (by default through the strictest bound of the key its
//! machine knows), which forgets the lost note. A bound written before bounds
//! were marked is known for one only on machines that read it, until the
//! owner re-signs it under a marked id
//! (`MemoryStore::reissue_legacy_bounds`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::brief::single_line;
use crate::crypto::content_hash;
use crate::domain::{Blake3Hash, NoteId, NoteType, RepoScope, Ss58, Timestamp};
use crate::index::IndexRecord;
use crate::taste::{
    CROSS_CUTTING_TOPICS, TasteTopic, body_rules, normalize_rule_text, rule_key, taste_topic_of,
};

/// Reserved tag prefix of a taste proposal note (`taste-proposal:<topic>`).
pub const TASTE_PROPOSAL_TAG_PREFIX: &str = "taste-proposal:";

/// Reserved tag prefix carrying a digest of a proposal's change and rule
/// (`taste-rule:<hex>`), so an identical pending proposal is found from the
/// index without opening every proposal body.
pub const TASTE_RULE_TAG_PREFIX: &str = "taste-rule:";

/// Reserved tag prefix of a founder bound note (`taste-founder:<SS58>`): see
/// [`founder_bound_of`].
pub const TASTE_FOUNDER_TAG_PREFIX: &str = "taste-founder:";

/// Reserved tag prefix naming the last op of a bounded key's chain that
/// counts (`taste-through:<op hash hex>`).
pub const TASTE_THROUGH_TAG_PREFIX: &str = "taste-through:";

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
    /// The pending proposal this note seconds, for a teammate's +1 (see
    /// [`group_seconds`]). `None` for an ordinary proposal.
    pub seconds: Option<NoteId>,
    /// Whose version of [`ProposalBody::seconds`] the seconder saw: one note
    /// can hold versions by several teammates, and a second counts for the
    /// one it names. Written after the id on the same `seconds:` line; `None`
    /// for a second written before it was recorded.
    pub seconds_proposer: Option<Ss58>,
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
                .and_then(|s| crate::taste::clean_section_title(&s)),
            rationale: clean_field(rationale, MAX_PROPOSAL_NOTE_CHARS),
            status: ProposalStatus::Pending,
            reason: None,
            proposer,
            seconds: None,
            seconds_proposer: None,
        })
    }

    /// The body of `seconder`'s second of `target_proposer`'s version of the
    /// pending proposal `target` (whose body is `self`): the same change, rule
    /// and section, naming `target` and `target_proposer` in a `seconds:`
    /// line.
    #[must_use]
    pub fn second_of(&self, target: NoteId, target_proposer: Ss58, seconder: Ss58) -> Self {
        Self {
            rationale: None,
            status: ProposalStatus::Pending,
            reason: None,
            proposer: Some(seconder),
            seconds: Some(target),
            seconds_proposer: Some(target_proposer),
            ..self.clone()
        }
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
        if let Some(seconds) = &self.seconds {
            let line = match &self.seconds_proposer {
                Some(proposer) => format!("{seconds} {}", proposer.as_str()),
                None => seconds.to_string(),
            };
            field("seconds", &line);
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
                "change"
                    | "rule"
                    | "section"
                    | "rationale"
                    | "proposer"
                    | "seconds"
                    | "status"
                    | "reason"
            ) {
                fields.entry(key).or_insert(value.trim());
            }
        }
        let rule = normalize_rule_text(fields.get("rule")?)?;
        // `<id>` (older seconds) or `<id> <proposer>`.
        let mut seconds = fields
            .get("seconds")
            .map(|raw| raw.split_whitespace())
            .into_iter()
            .flatten();
        let seconds_id: Option<NoteId> = seconds.next().and_then(|raw| raw.parse().ok());
        let seconds_proposer = seconds_id
            .and(seconds.next())
            .and_then(|raw| Ss58::new(raw.to_owned()).ok());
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
            seconds: seconds_id,
            seconds_proposer,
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

/// What a founder bound note says: the key it bounds, and the last op of that
/// key's chain that counts (`None`: none does).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FounderBound<'a> {
    /// The key whose taste it bounds (repudiates or adopts).
    pub founder: &'a str,
    /// The op hash through which that key's chain counts.
    pub through: Option<Blake3Hash>,
}

/// The founder bound `record` carries, or `None` when it is not a founder
/// bound note: a [`NoteType::Context`] note tagged `taste-founder:<SS58>`,
/// with an optional `taste-through:<op hash hex>` tag. A malformed
/// `taste-through` tag reads as no tag, the stricter reading (nothing of that
/// key counts).
///
/// It counts only in a version the owner, or a verified founder newer than
/// the target, signed (see the module docs); this function only reads tags.
#[must_use]
pub fn founder_bound_of(record: &IndexRecord) -> Option<FounderBound<'_>> {
    if record.note_type != NoteType::Context {
        return None;
    }
    let founder = record
        .tags
        .iter()
        .find_map(|tag| tag.strip_prefix(TASTE_FOUNDER_TAG_PREFIX))
        .filter(|raw| !raw.is_empty())?;
    let through = record
        .tags
        .iter()
        .find_map(|tag| tag.strip_prefix(TASTE_THROUGH_TAG_PREFIX))
        .and_then(|hex| Blake3Hash::from_hex(hex).ok());
    Some(FounderBound { founder, through })
}

/// The tag set of a founder bound note limiting `founder` to its chain
/// through op `through` (or to nothing, for `None`).
#[must_use]
pub fn founder_bound_tags(founder: &Ss58, through: Option<&Blake3Hash>) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    tags.insert(format!("{TASTE_FOUNDER_TAG_PREFIX}{}", founder.as_str()));
    if let Some(through) = through {
        tags.insert(format!("{TASTE_THROUGH_TAG_PREFIX}{}", through.to_hex()));
    }
    tags
}

/// The 64 bits a founder bound note id carries in its random part, above 16
/// random bits ("TASTEBND" in ASCII). A fresh id matches by chance with
/// probability 2^-64.
const FOUNDER_BOUND_ID_MARK: u128 = 0x5441_5354_4542_4e44;

/// Bits of a ULID's random part below [`FOUNDER_BOUND_ID_MARK`].
const FOUNDER_BOUND_ID_FREE_BITS: u32 = 16;

/// A fresh id for a founder bound note: the current time, the reserved mark
/// and 16 random bits. The id is part of every op on the note, so a reader
/// knows a founder-signed op wrote a bound without opening its version (see
/// [`is_founder_bound_id`]). Any other binary reads it as an ordinary id.
#[must_use]
pub fn founder_bound_note_id() -> NoteId {
    let fresh = crate::ulid::Ulid::new();
    let free = fresh.random() & ((1 << FOUNDER_BOUND_ID_FREE_BITS) - 1);
    NoteId::from(crate::ulid::Ulid::from_parts(
        fresh.timestamp_ms(),
        (FOUNDER_BOUND_ID_MARK << FOUNDER_BOUND_ID_FREE_BITS) | free,
    ))
}

/// Whether `id` carries the founder bound mark ([`founder_bound_note_id`]).
/// Anyone can mint such an id; it means something only on an op a founder
/// signed.
#[must_use]
pub fn is_founder_bound_id(id: NoteId) -> bool {
    id.as_ulid().random() >> FOUNDER_BOUND_ID_FREE_BITS == FOUNDER_BOUND_ID_MARK
}

/// A founder bound note a founder signed that this view read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BoundNote {
    /// The note.
    pub id: NoteId,
    /// The founder who signed it.
    pub signer: Ss58,
    /// The key it bounds.
    pub target: Ss58,
    /// The last op of that key's chain that counts (`None`: none does).
    pub through: Option<Blake3Hash>,
    /// Whether its id carries the founder bound mark, so its loss is known
    /// for one on every machine ([`is_founder_bound_id`]).
    pub marked: bool,
}

/// A key other than the owner whose signed taste counts (see the module
/// docs): a former founder in the reader's verified chain, or a predecessor
/// the owner adopted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FormerFounder {
    /// Its address.
    pub founder: Ss58,
    /// The newest manifest version it founded in the reader's verified chain,
    /// or `None` for a key counted only because the owner adopted it.
    pub version: Option<u64>,
    /// Whether a readable founder bound note limits it, so nothing it signs
    /// from now on counts. Always `true` for an adopted key. `false` for a
    /// key that counts for nothing only because its bound was redacted (see
    /// [`TasteAuthority::unreadable_bounds`]): it still needs the owner to
    /// bound it again.
    pub bounded: bool,
}

/// An owner-signed taste version whose ciphertext a teammate redacted: it no
/// longer counts, because it can no longer be read, and is reported instead of
/// silently dropped.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RedactedTaste {
    /// The note.
    pub id: NoteId,
    /// Its scope, from the redacted version's object key.
    pub scope: Option<RepoScope>,
    /// Its topic. Only a version this process saw (or wrote) as a taste
    /// profile before it was scrubbed is reported: a redacted note of unknown
    /// kind may not have been taste at all.
    pub topic: TasteTopic,
    /// The founder who signed the lost version.
    pub author: Ss58,
    /// The teammates whose `Redact` scrubbed it.
    pub redacted_by: Vec<Ss58>,
}

/// A founder bound a teammate redacted. This machine read that exact version
/// before (it remembers, across restarts, which versions were bounds and
/// what they said), so it knows the version was a bound: the key it named
/// counts for nothing until a readable bound covers it again, rather than
/// the redaction silently lifting it. A redacted version this machine never
/// read as a bound is not one of these: its kind is unknowable, and most
/// redacted notes are ordinary ones.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UnreadableBound {
    /// The note.
    pub id: NoteId,
    /// The founder who signed the redacted version.
    pub signer: Ss58,
    /// The teammates whose `Redact` scrubbed it.
    pub redacted_by: Vec<Ss58>,
    /// The keys whose signed taste no longer counts because of it.
    pub keys: Vec<Ss58>,
    /// The op the redacted bound limited those keys to (`None`: it allowed
    /// none of their ops), so the owner can restore exactly that bound. Only
    /// meaningful when `known`.
    pub through: Option<Blake3Hash>,
    /// Whether this machine knows what the bound said (it read or wrote that
    /// version). `false` for a version known to be a bound only from its
    /// marked id: then `keys` is every founder older than `signer`, and
    /// `through` is unknown.
    pub known: bool,
}

/// Owner decisions, by proposal note and the proposer whose version each
/// decides (`None` for a decision that names no proposer, which decides
/// every version of the note).
pub type ProposalDecisions = BTreeMap<(NoteId, Option<Ss58>), ProposalDecision>;

/// The decision in `decisions` that covers `proposer`'s version of proposal
/// note `id`, if any.
#[must_use]
pub fn decision_for<'a>(
    decisions: &'a ProposalDecisions,
    id: NoteId,
    proposer: &Ss58,
) -> Option<&'a ProposalDecision> {
    decisions
        .get(&(id, Some(proposer.clone())))
        .or_else(|| decisions.get(&(id, None)))
}

/// How [`crate::MemoryStore::bound_founder_taste`] chose the op a key's
/// chain is bounded to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BoundBasis {
    /// The op the owner named.
    Explicit,
    /// The op of the redacted bound this machine remembers for the key, so
    /// the restored bound counts exactly what the original did.
    Restored,
    /// The key's newest op in the log now: everything it signed so far
    /// counts, including anything signed after an earlier bound.
    Head,
    /// The op of a readable bound the owner signed before bounds carried a
    /// marked id, signed again under one.
    Reissued,
}

/// One founder bound [`crate::MemoryStore::bound_founder_taste`] signed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FounderBoundWritten {
    /// The key bounded.
    pub founder: Ss58,
    /// The last op of its chain that counts (`None`: none does).
    pub through: Option<Blake3Hash>,
    /// How `through` was chosen.
    pub basis: BoundBasis,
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
    /// open team. Only the owner writes taste directly.
    pub owner: Option<Ss58>,
    /// Former founders from the verified manifest chain whose signed taste
    /// still counts, newest first (see the module docs). Empty without a
    /// manifest.
    pub former_founders: Vec<FormerFounder>,
    /// The founder-signed version of every live taste profile, as index
    /// records (`object_key`/`cid` name that version, `author` its signer,
    /// `relations` are founders' own). Empty for an open team: there every
    /// indexed profile counts (see [`TasteAuthority::taste_records`]).
    pub profiles: Vec<IndexRecord>,
    /// Founder-signed decisions, by proposal note and the proposer whose
    /// version each decides: deciding one teammate's version of a note
    /// leaves another teammate's version of it pending.
    pub decisions: ProposalDecisions,
    /// Taste profile versions no founder signed.
    pub unsanctioned: Vec<UnsanctionedTaste>,
    /// Proposal versions that may be pending: for each proposal note and each
    /// non-owner who wrote a version of it, the version that author's own ops
    /// and the founders' converge to (`author` is that proposer). Seconds are
    /// proposals too ([`group_seconds`]). Decided ones are filtered out by
    /// `MemoryStore::pending_taste_proposals`.
    pub proposals: Vec<IndexRecord>,
    /// The one author of every `Remember` of each proposal note in
    /// [`TasteAuthority::proposals`], for notes that have exactly one: a
    /// second written before seconds named a proposer folds into that
    /// author's version, and into nobody's when several teammates signed a
    /// `Remember` of the note (its lamport and op id are the signer's choice,
    /// so "the first one" is not evidence of who created it).
    pub proposal_origins: BTreeMap<NoteId, Ss58>,
    /// Founder-signed taste a teammate redacted (see the module docs).
    pub redacted: Vec<RedactedTaste>,
    /// Founder bounds that can no longer be read and that this machine knows
    /// were bounds (it read them, or their id is marked), and the keys that
    /// count for nothing because of them.
    pub unreadable_bounds: Vec<UnreadableBound>,
    /// The founder bound notes this view read.
    pub bound_notes: Vec<BoundNote>,
    /// `true` when the op-log could not be read and this view fell back to the
    /// index alone: profiles whose current version the owner wrote. A
    /// teammate's edit then hides the owner's version instead of being
    /// ignored, and decisions are not known. With no `owner` it means the
    /// owner is not known, so no taste counts at all.
    pub degraded: bool,
}

impl TasteAuthority {
    /// The view of an open team (no owner): every indexed profile counts.
    #[must_use]
    pub fn open() -> Self {
        Self::default()
    }

    /// The view for when the op-log cannot be read: [`Self::index_only`]
    /// under a known `owner`, and otherwise no taste at all. Without an owner
    /// the team may be open or this machine may simply not have read the
    /// manifest yet; counting every teammate's write as taste would hand
    /// that gap to anyone who can write a profile.
    #[must_use]
    pub fn unavailable(records: &[IndexRecord], owner: Option<Ss58>) -> Self {
        match owner {
            Some(owner) => Self::index_only(records, owner),
            None => Self {
                degraded: true,
                ..Self::default()
            },
        }
    }

    /// The fallback view built from the index alone, for when the op-log
    /// cannot be read: only profiles whose current version `owner` wrote
    /// count. Strictly safe (it never counts a teammate's write), but a
    /// teammate's edit of an owner profile hides it until the op-log is read.
    #[must_use]
    pub fn index_only(records: &[IndexRecord], owner: Ss58) -> Self {
        let mut profiles = Vec::new();
        let mut unsanctioned = Vec::new();
        let mut proposals = Vec::new();
        for record in records {
            let Some(topic) = taste_topic_of(record) else {
                if is_taste_proposal_record(record) {
                    proposals.push(record.clone());
                }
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
            unsanctioned,
            proposals,
            degraded: true,
            ..Self::default()
        }
    }

    /// The redacted taste that would have applied to a file in `repo` whose
    /// language topic is `language` (plus the cross-cutting topics when
    /// `include_cross_cutting`): known profiles only, in `repo` or global.
    #[must_use]
    pub fn redacted_for_file(
        &self,
        repo: &RepoScope,
        language: Option<&str>,
        include_cross_cutting: bool,
    ) -> Vec<&RedactedTaste> {
        self.redacted
            .iter()
            .filter(|r| {
                r.scope
                    .as_ref()
                    .is_some_and(|scope| crate::index::repo_scope_visible(scope, repo))
            })
            .filter(|r| {
                Some(r.topic.as_str()) == language
                    || (include_cross_cutting && CROSS_CUTTING_TOPICS.contains(&r.topic.as_str()))
            })
            .collect()
    }

    /// Whether the team has no owner, so every member's taste write counts.
    /// `false` for [`Self::unavailable`] without an owner: not knowing the
    /// owner is not knowing the team is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.owner.is_none() && !self.degraded
    }

    /// Whether `who` may change taste directly: the owner, or anyone in an
    /// open team.
    #[must_use]
    pub fn may_write(&self, who: &Ss58) -> bool {
        self.owner
            .as_ref()
            .map_or(self.is_open(), |owner| owner == who)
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
            crate::index::repo_scope_eq(&decision.scope, scope)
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

/// Domain tag of [`PendingProposal::version`].
const PROPOSAL_VERSION_DOMAIN: &[u8] = b"hippius-mem/taste-proposal-version/v1";

impl PendingProposal {
    /// The version the owner reviews: a digest of everything `accept` applies
    /// and the owner is shown (note, source, topic, scope, change, rule,
    /// section, rationale, proposer). `accept` and `deny` require it, so a
    /// proposer who rewrites the proposal after the owner listed it cannot
    /// have the rewrite approved in its place.
    ///
    /// A digest rather than the version's content hash: one direct write
    /// holds several changes under one content hash, and the fields are what
    /// the decision acts on. Each field is length-prefixed under a domain tag,
    /// so two different proposals share a version only through a BLAKE3
    /// collision, which a proposer cannot produce.
    #[must_use]
    pub fn version(&self) -> Blake3Hash {
        fn field(buf: &mut Vec<u8>, bytes: &[u8]) {
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(bytes);
        }
        fn optional(buf: &mut Vec<u8>, value: Option<&str>) {
            match value {
                Some(value) => {
                    buf.push(1);
                    field(buf, value.as_bytes());
                }
                None => buf.push(0),
            }
        }
        let mut buf = Vec::with_capacity(256);
        field(&mut buf, PROPOSAL_VERSION_DOMAIN);
        field(&mut buf, self.id.to_string().as_bytes());
        field(
            &mut buf,
            match self.source {
                ProposalSource::Proposal => b"proposal",
                ProposalSource::DirectWrite => b"direct_write",
            },
        );
        field(&mut buf, self.topic.as_str().as_bytes());
        match &self.scope {
            RepoScope::Global => optional(&mut buf, None),
            RepoScope::Repo(name) => optional(&mut buf, Some(name)),
        }
        field(&mut buf, self.body.change.as_str().as_bytes());
        field(&mut buf, self.body.rule.as_bytes());
        optional(&mut buf, self.body.section.as_deref());
        optional(&mut buf, self.body.rationale.as_deref());
        field(&mut buf, self.proposer.as_str().as_bytes());
        content_hash(&buf)
    }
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

/// Fold seconds into the proposals they second.
///
/// A second is a teammate's own proposal note making the same change to the
/// same rule, with a `seconds:` line naming the pending proposal
/// ([`ProposalBody::second_of`]). Only a deliberate second writes one: a
/// usage `Reinforce` (a `recall` then `get` of the proposal) never counts, so
/// a teammate who merely reads a proposal is not listed as seconding it.
///
/// Each entry of `pending` that seconds another pending, non-second proposal
/// version of the same change and rule adds its proposer to that version's
/// `seconders` (proposer and `owner` excluded, each teammate once) and is
/// dropped. A second whose target version the owner decided (`decisions`)
/// is dropped too. Any other second (its target withdrawn, say) stays as a
/// proposal of its own, so the seconder's support is not lost.
///
/// One note can hold versions by several teammates, so a second counts for
/// the version it names ([`ProposalBody::seconds_proposer`]). A second
/// written before seconds named one counts for the note's only creator
/// (`origins`, see [`TasteAuthority::proposal_origins`]) and, when several
/// teammates signed a `Remember` of the note, for nobody: it stands alone.
/// A teammate who rewrites or re-creates someone's proposal note therefore
/// never collects the proposer's seconds.
#[must_use]
pub fn group_seconds(
    pending: Vec<PendingProposal>,
    decisions: &ProposalDecisions,
    owner: Option<&Ss58>,
    origins: &BTreeMap<NoteId, Ss58>,
) -> Vec<PendingProposal> {
    let target_of = |p: &PendingProposal| match p.source {
        ProposalSource::Proposal => p.body.seconds,
        ProposalSource::DirectWrite => None,
    };
    let mut primaries: HashMap<(NoteId, Ss58), usize> = HashMap::new();
    for (idx, p) in pending.iter().enumerate() {
        if p.source != ProposalSource::Proposal || p.body.seconds.is_some() {
            continue;
        }
        primaries.entry((p.id, p.proposer.clone())).or_insert(idx);
    }
    let mut seconders: BTreeMap<usize, Vec<Ss58>> = BTreeMap::new();
    let mut dropped = vec![false; pending.len()];
    for (idx, entry) in pending.iter().enumerate() {
        let Some(target) = target_of(entry) else {
            continue;
        };
        let Some(proposer) = entry
            .body
            .seconds_proposer
            .as_ref()
            .or_else(|| origins.get(&target))
        else {
            if decisions.contains_key(&(target, None)) {
                dropped[idx] = true;
            }
            continue;
        };
        if decision_for(decisions, target, proposer).is_some() {
            dropped[idx] = true;
            continue;
        }
        let Some(&primary) = primaries.get(&(target, proposer.clone())) else {
            continue;
        };
        let main = &pending[primary];
        if main.body.change != entry.body.change
            || rule_key(&main.body.rule) != rule_key(&entry.body.rule)
            || !crate::index::repo_scope_eq(&main.scope, &entry.scope)
            || main.topic != entry.topic
        {
            continue;
        }
        dropped[idx] = true;
        if entry.proposer == main.proposer || Some(&entry.proposer) == owner {
            continue;
        }
        let list = seconders.entry(primary).or_default();
        if !list.contains(&entry.proposer) {
            list.push(entry.proposer.clone());
        }
    }
    pending
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| !dropped[*idx])
        .map(|(idx, mut p)| {
            if let Some(list) = seconders.remove(&idx) {
                p.seconders = list;
            }
            p
        })
        .collect()
}

/// A digest of everything in `records` a founder-signed taste view depends
/// on: every record one of `founders` (the owner first, then the former
/// founders whose taste counts) wrote and every record carrying a `taste`
/// tag, by id, version, author and relations, plus the founders themselves.
/// A store caches its [`TasteAuthority`] under this digest, so an unchanged
/// index costs no op-log read.
///
/// A teammate's `Edit`, `Forget` or `Redact` of a founder note changes or
/// removes a founder-authored record, so it changes the digest too.
#[must_use]
pub fn taste_fingerprint(records: &[IndexRecord], founders: &[Ss58]) -> crate::Blake3Hash {
    let mut relevant: Vec<&IndexRecord> = records
        .iter()
        .filter(|record| {
            founders.contains(&record.author)
                || record.tags.iter().any(|tag| tag.starts_with("taste"))
        })
        .collect();
    relevant.sort_by_key(|record| record.note_id);
    let mut buf = Vec::with_capacity(relevant.len() * 96 + 64);
    for founder in founders {
        buf.extend_from_slice(founder.as_str().as_bytes());
        buf.push(b',');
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
    fn an_unknown_owner_counts_no_taste_rather_than_every_write() -> TestResult {
        let member = ss58('6')?;
        let records = vec![record(&member, NoteType::Convention, &["taste:rust"])];
        let view = TasteAuthority::unavailable(&records, None);
        assert!(view.degraded && !view.is_open());
        assert!(view.taste_records(&records).is_empty());
        assert!(!view.may_write(&member));
        let owned = TasteAuthority::unavailable(&records, Some(ss58('5')?));
        assert_eq!(owned.owner, Some(ss58('5')?));
        assert!(owned.taste_records(&records).is_empty());
        Ok(())
    }

    #[test]
    fn a_proposal_version_binds_every_field_the_owner_decides_on() -> TestResult {
        let base = pending_entry(&ss58('6')?, "Never use unwrap", None)?;
        let version = base.version();
        assert_eq!(version, base.clone().version(), "deterministic");
        let variants = [
            PendingProposal {
                body: ProposalBody {
                    rationale: Some("why".to_owned()),
                    ..base.body.clone()
                },
                ..base.clone()
            },
            PendingProposal {
                body: ProposalBody {
                    section: Some("Errors".to_owned()),
                    ..base.body.clone()
                },
                ..base.clone()
            },
            PendingProposal {
                body: ProposalBody {
                    rule: "Never use unwrap (why: x)".to_owned(),
                    ..base.body.clone()
                },
                ..base.clone()
            },
            PendingProposal {
                scope: RepoScope::Repo("global".to_owned()),
                ..base.clone()
            },
            PendingProposal {
                proposer: ss58('7')?,
                ..base.clone()
            },
            PendingProposal {
                source: ProposalSource::DirectWrite,
                ..base.clone()
            },
        ];
        for variant in variants {
            assert_ne!(variant.version(), version, "{variant:?}");
        }
        // Seconders and the timestamp are not part of what is decided.
        let seconded = PendingProposal {
            seconders: vec![ss58('8')?],
            updated: Timestamp::new(9),
            ..base
        };
        assert_eq!(seconded.version(), version);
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
            (id, None),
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
        let before = taste_fingerprint(
            &[owner_note.clone(), unrelated.clone()],
            std::slice::from_ref(&owner),
        );
        assert_eq!(
            before,
            taste_fingerprint(
                &[unrelated.clone(), owner_note.clone()],
                std::slice::from_ref(&owner)
            ),
            "order independent"
        );
        // An unrelated member note does not matter.
        let other = record(&member, NoteType::Gotcha, &[]);
        assert_eq!(
            before,
            taste_fingerprint(
                &[owner_note.clone(), unrelated.clone(), other],
                std::slice::from_ref(&owner)
            )
        );
        // A member edit (author change) or forget (record gone) does.
        owner_note.author = member;
        assert_ne!(
            before,
            taste_fingerprint(
                &[owner_note, unrelated.clone()],
                std::slice::from_ref(&owner)
            )
        );
        assert_ne!(
            before,
            taste_fingerprint(&[unrelated], std::slice::from_ref(&owner))
        );
        Ok(())
    }

    fn pending_entry(
        proposer: &Ss58,
        rule: &str,
        seconds: Option<NoteId>,
    ) -> Result<PendingProposal, Box<dyn std::error::Error>> {
        let body = ProposalBody::pending(
            ProposalChange::Add,
            rule,
            None,
            None,
            Some(proposer.clone()),
        )
        .ok_or("pending")?;
        Ok(PendingProposal {
            id: NoteId::new(),
            source: ProposalSource::Proposal,
            topic: TasteTopic::parse("rust")?,
            scope: RepoScope::Global,
            body: ProposalBody { seconds, ..body },
            proposer: proposer.clone(),
            seconders: Vec::new(),
            updated: Timestamp::new(1),
        })
    }

    #[test]
    fn seconds_fold_into_their_target_excluding_proposer_and_owner() -> TestResult {
        let owner = ss58('5')?;
        let proposer = ss58('6')?;
        let second = ss58('7')?;
        let main = pending_entry(&proposer, "Never use unwrap", None)?;
        let target = main.id;
        let entries = vec![
            main,
            pending_entry(&second, "- never use UNWRAP", Some(target))?,
            // Twice from one teammate counts once.
            pending_entry(&second, "Never use unwrap", Some(target))?,
            // The proposer and the owner never second.
            pending_entry(&proposer, "Never use unwrap", Some(target))?,
            pending_entry(&owner, "Never use unwrap", Some(target))?,
        ];
        // Seconds written before they named a proposer count for the note's
        // only creator.
        let origins = BTreeMap::from([(target, proposer.clone())]);
        let grouped = group_seconds(entries, &BTreeMap::new(), Some(&owner), &origins);
        assert_eq!(grouped.len(), 1, "{grouped:?}");
        assert_eq!(grouped[0].id, target);
        assert_eq!(grouped[0].seconders, vec![second]);
        Ok(())
    }

    #[test]
    fn seconds_fold_into_the_note_creators_version_not_a_rewrite() -> TestResult {
        let owner = ss58('5')?;
        let proposer = ss58('6')?;
        let rewriter = ss58('7')?;
        let seconder = ss58('8')?;
        let original = pending_entry(&proposer, "Never use unwrap", None)?;
        let id = original.id;
        // The rewrite is listed first, as an older `updated` would sort it.
        let rewrite = PendingProposal {
            id,
            ..pending_entry(&rewriter, "Never use unwrap", None)?
        };
        let entries = vec![
            rewrite,
            original,
            pending_entry(&seconder, "Never use unwrap", Some(id))?,
        ];
        let origins = BTreeMap::from([(id, proposer.clone())]);
        let grouped = group_seconds(entries.clone(), &BTreeMap::new(), Some(&owner), &origins);
        assert_eq!(grouped.len(), 2, "{grouped:?}");
        let by = |who: &Ss58| grouped.iter().find(|p| p.proposer == *who);
        assert_eq!(
            by(&proposer).ok_or("proposer")?.seconders,
            vec![seconder.clone()]
        );
        assert!(by(&rewriter).ok_or("rewriter")?.seconders.is_empty());

        // With no single creator (two teammates signed a `Remember` of the
        // note), an old-style second counts for nobody and stands alone.
        let grouped = group_seconds(
            entries.clone(),
            &BTreeMap::new(),
            Some(&owner),
            &BTreeMap::new(),
        );
        assert_eq!(grouped.len(), 3, "{grouped:?}");
        assert!(grouped.iter().all(|p| p.seconders.is_empty()));

        // A second naming the version it saw counts for that version only,
        // whoever the note's creator is said to be.
        let mut named = entries;
        named[2].body.seconds_proposer = Some(rewriter.clone());
        let grouped = group_seconds(named, &BTreeMap::new(), Some(&owner), &origins);
        let by = |who: &Ss58| grouped.iter().find(|p| p.proposer == *who);
        assert_eq!(by(&rewriter).ok_or("rewriter")?.seconders, vec![seconder]);
        assert!(by(&proposer).ok_or("proposer")?.seconders.is_empty());
        Ok(())
    }

    #[test]
    fn deciding_one_version_of_a_note_leaves_the_others_pending() -> TestResult {
        let owner = ss58('5')?;
        let proposer = ss58('6')?;
        let rewriter = ss58('7')?;
        let seconder = ss58('8')?;
        let original = pending_entry(&proposer, "Never use unwrap", None)?;
        let id = original.id;
        let rewrite = PendingProposal {
            id,
            ..pending_entry(&rewriter, "Never use unwrap", None)?
        };
        let mut second = pending_entry(&seconder, "Never use unwrap", Some(id))?;
        second.body.seconds_proposer = Some(proposer.clone());
        let denied = ProposalBody {
            proposer: Some(rewriter.clone()),
            ..rewrite.body.decided(ProposalStatus::Denied, Some("junk"))
        };
        let decisions = BTreeMap::from([(
            (id, Some(rewriter.clone())),
            ProposalDecision {
                id,
                topic: TasteTopic::parse("rust")?,
                scope: RepoScope::Global,
                body: denied,
                decided: Timestamp::new(2),
            },
        )]);
        assert!(decision_for(&decisions, id, &rewriter).is_some());
        assert!(decision_for(&decisions, id, &proposer).is_none());
        let grouped = group_seconds(
            vec![original, second],
            &decisions,
            Some(&owner),
            &BTreeMap::new(),
        );
        assert_eq!(grouped.len(), 1, "{grouped:?}");
        assert_eq!(grouped[0].proposer, proposer);
        assert_eq!(grouped[0].seconders, vec![seconder]);
        Ok(())
    }

    #[test]
    fn a_second_of_a_decided_target_is_dropped_and_an_orphan_stands_alone() -> TestResult {
        let owner = ss58('5')?;
        let second = ss58('7')?;
        let decided_id = NoteId::new();
        let withdrawn_id = NoteId::new();
        let mismatched = pending_entry(&ss58('6')?, "Use thiserror", None)?;
        let mismatched_id = mismatched.id;
        let topic = TasteTopic::parse("rust")?;
        let body = ProposalBody::pending(ProposalChange::Add, "x", None, None, None)
            .ok_or("pending")?
            .decided(ProposalStatus::Denied, Some("no"));
        let decisions = BTreeMap::from([(
            (decided_id, None),
            ProposalDecision {
                id: decided_id,
                topic,
                scope: RepoScope::Global,
                body,
                decided: Timestamp::new(2),
            },
        )]);
        let orphan = pending_entry(&second, "Never use unwrap", Some(withdrawn_id))?;
        let orphan_id = orphan.id;
        // A "second" of a different rule does not count as one.
        let other_rule = pending_entry(&second, "Never panic", Some(mismatched_id))?;
        let other_id = other_rule.id;
        let entries = vec![
            pending_entry(&second, "Never use unwrap", Some(decided_id))?,
            orphan,
            mismatched,
            other_rule,
        ];
        let grouped = group_seconds(entries, &decisions, Some(&owner), &BTreeMap::new());
        let ids: Vec<NoteId> = grouped.iter().map(|p| p.id).collect();
        assert_eq!(ids, vec![orphan_id, mismatched_id, other_id]);
        assert!(grouped.iter().all(|p| p.seconders.is_empty()));
        Ok(())
    }

    #[test]
    fn a_second_round_trips_its_target() -> TestResult {
        let topic = TasteTopic::parse("rust")?;
        let target = NoteId::new();
        let body = ProposalBody::pending(
            ProposalChange::Add,
            "Never use unwrap",
            None,
            Some("why"),
            Some(ss58('6')?),
        )
        .ok_or("pending")?;
        let second = body.second_of(target, ss58('6')?, ss58('7')?);
        assert_eq!(second.rationale, None);
        let parsed = ProposalBody::parse(&second.render(&topic)).ok_or("parse")?;
        assert_eq!(parsed.seconds, Some(target));
        assert_eq!(parsed.seconds_proposer, Some(ss58('6')?));
        assert_eq!(parsed.proposer, Some(ss58('7')?));
        // A second written before seconds named a proposer still parses.
        let old = format!("rule: Never use unwrap\nseconds: {target}\n");
        let parsed = ProposalBody::parse(&old).ok_or("parse")?;
        assert_eq!(parsed.seconds, Some(target));
        assert_eq!(parsed.seconds_proposer, None);
        Ok(())
    }
}
