//! Human-friendly local member labels and pending-invite tracking.
//!
//! Team manifests (`TeamManifest`) identify members strictly by cryptographic
//! SS58 address. While that keeps the signed manifest small and canonical,
//! managing a team purely by 48-character SS58 strings is error-prone for both
//! humans and coding agents.
//!
//! This module stores a local per-team directory at
//! `<state_dir>/<team>/member-labels.json` (durable XDG state, beside
//! `confirmed-roster.json`). It holds **only public metadata**: human names,
//! sub-token labels, and public `access_key_id` values — never S3 secrets, team
//! keys, seeds, or mnemonics. Recording an invite's label + `access_key_id` also
//! lets `remove` / the dashboard tell the founder the exact sub-token to revoke
//! in Hippius Console when offboarding that teammate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "console"))]
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use hippius_mem_core::Ss58;
use serde::{Deserialize, Serialize};

use crate::config::state_dir_for;

/// Filename inside `<state_dir>/<team>/`.
const LABELS_FILENAME: &str = "member-labels.json";

/// Public metadata attached to a known team member's SS58 address.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MemberLabel {
    /// Human-friendly display name (e.g. `"alice"`, `"bob-laptop"`).
    pub(crate) name: String,
    /// Optional Hippius Console sub-token label used when inviting this member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token_label: Option<String>,
    /// Optional public S3 `access_key_id` minted for this member (never the secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) access_key_id: Option<String>,
}

/// An invite minted by the founder that has not yet been matched to an SS58
/// address via `add-member` / `label`. Holds no secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PendingInvite {
    /// Teammate / sub-token label passed to `invite --name`.
    pub(crate) name: String,
    /// Public S3 `access_key_id` minted for this invite (never the secret).
    pub(crate) access_key_id: String,
    /// Unix epoch milliseconds when the invite was minted.
    pub(crate) created_at_ms: i64,
    /// Unix epoch milliseconds of the invite's join deadline (`--expires`);
    /// `None` for one minted without a deadline or by an older release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) join_by_ms: Option<i64>,
    /// Unix epoch milliseconds when the console was asked to expire the
    /// sub-token itself (`--token-expires`); `None` when it was not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token_expires_at_ms: Option<i64>,
}

/// Per-team local member label directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MemberDirectory {
    /// Map of `ss58 -> MemberLabel`.
    #[serde(default)]
    pub(crate) members: BTreeMap<String, MemberLabel>,
    /// Invites minted on this machine whose teammate SS58 has not been linked yet.
    #[serde(default)]
    pub(crate) pending_invites: Vec<PendingInvite>,
}

impl MemberDirectory {
    /// Path to `<state_dir>/<team>/member-labels.json`, or `None` if no state
    /// directory resolves from the environment.
    #[must_use]
    pub(crate) fn path_for_team(team: &str) -> Option<PathBuf> {
        Some(state_dir_for(team)?.join(LABELS_FILENAME))
    }

    /// Load the label directory for `team`. Missing or unreadable files return
    /// an empty directory (labels are advisory UI/CLI ergonomics, never a
    /// security gate).
    #[must_use]
    pub(crate) fn load_for_team(team: &str) -> Self {
        let Some(path) = Self::path_for_team(team) else {
            return Self::default();
        };
        Self::load_from_path(&path)
    }

    /// Load from an explicit path (test seam).
    #[must_use]
    pub(crate) fn load_from_path(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        match serde_json::from_str(&raw) {
            Ok(dir) => dir,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "ignoring unreadable member-labels.json"
                );
                Self::default()
            }
        }
    }

    /// Persist this directory atomically to `<state_dir>/<team>/member-labels.json`.
    ///
    /// # Errors
    ///
    /// Returns an error if no state directory resolves or the atomic write fails.
    pub(crate) fn save_for_team(&self, team: &str) -> anyhow::Result<()> {
        let path = Self::path_for_team(team).context(
            "cannot resolve state directory for member labels (set HOME or HIPPIUS_MEM_STATE_DIR)",
        )?;
        self.save_to_path(&path)
    }

    /// Persist atomically to an explicit path (test seam).
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or the atomic file write fails.
    pub(crate) fn save_to_path(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "creating state directory {} for member labels failed",
                    parent.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let bytes =
            serde_json::to_vec_pretty(self).context("serializing member labels as JSON failed")?;
        crate::setup::atomic::atomic_write_private(path, &bytes)
            .with_context(|| format!("writing member labels at {} failed", path.display()))
    }

    /// Assign or update the human-friendly label for `ss58`.
    ///
    /// When this member has no recorded `access_key_id` yet and exactly one
    /// pending invite has the same name (case-insensitive), that invite's
    /// public `token_label` and `access_key_id` are linked and it leaves
    /// `pending_invites`.
    ///
    /// The link is a guess from the name alone, so it is made only when the
    /// name picks one invite: with two invites of that name, linking either
    /// could show the founder another teammate's token to revoke at `remove`.
    /// Both then stay pending and listed. A member who already has a key keeps
    /// it, and the invite stays pending rather than being dropped.
    pub(crate) fn set_label(&mut self, ss58: &str, name: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let has_key = self
            .members
            .get(ss58)
            .is_some_and(|label| label.access_key_id.is_some());
        let mut same_name = self
            .pending_invites
            .iter()
            .enumerate()
            .filter(|(_, inv)| inv.name.eq_ignore_ascii_case(trimmed))
            .map(|(pos, _)| pos);
        let matched_invite = match (has_key, same_name.next(), same_name.next()) {
            (false, Some(pos), None) => Some(self.pending_invites.remove(pos)),
            _ => None,
        };

        let entry = self.members.entry(ss58.to_owned()).or_default();
        trimmed.clone_into(&mut entry.name);
        if let Some(inv) = matched_invite {
            entry.token_label.get_or_insert(inv.name);
            entry.access_key_id = Some(inv.access_key_id);
        }
    }

    /// Record a freshly minted invite's public label and `access_key_id`.
    ///
    /// Never takes or stores the S3 secret.
    #[cfg(any(test, feature = "console"))]
    pub(crate) fn record_invite(&mut self, name: &str, access_key_id: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() || access_key_id.trim().is_empty() {
            return;
        }
        // Attach the key to the one existing member of this name that has none
        // yet. Never overwrite a recorded access_key_id (e.g. a second device or
        // re-invite), and never guess between two members of one name: the
        // invite then stays pending.
        let mut keyless = self
            .members
            .values_mut()
            .filter(|m| m.name.eq_ignore_ascii_case(trimmed) && m.access_key_id.is_none());
        if let (Some(existing), None) = (keyless.next(), keyless.next()) {
            existing.token_label = Some(trimmed.to_owned());
            existing.access_key_id = Some(access_key_id.to_owned());
            return;
        }
        let created_at_ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(0);
        // Replace any older pending invite with the same access_key_id.
        self.pending_invites
            .retain(|inv| inv.access_key_id != access_key_id);
        self.pending_invites.push(PendingInvite {
            name: trimmed.to_owned(),
            access_key_id: access_key_id.to_owned(),
            created_at_ms,
            join_by_ms: None,
            token_expires_at_ms: None,
        });
    }

    /// Record the join deadline and credential expiry of the pending invite
    /// minted as `access_key_id`.
    #[cfg(feature = "console")]
    pub(crate) fn set_invite_deadlines(
        &mut self,
        access_key_id: &str,
        join_by_ms: Option<i64>,
        token_expires_at_ms: Option<i64>,
    ) {
        for invite in &mut self.pending_invites {
            if invite.access_key_id == access_key_id {
                invite.join_by_ms = join_by_ms;
                invite.token_expires_at_ms = token_expires_at_ms;
            }
        }
    }

    /// Look up the human label metadata for `ss58`.
    #[must_use]
    pub(crate) fn get(&self, ss58: &str) -> Option<&MemberLabel> {
        self.members.get(ss58)
    }

    /// Remove any local label entry for `ss58` (e.g. after the member is
    /// removed from the team so a future re-join with the same name is never
    /// ambiguous). Returns `true` if an entry was removed.
    pub(crate) fn remove(&mut self, ss58: &str) -> bool {
        self.members.remove(ss58).is_some()
    }

    /// Look up the display name for `ss58`, if one is recorded.
    #[must_use]
    pub(crate) fn display_name(&self, ss58: &str) -> Option<&str> {
        self.members
            .get(ss58)
            .map(|label| label.name.as_str())
            .filter(|name| !name.is_empty())
    }

    /// Resolve a user-supplied member identifier — either a valid SS58 address
    /// or a human-friendly label (case-insensitive) — into a canonical [`Ss58`].
    ///
    /// # Errors
    ///
    /// Returns an error if `query` is neither a valid SS58 nor a unique known
    /// member label (listing candidates when ambiguous).
    pub(crate) fn resolve_member(&self, query: &str) -> anyhow::Result<Ss58> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            bail!("member identifier cannot be empty (pass a member name or SS58 address)");
        }
        if let Ok(ss58) = Ss58::try_from(trimmed.to_owned()) {
            return Ok(ss58);
        }
        let matches: Vec<(&String, &MemberLabel)> = self
            .members
            .iter()
            .filter(|(_, label)| label.name.eq_ignore_ascii_case(trimmed))
            .collect();
        match matches.as_slice() {
            [(ss58, _)] => Ss58::try_from((*ss58).clone()).with_context(|| {
                format!("stored label `{trimmed}` points to invalid SS58 `{ss58}`")
            }),
            [] => bail!(
                "no member named `{trimmed}` found (and it is not a valid SS58 address); \
                 run `hippius-mem team members` to see known names and addresses"
            ),
            many => {
                let list: Vec<String> = many
                    .iter()
                    .map(|(ss58, lbl)| format!("{} ({ss58})", lbl.name))
                    .collect();
                bail!(
                    "member name `{trimmed}` is ambiguous ({}); pass the full SS58 address",
                    list.join(", ")
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests construct deterministic fixtures directly"
    )]

    use hippius_mem_core::{NetworkPrefix, Signer as _, Sr25519Signer};

    use super::MemberDirectory;

    fn sample_ss58(seed_byte: u8) -> String {
        let signer = Sr25519Signer::from_seed_with_prefix(&[seed_byte; 32], NetworkPrefix::HIPPIUS)
            .expect("valid test seed");
        signer.author_ss58().as_str().to_owned()
    }

    #[test]
    fn round_trips_and_links_pending_invite_on_set_label() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let path = tmp.path().join("member-labels.json");
        let alice = sample_ss58(1);

        let mut dir = MemberDirectory::default();
        dir.record_invite("alice", "AKIAALICE");
        assert_eq!(dir.pending_invites.len(), 1);

        dir.set_label(&alice, "Alice");
        assert!(dir.pending_invites.is_empty());
        let label = dir.get(&alice).expect("alice labeled");
        assert_eq!(label.name, "Alice");
        assert_eq!(label.token_label.as_deref(), Some("alice"));
        assert_eq!(label.access_key_id.as_deref(), Some("AKIAALICE"));

        dir.save_to_path(&path).expect("save");
        let loaded = MemberDirectory::load_from_path(&path);
        assert_eq!(loaded, dir);
    }

    #[test]
    fn save_to_path_creates_missing_parent_directory_and_preserves_existing_member_key() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let nested = tmp
            .path()
            .join("state")
            .join("fresh-team")
            .join("member-labels.json");
        let alice = sample_ss58(1);

        let mut dir = MemberDirectory::default();
        dir.record_invite("alice", "AKIA_FIRST");
        dir.set_label(&alice, "alice");
        assert_eq!(
            dir.get(&alice).and_then(|l| l.access_key_id.as_deref()),
            Some("AKIA_FIRST")
        );

        // Re-inviting "alice" (e.g. second laptop) must NOT overwrite AKIA_FIRST.
        dir.record_invite("alice", "AKIA_SECOND");
        assert_eq!(
            dir.get(&alice).and_then(|l| l.access_key_id.as_deref()),
            Some("AKIA_FIRST")
        );
        assert_eq!(dir.pending_invites.len(), 1);
        assert_eq!(dir.pending_invites[0].access_key_id, "AKIA_SECOND");

        // Saving into a brand-new nested state directory must create it cleanly.
        dir.save_to_path(&nested).expect("save creates parent dir");
        assert_eq!(MemberDirectory::load_from_path(&nested), dir);
    }

    /// A member who already has a key keeps it, and a pending invite of the
    /// same name stays pending: it is not that member's token, and dropping it
    /// lost the only record of a sub-token to revoke.
    #[test]
    fn labelling_a_member_with_a_key_leaves_a_same_named_invite_pending() {
        let alice = sample_ss58(1);
        let mut dir = MemberDirectory::default();
        dir.record_invite("alice", "AKIA_FIRST");
        dir.set_label(&alice, "alice");
        dir.record_invite("alice", "AKIA_SECOND");

        dir.set_label(&alice, "Alice");
        assert_eq!(
            dir.get(&alice).and_then(|l| l.access_key_id.as_deref()),
            Some("AKIA_FIRST")
        );
        assert_eq!(dir.pending_invites.len(), 1);
        assert_eq!(dir.pending_invites[0].access_key_id, "AKIA_SECOND");
    }

    /// Two pending invites under one name cannot be told apart by the name, so
    /// labelling a member with it links neither: `remove` must not show the
    /// founder another teammate's token to revoke.
    #[test]
    fn an_ambiguous_invite_name_links_no_token() {
        let bob = sample_ss58(2);
        let mut dir = MemberDirectory::default();
        dir.record_invite("bob", "AKIA_BOB_ONE");
        dir.record_invite("Bob", "AKIA_BOB_TWO");

        dir.set_label(&bob, "bob");
        let label = dir.get(&bob).expect("bob labelled");
        assert_eq!(label.name, "bob");
        assert_eq!(label.access_key_id, None);
        assert_eq!(label.token_label, None);
        assert_eq!(dir.pending_invites.len(), 2, "both invites stay pending");
    }

    /// An invite minted under the name of a member who has no key yet may be
    /// for someone else of that name; it is only attached when exactly one
    /// member could be meant.
    #[test]
    fn an_invite_named_after_two_keyless_members_stays_pending() {
        let mut dir = MemberDirectory::default();
        dir.set_label(&sample_ss58(1), "sam");
        dir.set_label(&sample_ss58(2), "Sam");

        dir.record_invite("sam", "AKIA_SAM");
        assert!(dir.members.values().all(|m| m.access_key_id.is_none()));
        assert_eq!(dir.pending_invites.len(), 1);
    }

    #[test]
    fn resolve_member_accepts_ss58_or_case_insensitive_name_and_rejects_ambiguous() {
        let alice = sample_ss58(1);
        let bob = sample_ss58(2);
        let mut dir = MemberDirectory::default();
        dir.set_label(&alice, "Alice");
        dir.set_label(&bob, "alice");

        // Direct SS58 always resolves cleanly even when names collide.
        let direct = dir.resolve_member(&alice).expect("direct ss58");
        assert_eq!(direct.as_str(), alice);

        // Colliding names error loudly with both addresses.
        let err = dir
            .resolve_member("ALICE")
            .expect_err("ambiguous name must error");
        let msg = err.to_string();
        assert!(msg.contains("ambiguous"), "{msg}");
        assert!(msg.contains(&alice), "{msg}");
        assert!(msg.contains(&bob), "{msg}");

        // Unique name resolves cleanly.
        dir.set_label(&bob, "Bob");
        let resolved = dir.resolve_member("bob").expect("unique name");
        assert_eq!(resolved.as_str(), bob);
    }
}
