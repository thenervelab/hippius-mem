//! The personal tier of the `taste` tool: `scope: "personal"` reads and
//! writes, personal profiles listed beside team ones, and the personal copy a
//! non-owner's team `append` saves so the correction applies to their own
//! agents while the owner reviews the proposal.
//!
//! Storage, layering and rendering live in
//! [`hippius_mem_core::taste_personal`]; this module maps them onto the tool.

use std::fmt::Write as _;

use hippius_mem_core::taste_personal::{PersonalProfile, PersonalTasteError, PersonalTasteSet};
use hippius_mem_core::{RepoScope, TasteTopic};
use serde::{Deserialize, Serialize};

use super::{HandlerError, MemoryServer, TasteOutput, TasteParams, Warning, repo_to_dto};

/// One personal taste profile returned by the `taste` tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonalTasteDto {
    /// Always `"personal"`: this profile is yours, kept on this machine and
    /// never shared with the team.
    pub scope: String,
    /// Canonical taste topic slug.
    pub topic: String,
    /// `"global"` or the repository name.
    pub repo: String,
    /// One-line summary.
    pub summary: String,
    /// Full markdown body (on `get` and writes; omitted on `list`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Version token to pass as `expected_version` on a personal write.
    pub version: String,
    /// Last-updated Unix milliseconds.
    pub updated: i64,
}

impl PersonalTasteDto {
    fn from_profile(profile: &PersonalProfile, with_body: bool) -> Self {
        Self {
            scope: "personal".to_owned(),
            topic: profile.topic.to_string(),
            repo: repo_to_dto(&profile.scope()),
            summary: profile.summary.clone(),
            body: with_body.then(|| profile.body.clone()),
            version: profile.version(),
            updated: profile.updated,
        }
    }
}

/// The taste tier a call addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tier {
    /// The shared, owner-governed profiles.
    Team,
    /// This user's own profiles on this machine.
    Personal,
}

/// Parse the `scope` parameter; `None` when omitted.
pub(super) fn parse_tier(raw: Option<&str>) -> Result<Option<Tier>, HandlerError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) if s.eq_ignore_ascii_case("team") => Ok(Some(Tier::Team)),
        Some(s) if s.eq_ignore_ascii_case("personal") => Ok(Some(Tier::Personal)),
        Some(other) => Err(HandlerError::BadInput {
            field: "scope",
            detail: format!("unknown taste scope `{other}` (expected `team` or `personal`)"),
        }),
    }
}

fn personal_error(err: PersonalTasteError) -> HandlerError {
    match err {
        PersonalTasteError::AlreadyExists { .. } => HandlerError::AlreadyExists(err.to_string()),
        PersonalTasteError::VersionMismatch { .. } => HandlerError::Stale(err.to_string()),
        PersonalTasteError::Busy { .. } => HandlerError::Busy(err.to_string()),
        PersonalTasteError::NotFound { .. } => HandlerError::Unknown {
            field: "topic",
            detail: err.to_string(),
        },
        PersonalTasteError::NoMatch { .. }
        | PersonalTasteError::EmptyRule
        | PersonalTasteError::TooLarge { .. } => HandlerError::BadInput {
            field: "rule",
            detail: err.to_string(),
        },
        other => HandlerError::LocalFile(other.to_string()),
    }
}

fn saved_message(topic: &TasteTopic, scope: &RepoScope) -> String {
    format!(
        "Saved to your personal taste:{topic} ({}) on this machine: it applies to your own \
         agents now, where team taste is silent, and is not shared with the team.",
        repo_to_dto(scope)
    )
}

impl MemoryServer {
    /// The personal taste in effect, empty when none is bound or the file
    /// cannot be read (logged).
    pub(super) fn personal_taste_set(&self) -> PersonalTasteSet {
        self.personal_taste
            .as_ref()
            .map(hippius_mem_core::taste_personal::PersonalTaste::load_or_empty)
            .unwrap_or_default()
    }

    fn require_personal(
        &self,
    ) -> Result<&hippius_mem_core::taste_personal::PersonalTaste, HandlerError> {
        self.personal_taste
            .as_ref()
            .ok_or_else(|| HandlerError::BadInput {
                field: "scope",
                detail: "personal taste is unavailable on this server: no state directory \
                         resolves (set HOME or HIPPIUS_MEM_STATE_DIR)"
                    .to_owned(),
            })
    }

    /// Add the personal profiles a team `list` or `get` matched to `out`.
    pub(super) fn attach_personal_reads(
        &self,
        action: &str,
        params: &TasteParams,
        out: &mut TasteOutput,
    ) {
        if self.personal_taste.is_none() {
            return;
        }
        let set = self.personal_taste_set();
        let scope = self.resolve_scope(params.repo.as_deref());
        let profiles = personal_matches(action, params, &set, &scope);
        out.personal_profiles = Some(
            profiles
                .into_iter()
                .map(|p| PersonalTasteDto::from_profile(p, action == "get"))
                .collect(),
        );
    }

    /// `scope: "personal"`: read or write this user's own profiles. Writes
    /// apply instantly for anyone, owner or not, and never touch the op-log.
    pub(super) async fn logic_taste_personal(
        &self,
        action: &str,
        params: TasteParams,
    ) -> Result<TasteOutput, HandlerError> {
        let store = self.require_personal()?;
        match action {
            "list" | "get" => {
                let given = |v: Option<&str>| v.is_some_and(|s| !s.trim().is_empty());
                if action == "get"
                    && !given(params.topic.as_deref())
                    && !given(params.file_path.as_deref())
                {
                    return Err(HandlerError::BadInput {
                        field: "topic",
                        detail: "pass either `topic` or `file_path` for action `get`".to_owned(),
                    });
                }
                if let Some(raw) = params.topic.as_deref().filter(|s| !s.trim().is_empty()) {
                    TasteTopic::parse(raw).map_err(|err| HandlerError::BadInput {
                        field: "topic",
                        detail: err.to_string(),
                    })?;
                }
                let set = store.load().map_err(personal_error)?;
                let scope = self.resolve_scope(params.repo.as_deref());
                let profiles = personal_matches(action, &params, &set, &scope)
                    .into_iter()
                    .map(|p| PersonalTasteDto::from_profile(p, action == "get"))
                    .collect();
                let detected_language = (action == "get" && !given(params.topic.as_deref()))
                    .then(|| {
                        params
                            .file_path
                            .as_deref()
                            .and_then(hippius_mem_core::language_for_path)
                            .map(str::to_owned)
                    })
                    .flatten();
                Ok(TasteOutput {
                    action: action.to_owned(),
                    detected_language,
                    personal_profiles: Some(profiles),
                    ..TasteOutput::default()
                })
            }
            "append" | "remove" | "set" => self.personal_write(store, action, &params).await,
            "proposals" | "accept" | "deny" => Err(HandlerError::BadInput {
                field: "scope",
                detail: format!(
                    "`{action}` concerns team taste only; personal taste has no proposals"
                ),
            }),
            _ => Err(HandlerError::BadInput {
                field: "action",
                detail: format!(
                    "unknown taste action `{}` (expected `list`, `get`, `append`, `remove` or \
                     `set` for scope `personal`)",
                    params.action
                ),
            }),
        }
    }

    /// A `scope: "personal"` `append`, `remove` or `set`.
    async fn personal_write(
        &self,
        store: &hippius_mem_core::taste_personal::PersonalTaste,
        action: &str,
        params: &TasteParams,
    ) -> Result<TasteOutput, HandlerError> {
        let topic = Self::require_taste_topic(params.topic.as_deref(), action)?;
        let scope = Self::taste_write_scope(params.repo.as_deref());
        let written = match action {
            "append" => {
                let rule = rule_and_reason(required_rule(params, action)?, params);
                store
                    .append(
                        &topic,
                        &scope,
                        &rule,
                        params.section.as_deref(),
                        params.summary.as_deref(),
                        params.expected_version.as_deref(),
                    )
                    .await
            }
            "remove" => {
                let rule = required_rule(params, action)?;
                store
                    .remove(&topic, &scope, rule, params.expected_version.as_deref())
                    .await
            }
            _ => {
                let body = params
                    .body
                    .as_deref()
                    .ok_or_else(|| HandlerError::BadInput {
                        field: "body",
                        detail: "`body` is required for action `set` (an empty body deletes the \
                                 personal profile)"
                            .to_owned(),
                    })?;
                store
                    .set(
                        &topic,
                        &scope,
                        body,
                        params.summary.as_deref(),
                        params.expected_version.as_deref(),
                        params.create_only,
                    )
                    .await
            }
        }
        .map_err(personal_error)?;
        let message = if !written.changed {
            format!(
                "your personal taste:{topic} ({}) already says this; nothing changed",
                repo_to_dto(&scope)
            )
        } else if written.profile.is_none() {
            format!(
                "Deleted your personal taste:{topic} ({}): it held no rules any more.",
                repo_to_dto(&scope)
            )
        } else {
            saved_message(&topic, &scope)
        };
        Ok(TasteOutput {
            action: action.to_owned(),
            outcome: Some(if written.changed {
                "saved"
            } else {
                "unchanged"
            }),
            message: Some(message),
            personal_profile: written
                .profile
                .as_ref()
                .map(|p| PersonalTasteDto::from_profile(p, true)),
            created: (action != "remove").then_some(written.created),
            deduplicated: (action == "append").then_some(!written.changed),
            removed: (action == "remove").then_some(written.removed),
            ..TasteOutput::default()
        })
    }

    /// After a non-owner's team write became a proposal: an `append` also
    /// saves the rule to their personal taste, and a `remove` also drops it
    /// from there, so their own agents follow the correction now. Nothing is
    /// mirrored when the team taste already said it (`unchanged`).
    pub(super) async fn mirror_proposal_to_personal(
        &self,
        action: &str,
        params: &TasteParams,
        out: &mut TasteOutput,
    ) {
        if !matches!(action, "append" | "remove") || out.outcome == Some("unchanged") {
            return;
        }
        let (Some(rule), Ok(topic)) = (
            params.rule.as_deref(),
            Self::require_taste_topic(params.topic.as_deref(), action),
        ) else {
            return;
        };
        let Some(store) = self.personal_taste.as_ref() else {
            if action == "append" {
                out.saved_personally = Some(false);
                out.warnings.push(Warning {
                    code: "personal_taste_unavailable",
                    message: "the rule could not also be saved to your personal taste: no \
                              state directory resolves on this server"
                        .to_owned(),
                });
            }
            return;
        };
        let scope = Self::taste_write_scope(params.repo.as_deref());
        if action == "append" {
            let rule = rule_and_reason(rule, params);
            match store
                .append(&topic, &scope, &rule, params.section.as_deref(), None, None)
                .await
            {
                Ok(written) => {
                    out.saved_personally = Some(true);
                    out.personal_profile = written
                        .profile
                        .as_ref()
                        .map(|p| PersonalTasteDto::from_profile(p, true));
                    if let Some(message) = out.message.as_mut() {
                        let _ = write!(
                            message,
                            " Also saved to your personal taste:{topic} ({}) on this machine, so \
                             it applies to your own agents now; when the owner accepts it the \
                             team rule takes over.",
                            repo_to_dto(&scope)
                        );
                    }
                }
                Err(err) => {
                    out.saved_personally = Some(false);
                    out.warnings.push(Warning {
                        code: "personal_taste_unsaved",
                        message: format!("the rule was not saved to your personal taste: {err}"),
                    });
                }
            }
            return;
        }
        // `expected_version` names the team profile here, not this one.
        match store.remove(&topic, &scope, rule, None).await {
            Ok(_) => {
                out.removed_personally = Some(true);
                if let Some(message) = out.message.as_mut() {
                    let _ = write!(
                        message,
                        " Also removed it from your personal taste:{topic} ({}).",
                        repo_to_dto(&scope)
                    );
                }
            }
            Err(PersonalTasteError::NotFound { .. } | PersonalTasteError::NoMatch { .. }) => {}
            Err(err) => out.warnings.push(Warning {
                code: "personal_taste_unsaved",
                message: format!("the rule was not removed from your personal taste: {err}"),
            }),
        }
    }
}

fn required_rule<'a>(params: &'a TasteParams, action: &str) -> Result<&'a str, HandlerError> {
    params
        .rule
        .as_deref()
        .filter(|r| !r.trim().is_empty())
        .ok_or_else(|| HandlerError::BadInput {
            field: "rule",
            detail: format!("`rule` is required for action `{action}`"),
        })
}

/// `rule` with the call's `rationale` attached inline as `(why: …)`, the way a
/// team `append` stores it, so a personal profile keeps the reason too. An
/// empty rule is passed through unchanged for the store to refuse.
fn rule_and_reason(rule: &str, params: &TasteParams) -> String {
    hippius_mem_core::rule_with_rationale(rule, params.rationale.as_deref())
        .unwrap_or_else(|| rule.to_owned())
}

/// The personal profiles a `list` (all in scope) or `get` (by `topic`, else
/// by `file_path`) matches.
fn personal_matches<'a>(
    action: &str,
    params: &TasteParams,
    set: &'a PersonalTasteSet,
    scope: &RepoScope,
) -> Vec<&'a PersonalProfile> {
    if action == "list" {
        return set.in_scope(scope);
    }
    let topic = params
        .topic
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| TasteTopic::parse(raw).ok());
    if let Some(topic) = topic {
        return set.for_topic(scope, &topic);
    }
    params
        .file_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(Vec::new, |path| set.for_file(scope, path, true))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests assert on in-memory fixtures where construction cannot fail"
    )]

    use std::sync::Arc;

    use hippius_mem_core::taste_personal::{PERSONAL_TASTE_FILENAME, PersonalTaste};
    use hippius_mem_core::{
        BlobStore, HashEmbedder, InMemoryIndex, MemoryBlobStore, MemoryStore, NetworkPrefix,
        NoopAnchor, OpLogStore, SecretKey, Signer, Sr25519Signer,
    };

    use super::super::{BriefParams, HandlerError, MemoryServer, TasteParams};

    fn store(blob: &Arc<dyn BlobStore>, seed: u8, owner_seed: u8) -> Arc<MemoryStore> {
        let signer: Arc<dyn Signer> = Arc::new(
            Sr25519Signer::from_seed_with_prefix(&[seed; 32], NetworkPrefix::HIPPIUS).unwrap(),
        );
        let owner = Sr25519Signer::from_seed_with_prefix(&[owner_seed; 32], NetworkPrefix::HIPPIUS)
            .unwrap()
            .author_ss58();
        Arc::new(
            MemoryStore::new(
                Arc::clone(blob),
                Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
                OpLogStore::new(Arc::clone(blob)),
                Arc::new(NoopAnchor),
                signer,
                std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([7u8; 32]))]),
                0,
                "test-team".to_owned(),
                16,
            )
            .with_pinned_founder(Some(owner)),
        )
    }

    /// An owner (seed 5) and a member (seed 6) over one bucket, each with
    /// their own personal taste file under `dir`.
    fn team(dir: &tempfile::TempDir) -> (MemoryServer, MemoryServer, Arc<dyn BlobStore>) {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let owner = MemoryServer::new(store(&blob, 5, 5)).with_personal_taste(PersonalTaste::at(
            dir.path().join("owner").join(PERSONAL_TASTE_FILENAME),
        ));
        let member = MemoryServer::new(store(&blob, 6, 5)).with_personal_taste(PersonalTaste::at(
            dir.path().join("member").join(PERSONAL_TASTE_FILENAME),
        ));
        (owner, member, blob)
    }

    fn params(action: &str, topic: &str, rule: Option<&str>, scope: Option<&str>) -> TasteParams {
        TasteParams {
            action: action.to_owned(),
            topic: Some(topic.to_owned()),
            rule: rule.map(str::to_owned),
            scope: scope.map(str::to_owned),
            ..TasteParams::default()
        }
    }

    async fn rendered(server: &MemoryServer) -> String {
        server
            .taste_for_file("global", "src/lib.rs", true, None)
            .await
            .unwrap()
            .unwrap()
            .rendered
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn personal_writes_apply_instantly_and_never_reach_the_bucket() {
        let dir = tempfile::tempdir().unwrap();
        let (_, member, blob) = team(&dir);
        let before = blob.list("").await.unwrap();

        let saved = member
            .logic_taste(params(
                "append",
                "rs",
                Some("Prefer iterators over loops"),
                Some("personal"),
            ))
            .await
            .unwrap();
        assert_eq!(saved.outcome, Some("saved"));
        assert!(saved.proposals.is_none(), "a personal write files nothing");
        let profile = saved.personal_profile.unwrap();
        assert_eq!(
            (profile.scope.as_str(), profile.topic.as_str()),
            ("personal", "rust")
        );

        assert_eq!(
            blob.list("").await.unwrap(),
            before,
            "personal taste never writes the bucket or the op-log"
        );
        let block = rendered(&member).await;
        assert!(
            block.contains("[hippius-mem personal coding taste]"),
            "{block}"
        );
        assert!(block.contains("> - Prefer iterators over loops"), "{block}");

        // `list` and `get` show it, labelled personal, beside team profiles.
        let list = member
            .logic_taste(TasteParams {
                action: "list".to_owned(),
                ..TasteParams::default()
            })
            .await
            .unwrap();
        assert!(list.profiles.unwrap().is_empty());
        assert_eq!(list.personal_profiles.unwrap()[0].scope, "personal");
        let get = member
            .logic_taste(TasteParams {
                action: "get".to_owned(),
                file_path: Some("src/main.rs".to_owned()),
                ..TasteParams::default()
            })
            .await
            .unwrap();
        let mine = get.personal_profiles.unwrap();
        assert!(
            mine[0]
                .body
                .as_deref()
                .unwrap()
                .contains("Prefer iterators")
        );

        // `scope: "team"` leaves personal out; set and remove round-trip.
        let team_only = member
            .logic_taste(TasteParams {
                action: "list".to_owned(),
                scope: Some("team".to_owned()),
                ..TasteParams::default()
            })
            .await
            .unwrap();
        assert!(team_only.personal_profiles.is_none());
        let set = member
            .logic_taste(TasteParams {
                body: Some("- Only this\n".to_owned()),
                expected_version: Some(mine[0].version.clone()),
                ..params("set", "rust", None, Some("personal"))
            })
            .await
            .unwrap();
        assert_eq!(set.outcome, Some("saved"));
        let removed = member
            .logic_taste(params(
                "remove",
                "rust",
                Some("only this"),
                Some("personal"),
            ))
            .await
            .unwrap();
        assert_eq!(removed.removed, Some(1));
        assert!(
            removed.personal_profile.is_none(),
            "the empty profile is deleted"
        );
        assert!(rendered(&member).await.is_empty());

        let refused = member
            .logic_taste(TasteParams {
                action: "proposals".to_owned(),
                scope: Some("personal".to_owned()),
                ..TasteParams::default()
            })
            .await;
        assert!(refused.is_err());
    }

    #[tokio::test]
    async fn a_personal_set_replaces_only_the_version_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let (_, member, _) = team(&dir);
        let set = |body: &str, version: Option<String>, create_only: bool| TasteParams {
            body: Some(body.to_owned()),
            expected_version: version,
            create_only,
            ..params("set", "rust", None, Some("personal"))
        };
        let created = member
            .logic_taste(set("- First\n", None, true))
            .await
            .unwrap();
        assert_eq!(created.created, Some(true));
        let version = created.personal_profile.unwrap().version;

        for (refused, code) in [
            (set("- Second\n", None, false), "already_exists"),
            (set("- Second\n", None, true), "already_exists"),
            (
                set("- Second\n", Some(version.clone()), true),
                "already_exists",
            ),
            (set("- Second\n", Some("00".to_owned()), false), "conflict"),
            (set("", None, false), "already_exists"),
        ] {
            let err = member.logic_taste(refused).await.unwrap_err();
            assert_eq!(err.code(), code, "{err}");
        }
        for action in ["append", "remove"] {
            let stale = TasteParams {
                expected_version: Some("00".to_owned()),
                ..params(action, "rust", Some("First"), Some("personal"))
            };
            assert!(
                matches!(member.logic_taste(stale).await, Err(HandlerError::Stale(_))),
                "{action}"
            );
        }
        assert!(rendered(&member).await.contains("> - First"));

        let replaced = member
            .logic_taste(set("- Second\n", Some(version), false))
            .await
            .unwrap();
        assert_eq!(replaced.created, Some(false));
        assert!(rendered(&member).await.contains("> - Second"));
        let mut version = replaced.personal_profile.unwrap().version;
        for action in ["append", "remove"] {
            let current = TasteParams {
                expected_version: Some(version),
                ..params(action, "rust", Some("Third"), Some("personal"))
            };
            let written = member.logic_taste(current).await.unwrap();
            version = written.personal_profile.unwrap().version;
        }
        let deleted = member
            .logic_taste(set("", Some(version), false))
            .await
            .unwrap();
        assert!(deleted.personal_profile.is_none());
    }

    #[tokio::test]
    async fn a_blank_topic_still_reports_the_detected_language() {
        let dir = tempfile::tempdir().unwrap();
        let (_, member, _) = team(&dir);
        let get = member
            .logic_taste(TasteParams {
                file_path: Some("src/lib.rs".to_owned()),
                ..params("get", " ", None, Some("personal"))
            })
            .await
            .unwrap();
        assert_eq!(get.detected_language.as_deref(), Some("rust"));
    }

    #[tokio::test]
    async fn member_append_is_proposed_and_saved_personally_then_deduped_once_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let (owner, member, _) = team(&dir);

        let out = member
            .logic_taste(params("append", "rust", Some("Never use unwrap"), None))
            .await
            .unwrap();
        assert_eq!(out.outcome, Some("proposed"));
        assert_eq!(out.saved_personally, Some(true));
        let message = out.message.unwrap();
        assert!(
            message.contains("Proposed to the team owner") && message.contains("personal taste"),
            "{message}"
        );
        // The member's own agent follows it now; the owner's does not.
        assert!(rendered(&member).await.contains("Never use unwrap"));
        owner.store.sync().await.unwrap();
        assert!(!rendered(&owner).await.contains("Never use unwrap"));

        // The owner accepts: the rule is now team taste, rendered once.
        let filed = out.proposals.unwrap().remove(0);
        owner
            .logic_taste(TasteParams {
                action: "accept".to_owned(),
                id: Some(filed.id),
                expected_version: filed.version,
                ..TasteParams::default()
            })
            .await
            .unwrap();
        member.store.sync().await.unwrap();
        let block = rendered(&member).await;
        assert_eq!(block.matches("Never use unwrap").count(), 1, "{block}");
        assert!(!block.contains("personal coding taste"), "{block}");

        // A member's remove proposal also drops the personal copy.
        let removed = member
            .logic_taste(params("remove", "rust", Some("never use unwrap"), None))
            .await
            .unwrap();
        assert_eq!(removed.outcome, Some("proposed"));
        assert_eq!(removed.removed_personally, Some(true));
    }

    #[tokio::test]
    async fn personal_and_mirrored_appends_keep_the_rationale() {
        let dir = tempfile::tempdir().unwrap();
        let (_, member, _) = team(&dir);
        let with_reason = |rule: &str, reason: &str, scope: Option<&str>| TasteParams {
            rationale: Some(reason.to_owned()),
            ..params("append", "rust", Some(rule), scope)
        };
        let body = |out: &super::super::TasteOutput| {
            out.personal_profile
                .as_ref()
                .and_then(|p| p.body.clone())
                .unwrap_or_default()
        };

        let saved = member
            .logic_taste(with_reason(
                "Never unwrap",
                "panics take the daemon down",
                Some("personal"),
            ))
            .await
            .unwrap();
        assert_eq!(saved.outcome, Some("saved"));
        assert_eq!(
            body(&saved),
            "- Never unwrap (why: panics take the daemon down)\n"
        );
        let reworded = member
            .logic_taste(with_reason("Never unwrap", "prod outage", Some("personal")))
            .await
            .unwrap();
        assert_eq!(reworded.outcome, Some("saved"));
        assert_eq!(body(&reworded), "- Never unwrap (why: prod outage)\n");

        // A member's team append is mirrored to personal taste with its reason.
        let proposed = member
            .logic_taste(with_reason("Prefer enums", "readable call sites", None))
            .await
            .unwrap();
        assert_eq!(proposed.saved_personally, Some(true));
        assert!(
            body(&proposed).contains("- Prefer enums (why: readable call sites)"),
            "{}",
            body(&proposed)
        );
    }

    #[tokio::test]
    async fn owner_append_goes_to_team_taste_without_a_personal_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (owner, _, _) = team(&dir);
        let out = owner
            .logic_taste(params("append", "rust", Some("Prefer enums"), None))
            .await
            .unwrap();
        assert_eq!(out.outcome, Some("saved"));
        assert!(out.saved_personally.is_none() && out.personal_profile.is_none());
        assert!(
            !dir.path()
                .join("owner")
                .join(PERSONAL_TASTE_FILENAME)
                .exists(),
            "the owner's correction is not duplicated to personal taste"
        );
    }

    #[tokio::test]
    async fn brief_lists_personal_taste_after_the_team_brief() {
        let dir = tempfile::tempdir().unwrap();
        let (owner, _, _) = team(&dir);
        owner
            .logic_taste(params("append", "rust", Some("Team rule"), None))
            .await
            .unwrap();
        owner
            .logic_taste(params("append", "python", Some("Mine"), Some("personal")))
            .await
            .unwrap();
        let brief = owner
            .logic_brief(BriefParams {
                repo: Some("global".to_owned()),
                token_budget: None,
            })
            .await
            .unwrap()
            .brief;
        let team_at = brief.find("## Taste").unwrap();
        let personal_at = brief.find("## Your personal taste").unwrap();
        assert!(team_at < personal_at, "{brief}");
        assert!(
            brief.contains("[taste:python (personal, global)]"),
            "{brief}"
        );
    }
}
