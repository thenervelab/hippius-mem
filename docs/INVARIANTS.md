# Core invariants

An index of product promises in `hippius-mem-core` to the test that pins each
one and the CI job that runs it. `docs/SECURITY.md` is the **negative**
catalog — what is deliberately uncovered. Do not duplicate threat-model prose
here.

This file is the regression framework's map. The runners already exist
(`.github/workflows/rust.yml`, `nightly.yml`, `semantic-nightly.yml`,
`proptest-regressions/`). New gaps are found by cargo-mutants (nightly,
report-only) or a failed extra stress seed; they are closed by adding a named
test and a row here.

## Promotion loop

When a nightly or a local mutation finds a hole:

1. Extra `STRESS_CONVERGENCE_EXTRA_SEEDS` failure → commit the printed seed
   into `SCENARIO_SEEDS` in `hippius-mem-core/tests/stress_convergence.rs`.
2. Proptest shrink → check the file into
   `hippius-mem-core/proptest-regressions/`.
3. MCP `tools/list` shape change → update
   `hippius-mem/tests/snapshots/tool_schemas.json` as a reviewed contract
   change, not a silent refresh.
4. Interesting mutant survivor (a mutated guard nothing asserts on) → write
   a named test that dies under that mutation, then add a row below.
   Boring survivors (`Debug` / `Display` / logging) stay unlisted.

Do not turn llvm-cov or cargo-mutants into a percentage / mutation-clean
gate. Those jobs are pointers.

## How to read a row

| Col | Meaning |
|---|---|
| ID | Stable name, prefixed by subsystem (`I-<AREA>-...`). The tables below are authoritative for the prefixes in use. |
| Statement | One sentence. |
| Test | Exact `#[test]` name. |
| Job | `test` = rust.yml default features; `test-all-features`; `minio`; `semantic-nightly`; `mutants` in nightly.yml (discovery only). |
| Mutation | The change that must kill the test. |
| Blind spot | What this test structurally cannot see. |

## Signed records

| ID | Statement | Test | Job | Mutation | Blind spot |
|---|---|---|---|---|---|
| I-OP-TAMPER | Every field in `Op::signing_bytes` is tamper-evident, including `cid`. | `every_signed_field_is_tamper_evident` | test | drop `cid` from `signing_bytes` | injectivity of the framed layout is `op_signing_bytes_is_injective` |
| I-WRAP-SIGN | A `WrappedKey` without a valid provisioner signature does not unwrap. | `signed_wrap_round_trips_and_rejects_a_forge` | test | skip `verify()` in `unwrap_team_key` | per-field table is `tampering_wrap_fields_breaks_the_signature` |
| I-WRAP-TAMPER | Mutating `epoch`, `ephemeral_public`, `ciphertext`, or `provisioner` breaks `WrappedKey::verify`. | `tampering_wrap_fields_breaks_the_signature` | test | omit one field from `signing_bytes` | AEAD after a re-sign is `resigning_a_flipped_ciphertext_is_rejected_by_aead` |
| I-ANCHOR-SIGN | Every anchor record the store persists is signed over all its fields; a present-but-invalid signature is dropped as tamper on read; an unsigned record reads under `UnsignedAnchorPolicy::Accept` (the default) and is dropped-and-counted under `Reject` (`require_signed_anchors`). | `every_persisted_anchor_record_is_signed_by_its_author` | test | skip `sign_with` in `reserve_seq_and_persist` | per-field table is `signature_state_distinguishes_valid_unsigned_and_tampered`; tamper-skip + legacy-unsigned-accepted is `read_skips_a_tampered_signed_record_but_keeps_a_legacy_unsigned_one`; the strict arms are `reject_policy_drops_an_unsigned_record_and_counts_it` / `accept_policy_reads_unsigned_records_and_counts_them`, the closed residual end-to-end is `strict_mode_ignores_a_planted_fresh_unsigned_record` (e2e_durability) — the unsigned arm under the DEFAULT posture stays the documented migration residual in SECURITY.md |
| I-WRAP-AEAD | A flipped ciphertext that is re-signed still fails AEAD open. | `resigning_a_flipped_ciphertext_is_rejected_by_aead` | test | skip the AEAD open | `verify()`-first failures mask this; do not plant garbage ciphertext |
| I-WRAP-FRAME | `WrappedKey::signing_bytes` length-frames `epoch` (domain `/v2`). | `wrap_signing_bytes_length_frames_epoch` | test | write `epoch` as raw LE instead of `push_framed` | pairwise injectivity of the other wrap fields is still untested |
| I-PROVISIONER | Only the live founder or its trusted recovery key may provision. | `authorizes_provisioner_is_founder_or_trusted_recovery_only` | test | `\|\|` → `&&`, or consult raw `recovery_key` | fetch-path coverage is `fetch_rejects_a_wrap_from_an_unauthorized_provisioner` |
| I-PROVISION-AUTHZ | `provision` by a signer readers do not accept wraps from writes nothing. | `a_members_provision_is_refused_before_it_writes`, live `a_members_provision_changes_no_wrap_and_the_founder_keeps_reading` | test, live-s3 | skip `require_provisioner` | the create-only write below still keeps accepted wraps when this is skipped |
| I-WRAP-KEEP | No ordinary provisioning write replaces a wrap a reader accepts, on a gateway that ignores create-only writes too; the single narrow exception is `rotate_recovery_key` (`provision --rotate-recovery`), which replaces only live members' wraps signed by the retiring recovery key with verified founder-signed wraps before publishing the new recovery key (leaving founder-signed wraps and unverified slots untouched). | `a_founders_provision_keeps_accepted_wraps_on_any_gateway`, `recovery_rotation_replaces_verified_recovery_wraps_and_keeps_founder_wraps`, `recovery_rotation_stop_after_each_write_and_around_publish_stays_readable_and_reruns`, `recovery_rotation_aborts_when_founder_replacement_invalidated_after_read_back`, `recovery_rotation_share_only_founder_epoch_refuses_then_succeeds_after_provision` | test | skip the read of the slot before the write, or skip key, founder-wrap, read-back, or pre-publish slot verification in recovery-key migration | a slot replaced between the pre-write read and the `PUT`, or a concurrent manifest/wrap write across machines right before the new manifest `PUT` |
| I-FETCH-PIN | A pinned founder with no trusted manifest refuses every wrap. | `fetch_with_a_pinned_founder_fails_closed_without_that_founders_manifest` | test | skip auth when `load_manifest` is `None` | open-team (`expected_founder: None`) still accepts |
| I-DOMAIN | Cross-type signatures use the real domain `const`s, not string literals. | `memberkey_signature_does_not_verify_under_op_or_manifest_tag`, `wrap_sign_signature_does_not_verify_under_memberkey_op_or_manifest_tag` | test | collide `SIGNING_DOMAIN` / `MANIFEST_DOMAIN` / `MEMBERKEY_DOMAIN` / `WRAP_SIGN_DOMAIN` | a test that hardcodes a sibling tag stays green under a colliding retag |
| I-OP-AUTHOR | The verified read drops an op whose `author` SS58 does not decode to its signing key — a writer cannot sign with one key and claim another identity's address. | `op_with_mismatched_author_is_dropped` | test | skip `verify_identity` in the verified-read filter | identity IS the key: a stolen signing key legitimately produces its own matching address |

## Convergence and verified reads

| ID | Statement | Test | Job | Mutation | Blind spot |
|---|---|---|---|---|---|
| I-CONVERGE-MAX | `converge` picks the documented `(lamport, op_id, author_key, hash)` maximum. | `converge_picks_the_documented_total_order_winner` | test | invert `op_outranks` Greater/Less | order-independence proptests stay green under a consistent inversion |
| I-CONVERGE-ORDER | The same op *set* converges regardless of order. | `converge_is_order_independent` | test | make a reduction depend on visit order | does not name *which* element wins |
| I-CONVERGE-REDACT | Redact is absorbing; a later Edit cannot restore a pointer. | `redact_is_absorbing_against_a_later_edit` | test | treat Redact as latest-wins lifecycle | store-layer incremental is `incremental_drop_redacted_*` |
| I-VERIFIED-ORDER | `VerifiedOps` iterates in the documented total order against a scrambled listing. | `verified_ops_iterate_in_the_documented_total_order_regardless_of_listing_order` | test | delete `sort_by_cached_key` in `read_verified` | `author_key` / hash tiebreaks still need equal `(lamport, op_id)` |
| I-VERIFIED-OPID | A cross-author lamport tie breaks on `op_id`, not listing order. | `a_cross_author_lamport_tie_is_broken_by_op_id_not_by_listing_order` | test | sort by listing order only | `author_key` and hash still untested against rotation |
| I-RECONCILE-HEAD | A returning machine reports a dropped or rolled-back author head as `head_regressions`; the watermark advances only after a head publish succeeds. | `a_returning_machine_reports_a_rolled_back_head`, `a_returning_machine_reports_a_dropped_head`; the advance-only-on-success clause is pinned by `a_failed_head_publish_does_not_advance_our_own_watermark` and `record_published_head_never_moves_a_mark_backward` | test | advance the mark before the publish succeeds (kills the failed-publish test), or drop the at-or-above guard (kills the never-backward test) | a fresh machine has no mark; an older but validly signed head is undetected — pinned as such by `a_stale_but_validly_signed_head_is_undetected` |

## Index and store

| ID | Statement | Test | Job | Mutation | Blind spot |
|---|---|---|---|---|---|
| I-REDACT-ABSORB | A racing `edit` after `redact` does not re-index the note. | `redact_then_edit_does_not_resurrect` | test | skip `is_redacted` in `commit_edit` | assert `index.locate`, never `get` (blob-scrub masks a watermark miss) |
| I-REDACT-RETAIN | `retain` drops a redacted id even when its lamport exceeds the baseline. | `retain_drops_a_redacted_id_even_when_its_lamport_exceeds_baseline` | test | drop the `redacted` conjunct in `retain` (the test plants an entry after `redact_at` via `insert_entry_unchecked`) | forget still uses the baseline escape (`retain_keeps_an_entry_newer_than_the_sync_baseline`) |
| I-FORGET-RESURRECT | Forget is not absorbing; a later Edit may re-index. | `forget_then_edit_still_resurrects` | test | treat Forget like Redact in `redact_at` | public `edit` still 404s after forget because `get` requires the index |
| I-REDACT-INCREMENTAL | Incremental live sets drop any id the full view marks redacted. | `incremental_drop_redacted_removes_a_note_the_full_view_marks_redacted` | test | delete the `drop_redacted` call | does not drive a real partitioned Edit through `sync_incremental` |
| I-GET-BIND | `get` refuses a body whose id/team/repo disagree with the lookup key. | `get_rejects_a_body_whose_id_disagrees_with_the_lookup` | test | skip `note_matches_object` in `get` | cid mismatch is a different error (`Storage`) |
| I-DECODE-SCOPE | `decode_pointer` refuses a Global body under a repo-scoped object key. | `decode_pointer_rejects_a_body_scoped_to_a_different_repo` | test | skip `note_matches_object` in `decode_pointer` | a snapshot's vectors are unverified (I-SNAP-FIELDS covers its text fields) |
| I-DEDUP | Jaccard just below 0.9 is admitted; just above is refused. | `the_dedup_threshold_is_pinned_at_its_boundary` | test | `DEDUP_THRESHOLD` 0.9 → 0.05 or 0.999 | cosine/semantic path is untested |
| I-RANK | Recency and reuse scale relevance damped by `PRIOR_EXPONENT` (0.25): heavy reuse cannot lift a match over one nearly twice as relevant. | `heavy_reuse_does_not_outrank_a_much_stronger_match` | test | `PRIOR_EXPONENT` 0.25 → 1.0 | the exponent's exact value is pinned only by the ratio tests beside it |
| I-RANK-SCALE | A fresh note covering the whole query scores exactly 0.8 on the keyword leg alone, so scores compare across queries; the semantic leg orders notes that all cover the query, and a query word no note contains weighs as the rarest term. | `a_fresh_note_covering_the_whole_query_scores_the_lexical_ceiling`, `the_semantic_leg_orders_notes_that_cover_the_whole_query`, `a_common_word_beside_an_unseen_one_is_a_weak_match` | test | `cargo mutants` over the scoring functions (2026-11-18) | `cosine_strength`'s `>` vs `>=` at the floor is an equivalent mutant: both give 0.0 there |
| I-RECALL-STOPWORD | A query with content words does not recall a note it shares only function words with; a query of only function words still matches on them. | `function_words_match_only_when_they_are_the_whole_query` | test | tokenize the query without the stopword filter; drop the all-stopwords fallback | the list's contents are a judgment; only `the`/`is`/`for`/`a`/`of` are exercised |
| I-RECALL-WEAK | A search returns every strong match and at most three weak ones; `total_matched` counts only those. | `weak_matches_are_capped_and_strong_ones_are_not` | test | `WEAK_MATCH_LIMIT` 3 → 30; `STRONG_RELEVANCE_SEMANTIC` → 0.0; `STRONG_RELEVANCE_LEXICAL` → 0.0 | both thresholds were set from one live vault (`hippius-mem eval`), not pinned by CI; uncapped browsing is `labelled_targets_land_inside_the_production_k_window` |
| I-BRIEF-SCOPE | The brief renders only the requested repo's notes plus team-global ones, the repo's own first. | `only_the_repository_and_team_wide_notes_are_rendered`, `brief_scopes_to_the_requested_repo` | test | skip the scope filter in `render_brief` | |
| I-PATH-NOTES | A note tagged `path:<prefix>` is returned for a file under that prefix (whole path segments) in its own repository only, never for another repository or from a team-wide note; the edit hook delivers it once per file per session. | `a_prefix_covers_whole_path_segments_only`, `only_the_repositorys_own_notes_are_tied`, `path_notes_prints_the_notes_tied_to_a_file`, `scripts/tests/hippius_mem_recall_preflight_test.sh` case 5 | test | compare the prefix as a plain string; drop the repository filter | the hook case runs against a stub binary, the binary test without the hook |
| I-REMEMBER-SCOPE | `remember` without `repo` writes to the launch repository when the server has one, to team-global otherwise, and its result names the scope; an explicit `global` is honoured. The shared daemon refuses an omitted `repo`. | `remember_without_repo_writes_to_the_launch_repository`, `remember_names_the_scope_it_wrote_to`, `the_daemon_refuses_a_remember_without_repo` | test, test-all-features | `parse_repo(params.repo)` in `logic_remember` | the daemon test needs `http-mcp`, so only `test-all-features` runs it |
| I-REINFORCE-COALESCE | An author already among a note's reinforcers appends no `Reinforce` op for it within 24 hours of its last reinforcement, across processes once that reinforcement has synced, and appends again after it; another author's use is still recorded; a future-dated last reinforcement counts as recent. | `a_new_session_does_not_repeat_its_authors_reinforcement`, `a_counted_author_reinforces_again_once_the_day_has_passed`, `a_future_dated_reinforcement_counts_as_recent` | test | drop the `reinforcement_would_change_nothing` check | the window (24 hours) is a judgment, not measured |
| I-CLI-CALL | Every advertised tool is reachable through `call_plain` (the daemon's `/call/{tool}` route), and the command-line tools print a tool's JSON on success and exit non-zero with its message on failure. | `call_plain_knows_every_advertised_tool`, `the_cli_remembers_recalls_and_gets_through_the_daemon`, `the_cli_reports_a_failed_or_unknown_tool` | test | drop a tool from `call_plain`'s match | the route is exercised for `remember`, `recall`, `get`, `history` only |
| I-VERIFY-HISTORY | `verify-history` accepts a saved `history` result whose proofs lead to their roots and exits non-zero when any does not; it reads only its input. | `a_saved_history_verifies_offline_until_it_is_tampered_with`, `a_proof_for_another_op_is_invalid` | test | return `true` from `proof_holds` | it does not check op signatures or contact a chain |
| I-GARDEN | `garden` lists a superseded live note once and not also as a duplicate, pairs only notes of one scope, measures staleness against the note's own half-life and never lists a reused note, and caps lists but not totals. It writes nothing to the vault. | `a_superseded_live_note_is_listed_once`, `near_identical_summaries_in_one_scope_are_a_pair`, `stale_is_measured_against_the_notes_own_half_life`, `lists_are_capped_and_totals_are_not`, `garden_lists_a_replaced_note_and_a_duplicate_pair` | test | compare pairs across scopes; drop the reinforcer filter | the 0.8 overlap and the two-half-life age are judgments |
| I-BRIEF-RESERVE | Gotchas keep 30% and the index 10% of the budget left after the header; an exact-fit budget is used in full. | `more_rules_than_fit_still_leave_room_for_gotchas`, `tiers_split_the_budget_left_after_the_header`, `a_budget_that_fits_exactly_is_used_in_full` | test | `cargo mutants` over `brief.rs`: 42 of 42 caught (2026-11-18) | |
| I-STORE-FIELDS | `get(remember(input))` returns the input's body, summary, tags, and type. | `remember_then_get_round_trips` | test | drop a field from decode | proptest sibling covers arbitrary inputs |
| I-STORE-CIPHERTEXT | `remember` never `put`s plaintext. | `remember_never_hands_plaintext_to_blob_put` | test | put the raw body | get still round-trips |
| I-SEAL-AAD | `open` refuses ciphertext presented under a different object key — the AAD folds the key into the tag, turning a gateway relocating note A's bytes to note B's key into an authentication failure. | `mismatched_aad_fails_auth` (the primitive), `relocated_object_fails_to_open` (the store call sites) | test | constant-AAD a store seal/open call site — kills the relocation test; the unit test pins only the primitive's refusal and survives a call-site mutation | a same-key byte swap is caught by the op-attested content hash, not by AAD |
| I-RECALL-RELEVANCE | A matching note ranks first; a zero-overlap note is absent. | `recall_ranks_the_relevant_note_and_excludes_the_irrelevant_one` | test | drop the 0.0 lexical floor | competing-notes test is the stricter sibling |
| I-RECALL-SCOPE | A repo query does not surface another repo's distinct, both-matching note. | `recall_does_not_leak_notes_from_another_repo` | test | skip the scope filter | identical-summary scope tests cannot tell filter from rank |
| I-RECALL-K | `k` truncates pointers; `total_matched` still counts every match. | `recall_truncates_to_k_but_reports_full_total_matched` | test | set `total_matched = pointers.len()` | |
| I-RECALL-EDIT | After `edit`, recall finds the new summary and not the old one. | `edit_then_recall_surfaces_the_new_summary_not_the_old` | test | clear `record.summary` before the post-edit `index.upsert` (leave `object_key`/`cid` so `get` still works) | skipping the upsert entirely also breaks `get`, which locates the blob through the index |
| I-RECALL-BODY-NOT-INDEXED | A token that appears only in the body does not match. | `a_unique_token_only_in_the_body_is_not_recallable` | test | concatenate body into the indexed summary on `remember` | embedding the body is a no-op on the lexical build (`contributes_semantic_leg == false`) |
| I-RECALL-COMPETE | Among several in-scope matches, more query terms rank first; a zero-overlap note is absent. | `competing_relevant_notes_rank_by_how_much_of_the_query_they_match` | test | constant-score the lexical leg | write order is `two`/`all`/`one` so deleting the score sort no longer yields the expected list; 1-vs-1 stays green |
| I-RECALL-BUDGET | `token_budget` truncates `MemoryStore::recall` to a one-pointer prefix of the unbudgeted ranking and leaves `total_matched` alone. | `store_recall_honors_token_budget_and_keeps_the_best_prefix` | test | ignore `input.token_budget` | `Some(0)` is pinned only at the index (`zero_token_budget_keeps_nothing`) |
| I-RECALL-PEER | After sync, a teammate's query surfaces the matching note and not an off-topic one written to the same bucket. | `two_machines_converge_on_remember` | test | drop the relevance floor | `get(noise_id)` on B is the positive control that sync actually indexed it |
| I-MCP-LOOP | Through `call_tool`, remember stores a body `get` returns, recall ranks it over a distractor, edit changes the recalled summary, forget hides it. | `remember_get_recall_edit_forget_through_call_tool` | test | rename the `get` `#[tool]` | `logic_get` stays green (same DTO); dropping `body` from `NoteDto` also kills `get_returns_full_note_with_body` |
| I-RECALL-WINDOW | On a corpus larger than the production window, a labelled target matching extra query terms lands inside `k = 12`. | `labelled_targets_land_inside_the_production_k_window` | test | constant-score the lexical leg (fillers are newer and occupy the window) | semantic paraphrase ranking is nightly-only |
| I-MCP-DEFAULT-K | An omitted `k` on `call_tool` recall caps `returned` at 12 and leaves `total_matched` uncut. | `recall_omitted_k_caps_at_the_default_window` | test | change `DEFAULT_RECALL_K` or stop applying `unwrap_or` | store-level `k` is always explicit |
| I-MCP-REDACT-LINK | Through `call_tool`, `link` appears in `history`, `redact` hides `get`/`recall` while `history` stays and reports `redacted`. | `redact_link_history_through_call_tool` | test | rename the `redact` or `history` `#[tool]` | `logic_*` unit tests stay green |
| I-MCP-REFRESH | Through `call_tool`, B's recall auto-refreshes A's note and `refresh` reports `indexed >= 1`. | `refresh_through_call_tool_indexes_a_teammates_note` | test | rename the `refresh` `#[tool]`, or skip `refresh_before_read` in `logic_recall` | same-identity two-writer fork is a product hole |
| I-MCP-DEFAULT-REPO | Through `call_tool`, omitted/`""`/`"   "` `repo` fall back to the bound default and do not leak another repo. | `omitted_and_empty_repo_fall_back_to_the_bound_default` | test | skip the empty-string normalize or the `default_repo` `.or` | `logic_*` unit tests stay green |
| I-MCP-WRITE-GATES | Through `call_tool`, an unforced near-duplicate is refused naming the existing id; `force` writes; a stale `expected_version` conflicts. | `force_and_expected_version_through_call_tool` | test | ignore `force`, or skip the edit precondition | empty tags required for a lexical 1.0 Jaccard |
| I-MCP-STDIO | The real binary over stdio remembers a note, recalls its summary, and `get`s the body. | `the_binary_remembers_recalls_and_gets_over_stdio` | test | `println!` before the handshake, or drop the `remember` `#[tool]` | FastEmbedder boot remains untested (`semantic_embeddings = false`) |
| I-MCP-HTTP | The real binary over loopback streamable HTTP remembers a note, recalls it, and `get`s the body; a second HTTP session on the same process sees the write; missing bearer is 401; `serve` refuses a two-profile config; an unknown flag fails before the store boots. | `the_binary_remembers_recalls_and_gets_over_http`, `two_http_sessions_share_one_process_and_see_each_others_writes`, `http_mcp_rejects_a_missing_bearer_token`, `serve_refuses_a_multi_profile_config`, `serve_rejects_an_unknown_flag_before_booting` | test-all-features | drop the `/mcp` nest, skip the bearer layer, mint a store per session, skip `shared_daemon_profile`, or parse args after `boot_serve` | FastEmbedder boot remains untested (`semantic_embeddings = false`); Gemini/OpenClaw stay on stdio |
| I-MCP-BUDGET | Through `call_tool`, `token_budget` truncates `returned` and leaves `total_matched` uncut. | `token_budget_is_forwarded_through_call_tool` | test | drop `params.token_budget` in `logic_recall` | store-level `I-RECALL-BUDGET` is the magnitude pin |
| I-MCP-RECONCILE | Through `call_tool`, a clean vault returns `ok: true` and the documented evidence fields. | `reconcile_through_call_tool_reports_ok_on_a_clean_vault` | test | rename the `reconcile` `#[tool]` | the evidence vectors themselves are pinned in core |

## Snapshots

| ID | Statement | Test | Job | Mutation | Blind spot |
|---|---|---|---|---|---|
| I-SNAP-KEY | `load_latest_snapshot` skips a body whose `last_lamport` disagrees with the 20-digit key suffix. | `load_latest_skips_a_snapshot_whose_key_suffix_disagrees_with_last_lamport` | test | return the first decryptable body | a snapshot's vectors are unverified (I-SNAP-FIELDS covers its text fields) |
| I-SNAP-TEAM | `load_latest_snapshot` skips a body whose `team` is not the requested team. | `load_latest_skips_a_snapshot_whose_team_does_not_match` | test | skip the `team` check | a current-epoch member can still reseal a vector (I-SNAP-FIELDS covers the text fields) |
| I-SNAP-EMBED | A cold sync reuses snapshot-persisted embeddings written in the live embedder's vector space and does not re-embed those notes. | `cold_sync_reuses_snapshot_embeddings_without_reembed` | test | restore `#[serde(skip)]` on `IndexRecord.embedding` | a wrong-width vector is discarded and re-embedded (`upsert_discards_a_wrong_dim_hint_and_re_embeds`); an older snapshot without the field re-embeds |
| I-SNAP-SPACE | A restore keeps a snapshot's embeddings only when the snapshot records the live embedder's vector space; from another space, or with none recorded, they are discarded. | `cold_sync_re_embeds_a_checkpoint_from_another_vector_space`, `an_unstamped_checkpoint_is_re_embedded_once_then_replaced` | test | delete the `!vectors_usable` branch in `collect_live_snapshot_records` | the space is a name an author can copy: it guards against a model mismatch, not a forged vector |
| I-SNAP-VECTOR | A vector taken from a snapshot is never reused as this process's own: a full rebuild embeds it again, and a process that computed a note's vector keeps it over a snapshot's. | `a_full_rebuild_re_embeds_vectors_taken_from_a_checkpoint`, `a_warm_reader_keeps_its_own_vectors_over_a_checkpoints` | test | drop the `restored` filter in `own_vectors` | a cold restore still ranks with the snapshot's vectors until a full rebuild; the ledger is per process and not durable |
| I-SNAP-FIELDS | A checkpoint record's `summary`, `tags`, `updated` and `note_type` are indexed only when this process decoded the same revision's blob and read the same values; any other record is decoded from its blob. | `a_snapshot_record_forged_in_a_blob_only_field_is_decoded_from_the_blob`, `a_warm_process_decodes_only_the_record_a_new_checkpoint_forges`, `a_claim_that_differs_in_any_blob_only_field_is_not_attested` | test | make `DecodedLedger::attests` return `true` | the ledger is per process and not durable, so each process decodes every live note once; a forged vector is still ranked with (I-SNAP-VECTOR) |

## Deliberately not listed (see `docs/SECURITY.md`)

- Two machines, one identity: no object-store CAS; `WriterLock` is same-machine only.
- Split-view / equivocation.
- Post-recovery historical wraps (live-tip provisioner only) — needs a design pass.
- Live chain submit, live Hippius gateway, power-cut fsync.
- Coverage % or mutation-clean CI gates.
