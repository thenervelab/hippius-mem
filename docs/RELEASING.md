# Releasing hippius-mem

Operator runbook for the cargo-dist release pipeline (`dist-workspace.toml` +
`.github/workflows/release.yml`). Pushing a version tag publishes prebuilt
binaries as GitHub Releases on **this** repository
(`thenervelab/hippius-mem`). `scripts/install.sh` fetches the matching
archive from `releases/latest`, verifies the sha256, and falls back to
building the release's tag from source if no asset exists.

The dedicated `thenervelab/hippius-mem-releases` repo was a D1
private-source workaround and is not used. Do not recreate it or set
`GH_RELEASES_TOKEN`.

Artifacts per release tag `v{VERSION}`:

| Target | App | Features |
|---|---|---|
| aarch64-apple-darwin | `hippius-mem` | `embeddings,dashboard,http-mcp,console` |
| x86_64-unknown-linux-gnu | `hippius-mem` | `embeddings,dashboard,http-mcp,console` (native `ubuntu-24.04`; ONNX Runtime needs glibc 2.38+ and an AVX2 CPU) |
| aarch64-unknown-linux-gnu | `hippius-mem` | `embeddings,dashboard,http-mcp,console` (native `ubuntu-24.04-arm`) |
| x86_64-apple-darwin | `hippius-mem-lean` | `dashboard,http-mcp,console` — ort-sys ships no Intel-mac ONNX Runtime (none since 1.24; still none for 1.31.0), so this artifact omits `embeddings` (lexical-only recall; see README "Retrieval honesty") while keeping the shared HTTP daemon, CLI `call`/`recall`/`remember`, `path-notes`, and `invite`/`mint-token` |

All four artifacts are built with Cargo `[profile.dist]` (inheriting
`[profile.release]`): size optimization (`opt-level = "z"`), thin LTO, one
codegen unit, `debug = false`, symbol stripping (`strip = "symbols"`), and
integer overflow checks (`overflow-checks = true`: an overflow panics instead
of wrapping, as in every test run), with `debug!`/`trace!` logging compiled
out via `max_level_info`. Fat LTO is
not used — it would multiply CI time on the ONNX-linked targets for little gain
on an I/O-bound MCP server. Portable releases must not set
`target-cpu = "native"`. `dist-lean/build.sh` uses `--profile dist` so the
Intel-mac artifact matches the other three.

## 1. Ready-to-fire checklist

1. Create a PAT scoped to push access on `thenervelab/homebrew-tap`
   (classic `repo` scope, or fine-grained with Contents: Read and write
   limited to that one repo); store as `HOMEBREW_TAP_TOKEN` in
   `thenervelab/hippius-mem`. The `publish-homebrew-formula` job that
   `publish-jobs = ["homebrew"]` adds to `release.yml` checks out and
   pushes to the tap with this token. Without it, the homebrew job fails
   even after `host` has already published the GitHub Release. GitHub
   Releases themselves use `GITHUB_TOKEN` (`contents: write` on this
   repo) — no extra PAT. Any workflow run in this repository can read a
   repository secret, so keep the token fine-grained, limited to the tap,
   and with an expiry (section 5, "Repository settings").
2. Preflight the tap token BEFORE tagging — a bad token otherwise
   surfaces only after the ~30-minute build matrix and `host` have
   already run:

   ```sh
   GH_TOKEN=$HOMEBREW_TAP_TOKEN gh api repos/thenervelab/homebrew-tap --jq .permissions.push
   ```

   Must print `true`. (The tap is public, so a token that can only read it also gets an
   answer.) Up to 0.14.0 no `hippius-mem` formula has reached the tap: the job fails without
   this token, after the GitHub Release is already published.
3. The `release-signing` environment holds the signing key (section 5).
   Without it the `custom-sign-release` job fails and nothing is
   published. Its protection rules (two reviewers, "Prevent self-review")
   and the `v*` tag ruleset (section 5, "Repository settings") must be in
   place before the first tag, and the fork dry run (section 5) must have
   passed since the last change to `sign-release.yml` or the dist config.
4. Version-lockstep: `hippius-mem/Cargo.toml`,
   `hippius-mem-core/Cargo.toml`, and `dist-lean/dist.toml` must share
   the same version. Confirm the `version-lockstep` workflow passed on
   `main` BEFORE tagging. The signing job checks it again, and nothing is
   published if they differ.
5. Tag the merged commit `v{VERSION}` and push the tag.
6. Verify on a clean machine with no Rust toolchain:
   `sh scripts/install.sh` takes the binary path (sha256-verified
   prebuilt, not a source build).
7. Once a formula has been published, verify `brew install thenervelab/tap/hippius-mem && hippius-mem
   doctor --offline` on a clean machine.
8. After 6 and 7 pass, the README Install section can lead with
   Homebrew (`brew install thenervelab/tap/hippius-mem`), then
   `install.sh`, then source. Until then it correctly describes
   `install.sh` (prebuilt from this repo's GitHub Releases, source
   fallback).

## 2. Cutting a release

1. Bump **all three** version fields together, on a PR:
   - `hippius-mem/Cargo.toml`
   - `hippius-mem-core/Cargo.toml`
   - `dist-lean/dist.toml`

   Also update the `hippius-mem-core` dependency version in
   `hippius-mem/Cargo.toml`, and commit the updated `Cargo.lock` (release
   builds use `--locked`). `version-lockstep` checks neither.

   Add a `CHANGELOG.md` section for the version in the same PR.

   Put anything a user must do after upgrading under a heading spelled exactly
   `### Upgrading` in that section: `hippius-mem self-update` prints the body of
   that heading from the GitHub Release notes when it finishes, and nothing
   else. (`Upgrade notes`, used up to 0.9.0, is not recognised.) The release
   notes are not signed, so it prints at most 40 lines of them, indented,
   under a line saying they are not covered by the signature, with control
   characters removed: keep the section short and plain.

   For a release candidate use the prerelease form in all three (e.g.
   `0.2.0-rc.1`) — dist leaves out an app whose version does not match the
   tag, and signing then refuses the release, so tag `v0.2.0-rc.1` requires manifests at
   `0.2.0-rc.1`. dist marks prerelease-suffixed tags as GitHub
   prereleases and does not push them to Homebrew unless
   `publish-prereleases = true`.
2. Confirm the `version-lockstep` workflow passed on `main` after the merge
   and **before tagging**.
3. Run the tap-token preflight from section 1.
4. Tag the merged commit and push the tag. The tag must be `v` followed by
   the version, on a commit that is on `main`: any other tag that contains a
   version still starts the `Release` workflow, and its signing job then
   fails on purpose so that nothing is published. A second maintainer
   approves the `release-signing` deployment after checking the commit is
   on `main` (section 5).

   ```sh
   git tag v0.1.0 && git push origin v0.1.0
   ```

5. The `Release` workflow builds the four artifacts and publishes the
   GitHub Release on `thenervelab/hippius-mem`. `source-tarball = false`
   keeps dist from uploading a second source tarball — GitHub already
   attaches one from the tag. Never remove it.

6. Before you announce it, check that the release has four `.tar.xz` archives,
   `checksums.txt` and `checksums.txt.sig`. 0.14.0 was first published empty: its changelog
   had the word "Bearer" followed by another word, GitHub masks that as a secret, and the
   build and signing jobs were skipped. Do not write that in a changelog section.

## 3. What a user gets

- **GitHub Release** at
  `https://github.com/thenervelab/hippius-mem/releases/tag/v{VERSION}`
  with per-target `.tar.xz` archives and `.sha256` files, plus
  `checksums.txt` and `checksums.txt.sig`, the signed list of every
  archive's SHA-256 (section 5).
- **`scripts/install.sh`** resolves the tag `releases/latest` redirects to,
  once, and downloads every file from that tag:
  `https://github.com/thenervelab/hippius-mem/releases/download/v{VERSION}/{app}-{triple}.tar.xz`
  (Intel mac: `hippius-mem-lean-x86_64-apple-darwin.tar.xz`). It checks it
  against its `.sha256`, and stops with an error on a mismatch or a missing
  `.sha256`, or on a release
  with no `checksums.txt.sig` or whose `checksums.txt` does not list the archive. It
  does not verify the signature (section 5).
- **Homebrew:** not available yet. The tap has no `hippius-mem` formula (section 1, step 2).
  Once it does: `brew install thenervelab/tap/hippius-mem`.
- cargo-dist also uploads `hippius-mem-installer.sh` and `hippius-mem-lean-installer.sh`
  (binary-only curl installers into `~/.local/bin`; `CARGO_HOME` up to 0.14.0). Prefer `scripts/install.sh`: it wires
  config, MCP, and `doctor`. Use `--from-source` to skip the prebuilt. The release
  also carries the two Homebrew formula files and `sha256.sum`.

## 4. Upgrading cargo-dist

1. Bump `cargo-dist-version` in `dist-workspace.toml`, install that dist
   locally, run `dist init --yes` (or `dist generate`), and review the
   `release.yml` diff.
2. Re-audit the regenerated template — the zizmor ignores in
   `.github/zizmor.yml` are category-wide for `release.yml`, so a new
   injection sink would be silently covered:

   ```sh
   zizmor --no-config .github/workflows/release.yml
   ```

   Baseline for the 0.32.0 template: **1 excessive-permissions +
   8 template-injection** findings. Anything beyond that is new — review
   it, don't assume it's covered.
3. Re-verify the `[dist.github-action-commits]` pin table: the new
   template may use different actions or major versions; re-resolve each
   tag to a full commit SHA and update the `# vX.Y.Z` comments.
4. `dist plan` must still show all four targets across the two apps;
   `actionlint` and `zizmor` must be clean (the `shellcheck` job in `rust.yml`
   runs both).
5. `[dist.github-custom-runners]` sets `global = "ubuntu-24.04"` for the jobs
   that build no target (`plan`, `build-global-artifacts`, `host`,
   `publish-homebrew-formula`, `announce`); dist 0.32's default,
   `ubuntu-22.04`, is retired on 2027-04-17. That key was added, and
   `release.yml`'s five `runs-on` lines changed to match, without running
   dist (no dist binary was available to the change). The `plan` job of the `Release`
   workflow, which runs on every pull request, compares `release.yml` with what dist would
   generate, and it passes with the key. If it ever fails there, dist ignores `global`:
   upgrade cargo-dist (and say so in the changelog), or accept the hand edit with
   `allow-dirty = ["ci"]` and re-apply it after every regeneration.

   Invoke zizmor with `--config .github/zizmor.yml` explicitly — bare
   `zizmor .github/workflows/release.yml` relies on local auto-discovery,
   which has been observed to not reliably apply this file's combined
   ignore rules (confirmed reproducible on zizmor 1.29.0, 2026-08-08).

## 5. Release signing

Every release carries `checksums.txt` (the SHA-256 of each archive, in
`sha256sum` format) and `checksums.txt.sig`, an **ML-DSA-87** signature
(NIST FIPS 204, post-quantum) over that file under the context string
`hippius-mem release checksums v1`. The `.sha256` file next to each archive
comes from the same place as the archive, so it shows a download is intact,
not who published it. The signature does.

The `custom-sign-release` job (`.github/workflows/sign-release.yml`, wired
in through `global-artifacts-jobs` in `dist-workspace.toml`) runs after the
platform builds, in two jobs:

1. `preflight` (no secret, no environment) fails unless the ref is a
   `v<version>` tag whose commit is on `main`, checks that all three
   versions are the tag's (`scripts/release/check-version-lockstep.sh`;
   dist would only leave the odd one out), and reads the archive names
   from the dist plan that `release.yml` passes in
   (`scripts/release/plan-archives.sh`: every artifact of kind
   `executable-zip`).
2. `sign` (environment `release-signing`, which holds the key) downloads
   each build artifact into its own directory (no `merge-multiple`) and runs
   `scripts/release/sign-checksums.sh`. It checks that the archive names are
   exactly the plan's (an extra or a missing archive fails the run), that
   each archive is in exactly one build artifact and that artifact's name
   lists the archive's target, and that each archive matches the `.sha256`
   its build job wrote. It then hashes the archives into `checksums.txt`,
   signs it, and checks the signature against the keys pinned in
   `hippius-mem-core/release-keys/`.

If either fails, `host` does not run and nothing is published.

**Nothing built by the release is unpacked or run, in any job of the release
or signing workflows.** A binary built from a compromised dependency could
read the key from its environment or its parent's, or, run anywhere in the
run, rewrite the list to be signed or upload artifacts with the runner's
token. So `sign` only reads the archives' bytes, and there is no check that
the binary reports the tag's version: `preflight` already refuses a tag
whose version differs from the packages'.
`scripts/tests/sign_checksums_test.sh` fails if `sign-checksums.sh`,
`plan-archives.sh` or `check-version-lockstep.sh` unpacks or runs anything, if a step of `sign-release.yml`
or `release.yml` unpacks an archive or runs a release binary, or if a job
other than `sign` uses an environment or a secret; a case with tripwire
`tar`/`xz` and self-recording archives checks the same thing by running the
script. Keep it that way when changing either workflow.

The `.sha256` check catches a mix-up between builds. The other checks narrow,
but do not close, what a hostile job in the same run can do. Build-time code
from a compromised dependency runs inside a build job, which can upload
artifacts. The plan check limits which names can be signed, and the
per-artifact checks stop it from replacing another platform's archive by
uploading the same name. But an archive and its `.sha256` travel in the same
artifact, and a job that deletes and re-uploads another job's artifact can
still change that archive's bytes. So a signed release can carry such code
for any platform: the signature says the release run produced the bytes,
not which build job did.

On a push, a refused ref fails the workflow instead of skipping it:
`release.yml` starts for any tag that contains a version (`0.13.0`,
`foo/1.2.3`), and cargo-dist's template lets `host` publish when the signing
job is *skipped*. Only a pull-request run skips signing, and nothing is
published from one.

**What `preflight` does not do.** GitHub runs `release.yml` and
`sign-release.yml` from the commit the tag points to. Someone who can push a
`v*` tag can tag a commit, on any branch, whose workflows skip `preflight`,
publish without signing, or run anything they like in the `sign` job. So
`preflight` stops mistakes (a tag without the `v`, a tag on an unmerged
branch), not a person who can push tags. The controls against that person
are GitHub settings, below: the `v*` tag ruleset decides who can push a
release tag, and the reviewers on `release-signing` decide whether a run gets
the key.

### What an unsigned or hostile release can reach

A release published without a valid signature (by mistake, or by someone who
pushed a tag with edited workflows) reaches users as follows:

- **`hippius-mem self-update`** refuses it: it verifies `checksums.txt.sig`
  under the key compiled into the running binary.
- **`scripts/install.sh`** refuses a release that has no
  `checksums.txt.sig`, or whose `checksums.txt` does not list the archive,
  and stops with an error: nothing is installed or built until the release is
  fixed or the user passes `--from-source`. It cannot check the signature itself (no system tool
  on macOS or a stock Linux has ML-DSA), so a hostile release that uploads a
  forged `.sig` is installed. Only the latest release is ever fetched, so
  older unsigned releases (before 0.12.0) are not affected.
- **Homebrew** installs whatever formula is in `thenervelab/homebrew-tap`.
  The formula pins each archive's SHA-256, written by the same release run;
  there is no signature check. A run that can read `HOMEBREW_TAP_TOKEN` can
  push any formula.
- cargo-dist's own `hippius-mem-installer.sh` checks no signature.

So until a first install is verified by hand (below), the tag ruleset, the
environment reviewers and the tap token's scope are what protect new
installs.

### Repository settings (done by hand, not in this repository)

Apply these in GitHub before the next release, and re-check them whenever
the maintainer set changes:

1. **Tag ruleset** (Settings, Rules, Rulesets, new tag ruleset): target
   `v*`; restrict creations, updates and deletions so that only the release
   maintainers can create a `v*` tag (bypass list: that team only); block
   force pushes. Without it anyone with write access can push a release tag,
   and with it the tag's workflows.
2. **Environment `release-signing`** (Settings, Environments):
   - Deployment branches and tags: selected tags only, pattern `v*`.
   - Required reviewers: **at least two** maintainers.
   - Tick **"Prevent self-review"**: the person who pushed the tag cannot
     approve their own run. With one listed reviewer who also pushes the
     tags, every release would wait for an approval nobody can give, so two
     reviewers are mandatory, not optional. GitHub needs only one approval,
     from a listed reviewer other than the pusher.
   - Secrets: `RELEASE_MLDSA_KEY` and `RELEASE_MLDSA_PASSWORD` only here,
     never as repository secrets.
3. **Before approving a signing run**, the reviewer confirms that the run's
   commit (shown on the approval page) is on `main`, for example
   `git fetch origin && git merge-base --is-ancestor <sha> origin/main && echo on main`,
   and that the tag is the version being released. `preflight` passing is
   not evidence: on a hostile tag it runs the tag pusher's own copy of the
   workflow.
4. **Branch ruleset on `main`** (exists as `main protection`): pull requests
   with review required, so "on `main`" means "reviewed".
5. **`HOMEBREW_TAP_TOKEN`** is a repository secret, which any workflow run in
   this repository can read, including a run from a tag whose workflows were
   edited. It cannot move to an environment secret on its own: the
   `publish-homebrew-formula` job is generated by cargo-dist 0.32.0, which
   gives it no `environment:`, and a hand edit is undone by the next
   `dist generate` (and fails the `plan` freshness check). Until the
   Homebrew publish is replaced by a custom publish job (`publish-jobs =
   ["./publish-homebrew"]`, a workflow that declares `environment:
   release-signing` and reads the token there, which needs `dist generate`
   to rewire `release.yml`), keep the risk small and record it as accepted:
   make the token fine-grained, limited to `thenervelab/homebrew-tap` with
   Contents read and write only, with an expiry, and rotate it when a
   maintainer leaves.

### Dry run on a fork

Run this before a tag when `sign-release.yml` or the dist config changed. The plan and
archive checks have run for 0.14.0; the version check in `preflight` and the
`~/.local/bin` install path are new after it. Both fail safe: if signing fails, nothing is
published. Use a fork with Actions enabled and a
`release-signing` environment holding a **throwaway** key (never the real
one) that is not pinned in `hippius-mem-core/release-keys/`:

```sh
O="$(brew --prefix openssl@3)/bin/openssl"
"$O" genpkey -algorithm ML-DSA-87 -aes256 -pass pass:throwaway -out throwaway.key
# RELEASE_MLDSA_KEY = contents of throwaway.key, RELEASE_MLDSA_PASSWORD = throwaway
```

Set the three versions to `0.0.0-test.1` (dist's `plan` refuses a tag whose
version differs from the manifests) and push these tags:

- On a side branch not merged to the fork's `main`, `0.0.0-test.1` (no `v`):
  after the builds, `preflight` must fail with "is not a v<version> tag",
  and `host` must be skipped (no release appears).
- On the same commit, `v0.0.0-test.1`: `preflight` must fail with "is not on
  main", and `host` must be skipped.
- Merge the bump to the fork's `main`, delete the earlier tags, and tag the
  merge commit `v0.0.0-test.1`. `preflight` must pass and its log must list
  all four archives (including `hippius-mem-lean-x86_64-apple-darwin.tar.xz`).
  After approval, `sign` must get past the plan and `.sha256` checks (no
  "not the ones the plan lists", no "does not match") and fail only at "does
  not verify under any key", and `host` must be skipped.

Delete the tags and the fork's environment afterwards.

### The key

- Made and used with OpenSSL 3.5 or later (macOS: `brew install openssl@3`;
  the system `openssl` is LibreSSL and has no ML-DSA).
- The private key is kept offline by the release owner, encrypted with a
  password, and in the `release-signing` environment of this repository as
  `RELEASE_MLDSA_KEY` (the PEM file's contents) and `RELEASE_MLDSA_PASSWORD`.
  Never store it as a repository secret: `release.yml` passes repository
  secrets to every custom job with `secrets: inherit`.
- The environment's deployment rule admits tags matching `v*` only.
- The public key is pinned as DER in `hippius-mem-core/release-keys/` and
  listed in `RELEASE_KEYS` in `hippius-mem-core/src/release_sig.rs`. A test
  fails while no key is pinned.
- The owner's backup is in the macOS login Keychain: the password under
  `hippius-mem release signing key password` and the encrypted key under
  `hippius-mem release signing key (encrypted PEM)`, both for account
  `hippius-mem-release-1`.

| Key | Since | SHA-256 of the DER public key |
|---|---|---|
| `hippius-mem-release-1.pub.der` | 2026-12-08 | `666074b6f6db13e45e52495a0e3d5bf19687b1705494f4c9c18058d177de1b80` |

### Verifying a download by hand

With OpenSSL 3.5+ and the release's files in one directory:

```sh
O="$(brew --prefix openssl@3)/bin/openssl"   # or: O=openssl on OpenSSL 3.5+
"$O" pkeyutl -verify -rawin -pubin -keyform DER \
  -inkey hippius-mem-core/release-keys/hippius-mem-release-1.pub.der \
  -in checksums.txt -sigfile checksums.txt.sig \
  -pkeyopt "context-string:hippius-mem release checksums v1"
shasum -a 256 --ignore-missing -c checksums.txt
```

The first command must print `Signature Verified Successfully`, and the
second `OK` for the archive you downloaded.

### Rotating the key

1. Make a new key, pin its public half next to the old one, and add it to
   `RELEASE_KEYS`. Release that build: it accepts both keys.
2. Replace the environment secrets with the new key.
3. Once the releases that trust only the old key are no longer in use,
   remove the old key from `RELEASE_KEYS` and `release-keys/`.

If the key is lost, step 1 is impossible from a build that trusts only the
lost key, and every installation has to be moved to a new key by hand.

