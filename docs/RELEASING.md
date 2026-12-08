# Releasing hippius-mem

Operator runbook for the cargo-dist release pipeline (`dist-workspace.toml` +
`.github/workflows/release.yml`). Pushing a version tag publishes prebuilt
binaries as GitHub Releases on **this** repository
(`thenervelab/hippius-mem`). `scripts/install.sh` fetches the matching
archive from `releases/latest`, verifies the sha256, and falls back to a
source build if no asset exists.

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
codegen unit, `debug = false`, and symbol stripping (`strip = "symbols"`), with
`debug!`/`trace!` logging compiled out via `max_level_info`. Fat LTO is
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
   repo) — no extra PAT.
2. Preflight the tap token BEFORE tagging — a bad token otherwise
   surfaces only after the ~30-minute build matrix and `host` have
   already run:

   ```sh
   GH_TOKEN=$HOMEBREW_TAP_TOKEN gh api repos/thenervelab/homebrew-tap
   ```

   Must return the repo (not 404/401).
3. The `release-signing` environment holds the signing key (section 5).
   Without it the `custom-sign-release` job fails and nothing is
   published.
4. Version-lockstep: `hippius-mem/Cargo.toml`,
   `hippius-mem-core/Cargo.toml`, and `dist-lean/dist.toml` must share
   the same version. Confirm the `version-lockstep` workflow passed on
   the bump PR BEFORE tagging. (It only runs on PRs — a direct push to
   main bypasses it.)
5. Tag the merged commit `v{VERSION}` and push the tag.
6. Verify on a clean machine with no Rust toolchain:
   `sh scripts/install.sh` takes the binary path (sha256-verified
   prebuilt, not a source build).
7. Verify `brew install thenervelab/tap/hippius-mem && hippius-mem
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
   else. (`Upgrade notes`, used up to 0.9.0, is not recognised.)

   For a release candidate use the prerelease form in all three (e.g.
   `0.2.0-rc.1`) — dist's `plan` job fails if the tag's version does not
   match the manifests, so tag `v0.2.0-rc.1` requires manifests at
   `0.2.0-rc.1`. dist marks prerelease-suffixed tags as GitHub
   prereleases and does not push them to Homebrew unless
   `publish-prereleases = true`.
2. Confirm the `version-lockstep` workflow passed on that bump PR
   **before tagging**.
3. Run the tap-token preflight from section 1.
4. Tag the merged commit and push the tag:

   ```sh
   git tag v0.1.0 && git push origin v0.1.0
   ```

5. The `Release` workflow builds the four artifacts and publishes the
   GitHub Release on `thenervelab/hippius-mem`. `source-tarball = false`
   keeps dist from uploading a second source tarball — GitHub already
   attaches one from the tag. Never remove it.

## 3. What a user gets

- **GitHub Release** at
  `https://github.com/thenervelab/hippius-mem/releases/tag/v{VERSION}`
  with per-target `.tar.xz` archives and `.sha256` files, plus
  `checksums.txt` and `checksums.txt.sig`, the signed list of every
  archive's SHA-256 (section 5).
- **`scripts/install.sh`** downloads
  `https://github.com/thenervelab/hippius-mem/releases/latest/download/{app}-{triple}.tar.xz`
  (Intel mac: `hippius-mem-lean-x86_64-apple-darwin.tar.xz`).
- **Homebrew** formula on `thenervelab/homebrew-tap`:
  `brew install thenervelab/tap/hippius-mem`.
- cargo-dist also uploads `hippius-mem-installer.sh` (binary-only curl
  installer into `CARGO_HOME`). Prefer `scripts/install.sh`: it wires
  config, MCP, and `doctor`. Use `--from-source` to skip the prebuilt.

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
   `actionlint` and `zizmor` must be clean.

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
in through `global-artifacts-jobs` in `dist-workspace.toml`) runs
`scripts/release/sign-checksums.sh` after the platform builds. It checks the
new signature against the keys pinned in `hippius-mem-core/release-keys/`
before anything is published, and `host` does not run if it fails. The
one gap is cargo-dist's template: `host` also runs when the signing job is
*skipped*, which happens only when a job it needs was skipped. Such a
release has no `checksums.txt.sig`; check for it on the release page, and
clients refuse an unsigned release.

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

