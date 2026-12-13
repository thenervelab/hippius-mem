//! api.hippius.com sub-token minting: turn one BIP-39 mnemonic into an S3
//! sub-token (`access_key_id` + `secret`) scoped to a team bucket.
//!
//! # Why this exists
//!
//! Every dev needs an S3 sub-token to read/write the team's memory blobs. Those
//! are minted from the Hippius backend (`api.hippius.com`; the `hippius-console`
//! repo is its web frontend) via a three-step challenge/response signed with
//! both of the account's keys:
//!
//! 1. `POST /api/auth/mnemonic/` `{address, substrate_address}` → `{challenge,
//!    message}`.
//! 2. EIP-191 personal-sign the returned `message` with the account's **ETH**
//!    key, sr25519-sign the same `message` with its **Substrate** key (the
//!    proof that the caller holds the key behind `substrate_address`), then
//!    `POST /api/auth/verify/` → a session bearer `token`.
//! 3. `POST /api/objectstore/sub-tokens/` (auth `Token <bearer>`) → the
//!    `{accessKeyId, secret}` pair.
//!
//! The wire shapes below mirror `hippius-console`'s `auth-service.ts`,
//! `WalletAuthContext.tsx`, `useApiTokens.ts`, and `config.ts` exactly (verified
//! by cross-repo inspection, 2026-06). The HTTP/crypto machinery is gated behind
//! the `console` cargo feature so the default build never pulls reqwest/alloy;
//! only the plain serde wire types and [`S3Creds`] compile unconditionally so the
//! wire contract is pinned by CI tests even without the feature.
//!
//! # Secret handling
//!
//! The S3 `secret` is the one piece of returned material that grants write
//! access. It lives only inside [`S3Creds`] (whose [`Debug`] redacts it and
//! whose [`Drop`] zeroizes it) and is never interpolated into a log line, a
//! `tracing` event, or a `MemError` string — see `ConsoleClient::mint_sub_token`
//! and its `post_json` helper.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// The default Hippius backend the sub-token API lives behind.
///
/// Mirrors `hippius-console`'s `API_CONFIG.baseUrl` default (`config.ts`).
pub const DEFAULT_CONSOLE_BASE_URL: &str = "https://api.hippius.com";

/// SS58 network prefix for Hippius / generic Substrate identities (prefix 42),
/// matching the `@polkadot/keyring` default the console signs in with.
#[cfg(feature = "console")]
const HIPPIUS_SS58_PREFIX: crate::domain::NetworkPrefix = crate::domain::NetworkPrefix::HIPPIUS;

/// Challenge endpoint (`API_CONFIG.auth.mnemonic`).
#[cfg(feature = "console")]
const AUTH_MNEMONIC_PATH: &str = "/api/auth/mnemonic/";
/// Verify endpoint (`API_CONFIG.auth.verify`).
#[cfg(feature = "console")]
const AUTH_VERIFY_PATH: &str = "/api/auth/verify/";
/// Sub-token mint endpoint (`useApiTokens.ts` create mutation).
#[cfg(feature = "console")]
const SUB_TOKENS_PATH: &str = "/api/objectstore/sub-tokens/";
/// `scope_type` wire value for a sub-token scoped to exactly one bucket.
///
/// `resolveScopeType` in `useApiTokens.ts` maps a one-bucket list to
/// `single_bucket`; we always scope to a single team bucket.
#[cfg(feature = "console")]
const SINGLE_BUCKET_SCOPE: &str = "single_bucket";

/// Max characters of a non-2xx upstream error body echoed into a `MemError`.
///
/// The body comes from an EXTERNAL service, so "it never carries a secret" is an
/// assumption, not a guarantee — and it is otherwise unbounded. Capping to a
/// short prefix bounds the blast radius of a surprising, huge, or accidentally
/// secret-bearing error body reaching a log line while keeping enough to diagnose.
#[cfg(feature = "console")]
const ERROR_BODY_CAP_CHARS: usize = 512;

/// Most bytes read from any console response body, success or error.
///
/// Every answer this client expects (a challenge, a session token, one
/// sub-token) is well under a kilobyte, so 64 KiB leaves room for the extra
/// fields the backend adds while keeping a hostile or broken endpoint from
/// making this process buffer an unbounded body.
#[cfg(feature = "console")]
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Total time one console request may take, connect to last body byte.
#[cfg(feature = "console")]
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Time allowed to establish the TCP and TLS connection.
#[cfg(feature = "console")]
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Longest challenge `message` this client signs, in bytes.
///
/// The console's sign-in text is one or two short sentences around the
/// challenge; anything far longer is not the message this flow expects.
#[cfg(feature = "console")]
const MAX_CHALLENGE_MESSAGE_BYTES: usize = 1024;

/// Body of `POST /api/auth/mnemonic/`.
///
/// `substrate_address` is the SS58 form; `address` is the EIP-55 ETH form. Field
/// names match `auth-service.ts`'s `requestChallenge` request body exactly.
///
/// This and the sibling wire types are public — they are the documented
/// api.hippius.com contract, and being public keeps them alive (no dead-code
/// warning) when the `console` feature, the only in-crate consumer, is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MnemonicChallengeReq {
    /// EIP-55 checksummed ETH address.
    pub address: String,
    /// SS58 substrate address.
    pub substrate_address: String,
}

/// Response of `POST /api/auth/mnemonic/`.
///
/// `message` is the human-readable text that gets signed, with EIP-191 and with
/// sr25519 (the console signs `message`, not the bare `challenge`);
/// `challenge` is echoed back in the verify step. Matches `ChallengeResponse` in
/// `auth-service.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeResp {
    /// Opaque challenge token, echoed back when verifying.
    pub challenge: String,
    /// The exact text the client signs, with EIP-191 (ETH key) and sr25519
    /// (Substrate key).
    pub message: String,
}

/// The `session_data` sub-object the console sends inside the verify body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionData {
    /// The challenge being answered.
    pub challenge: String,
    /// The ETH address that requested the challenge.
    pub address: String,
}

/// Body of `POST /api/auth/verify/`.
///
/// Mirrors `auth-service.ts`'s `verifySignature` request: the two `0x`-prefixed
/// signatures, the two addresses, the echoed challenge, an optional referral
/// code (always `null` here), and the duplicated `session_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReq {
    /// `0x`-prefixed 65-byte EIP-191 signature over [`ChallengeResp::message`].
    pub signature: String,
    /// `0x`-prefixed 64-byte sr25519 signature over the raw UTF-8 bytes of
    /// [`ChallengeResp::message`], under the `substrate` signing context, by the
    /// key behind [`VerifyReq::substrate_address`]. Once the backend requires it,
    /// a login without it from an account that has never proven that key gets
    /// `401 substrate_signature_required`.
    pub substrate_signature: String,
    /// EIP-55 checksummed ETH address.
    pub address: String,
    /// SS58 substrate address.
    pub substrate_address: String,
    /// The challenge being answered.
    pub challenge: String,
    /// Referral code — `None` (serialized as JSON `null`) for sub-token minting.
    pub referral_code: Option<String>,
    /// Duplicated challenge/address the console includes as `session_data`.
    pub session_data: SessionData,
}

/// Response of `POST /api/auth/verify/`.
///
/// Only `token` (the session bearer) is consumed; the real response also carries
/// `user_id`, `username`, `substrate_address`, and `is_new`, which serde ignores
/// as unknown fields. Kept minimal so there are no dead fields to lint. [`Debug`]
/// redacts the bearer token by hand so it cannot reach a log line, and [`Drop`]
/// zeroizes its heap buffer.
#[derive(Clone, Deserialize)]
pub struct VerifyResp {
    /// Session bearer token used to authorize the sub-token mint.
    pub token: String,
}

impl Drop for VerifyResp {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl core::fmt::Debug for VerifyResp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The bearer token authorizes minting; keep it out of logs/panics.
        f.debug_struct("VerifyResp")
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Body of `POST /api/objectstore/sub-tokens/`.
///
/// Mirrors the create payload in `useApiTokens.ts`. `not_before` is always
/// `None`: a `null`/absent `not_before` means "active immediately" (evidence the
/// backend tolerates it: the `hippius-s3` smoke client,
/// `tests/smoke/hippius_api_client.py`, omits it and succeeds). `expires_at`
/// and `allowed_prefixes` come from the caller's [`SubTokenLimits`]: `null` and
/// `[]` mean "never expires" and "no prefix restriction". Whether the backend
/// and gateway enforce a non-empty value, and the exact value format they
/// expect, is not shown by anything this client has seen; see
/// [`SubTokenLimits`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubTokenReq {
    /// Human-facing label for the sub-token.
    pub name: String,
    /// `single_bucket` — scopes the sub-token to a single team bucket.
    pub scope_type: String,
    /// The buckets the sub-token may touch (exactly one, the team bucket).
    pub bucket_names: Vec<String>,
    /// Granted actions, e.g. `["read", "write"]`.
    pub actions: Vec<String>,
    /// Object-key prefixes the sub-token is restricted to (empty = no restriction).
    pub allowed_prefixes: Vec<String>,
    /// Source-IP allowlist (empty = any).
    pub ip_allowlist: Vec<String>,
    /// Activation time; `None` (JSON `null`) means active immediately.
    pub not_before: Option<String>,
    /// Expiry time; `None` (JSON `null`) means never expires.
    pub expires_at: Option<String>,
}

/// Optional limits on a minted sub-token, sent as the create payload's
/// `allowed_prefixes` and `expires_at`.
///
/// The default is the unrestricted token this client always minted before:
/// no prefix and no expiry. The field names are the console's own (see
/// [`SubTokenReq`]); the value formats are this client's best reading and are
/// not confirmed against the backend: `allowed_prefixes` holds plain object-key
/// prefixes (`"{team}/"`), and `expires_at` an RFC 3339 UTC timestamp
/// (`2026-12-25T00:00:00Z`). A backend that rejects either answers with a
/// non-2xx status, which [`ConsoleClient`] surfaces as an error; one that
/// accepts and ignores them mints an unrestricted token, which nothing on
/// this side can detect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubTokenLimits {
    /// Object-key prefixes the token is restricted to; empty means none.
    pub allowed_prefixes: Vec<String>,
    /// RFC 3339 UTC expiry; `None` means the token never expires.
    pub expires_at: Option<String>,
}

/// Response of `POST /api/objectstore/sub-tokens/`.
///
/// The create endpoint returns `camelCase` (`accessKeyId`); the list endpoint
/// returns `snake_case` (`access_key_id`). The `alias` accepts both, matching the
/// smoke client's `body.get("accessKeyId") or body["access_key_id"]` fallback.
/// [`Debug`] redacts the secret by hand so it cannot reach a log line, and
/// [`Drop`] zeroizes its heap buffer.
#[derive(Clone, Deserialize)]
pub struct SubTokenResp {
    /// The sub-token's access key id.
    #[serde(rename = "accessKeyId", alias = "access_key_id")]
    pub access_key_id: String,
    /// The sub-token's secret — write-granting material, never logged.
    pub secret: String,
}

impl Drop for SubTokenResp {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl core::fmt::Debug for SubTokenResp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Mirror `S3Creds`: the secret never reaches a log or panic message.
        f.debug_struct("SubTokenResp")
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// A minted S3 sub-token: the `access_key_id` plus its `secret`.
///
/// The `secret` grants write access to the team bucket. [`Debug`] is implemented
/// by hand to redact it so it cannot reach a log line or panic message, and
/// [`Drop`] zeroizes its heap buffer; callers that must persist it should write
/// it to a `0600` file, never stdout.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Creds {
    /// Public sub-token id, safe to display.
    pub access_key_id: String,
    /// Secret half of the sub-token. Redacted in [`Debug`]; never log it.
    pub secret: String,
}

impl Drop for S3Creds {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl core::fmt::Debug for S3Creds {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Hand-written so the secret never reaches a log or panic message;
        // deriving Debug would print it in full.
        f.debug_struct("S3Creds")
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[cfg(feature = "console")]
use alloy_signer::Signer;
#[cfg(feature = "console")]
use alloy_signer_local::{MnemonicBuilder, PrivateKeySigner, coins_bip39::English};

#[cfg(feature = "console")]
use crate::error::MemError;
#[cfg(feature = "console")]
use crate::identity::derive_identity;

/// Derive the ETH signer (and, via it, the EIP-55 address) for a mnemonic.
///
/// Uses the standard Ethereum BIP-44 path `m/44'/60'/0'/0/0` (account index 0)
/// — the same default as viem's `mnemonicToAccount`, which the console signs in
/// with, so the derived address matches the console's.
///
/// # Errors
///
/// Returns [`MemError::Identity`] if the mnemonic is not a valid BIP-39 phrase
/// or the key cannot be derived. The mnemonic is never included in the error.
#[cfg(feature = "console")]
pub fn eth_signer_from_mnemonic(mnemonic: &str) -> Result<PrivateKeySigner, MemError> {
    MnemonicBuilder::<English>::default()
        .phrase(mnemonic)
        .index(0)
        .map_err(|_| MemError::Identity("invalid mnemonic for ETH key derivation"))?
        .build()
        .map_err(|_| MemError::Identity("could not derive ETH key from mnemonic"))
}

/// A client for the api.hippius.com sub-token minting flow.
///
/// Holds the backend base URL and a reusable async [`reqwest::Client`]. Cheap to
/// clone (the inner client is reference-counted); all methods take `&self`.
#[cfg(feature = "console")]
#[derive(Debug, Clone)]
pub struct ConsoleClient {
    /// Backend base URL, with any trailing `/` trimmed so path joins are clean.
    base_url: String,
    /// Shared async HTTP client (connection pool is reference-counted inside).
    http: reqwest::Client,
}

#[cfg(feature = "console")]
impl ConsoleClient {
    /// Build a client targeting `base_url` (e.g. [`DEFAULT_CONSOLE_BASE_URL`]).
    ///
    /// A trailing `/` on `base_url` is trimmed so it joins cleanly with the
    /// leading-slash endpoint paths. Only `https` is accepted, except plain
    /// `http` to a loopback host (local mocks). Requests time out, never
    /// follow a redirect, and read at most 64 KiB of a body.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Storage`] if `base_url` is neither `https` nor
    /// loopback `http`, or the HTTPS client cannot be built. On Linux the
    /// client loads the system root certificates here, so this fails when none
    /// are installed (and `SSL_CERT_FILE` / `SSL_CERT_DIR` point at none).
    pub fn new(base_url: impl Into<String>) -> Result<Self, MemError> {
        Self::build(&base_url.into(), REQUEST_TIMEOUT)
    }

    /// [`Self::new`] with an explicit total request timeout.
    fn build(base_url: &str, timeout: std::time::Duration) -> Result<Self, MemError> {
        let base_url = base_url.trim_end_matches('/').to_owned();
        // This URL receives the signed login proof, the session or API token,
        // and the minted S3 secret: over plain http a network attacker reads
        // all of them, and the signed proof is a login the attacker can replay
        // while it is fresh. Loopback mocks are the only http exception.
        let is_https = base_url
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
        let loopback = is_loopback_base_url(&base_url);
        if !is_https && !loopback {
            return Err(MemError::Storage(format!(
                "refusing console URL {base_url}: it must be https (plain http is accepted \
                 only for a loopback host)"
            )));
        }
        // No redirects: a 307/308 re-sends the POST body (the signed login proof
        // or the bearer header's request) to wherever the server points, which
        // may be another host or plain http. The console answers each call
        // directly, so a redirect is an error here.
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(CONNECT_TIMEOUT)
            .https_only(!loopback);
        // `reqwest::Client::new()` would panic on this error; it is reachable in
        // a minimal Linux container without a CA bundle.
        let http = builder.build().map_err(|err| {
            let cause = std::error::Error::source(&err)
                .map_or_else(|| err.to_string(), ToString::to_string);
            MemError::Storage(format!(
                "build console HTTPS client: {cause}; install the system CA \
                 certificates (e.g. the ca-certificates package) or set SSL_CERT_FILE"
            ))
        })?;
        Ok(Self { base_url, http })
    }

    /// Mint an S3 sub-token scoped to `bucket` with read+write, named `name`.
    ///
    /// Runs the full three-step flow: challenge → EIP-191 sign with the ETH key
    /// and sr25519 sign with the Substrate key → verify → mint. The two
    /// addresses are derived from `mnemonic` exactly as the console does (ETH
    /// key at `m/44'/60'/0'/0/0`; SS58 at prefix 42).
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Identity`] if the mnemonic cannot be turned into the
    /// ETH/SS58 identities or the challenge cannot be signed, [`MemError::Storage`]
    /// for any HTTP/transport failure or non-2xx response, and
    /// [`MemError::Malformed`] if a 2xx response body does not decode or the
    /// challenge message is not sign-in text (see [`check_challenge_message`]).
    /// Neither the mnemonic nor the returned secret is ever placed in an error.
    pub async fn mint_sub_token(
        &self,
        mnemonic: &str,
        bucket: &str,
        name: &str,
        limits: &SubTokenLimits,
    ) -> Result<S3Creds, MemError> {
        // Both accounts come from the one mnemonic, the way the console derives
        // them, and both sign the challenge: the ETH account (EIP-191) and the
        // SS58 account (sr25519, proving it holds the key behind
        // `substrate_address`).
        let signer = eth_signer_from_mnemonic(mnemonic)?;
        let address = signer.address().to_checksum(None);
        let identity = derive_identity(mnemonic, HIPPIUS_SS58_PREFIX)?;
        let substrate_address = identity.ss58.as_str().to_owned();

        // 1) Ask for a challenge.
        let challenge: ChallengeResp = self
            .post_json(
                AUTH_MNEMONIC_PATH,
                &MnemonicChallengeReq {
                    address: address.clone(),
                    substrate_address: substrate_address.clone(),
                },
                None,
                "challenge",
            )
            .await?;
        // The same account keys sign this message raw (sr25519, `substrate`
        // context), so a server that could choose it must not get a signature
        // over bytes that mean something else to a chain.
        check_challenge_message(&challenge.message)?;

        // 2) EIP-191 personal-sign the message. `sign_message` applies the
        // `\x19Ethereum Signed Message:\n<len>` prefix; `as_bytes()` yields
        // `r ‖ s ‖ v` with `v` in 27/28 form — byte-identical to viem's
        // `signMessage`, which the backend recovers against.
        let signature = signer
            .sign_message(challenge.message.as_bytes())
            .await
            .map_err(|_| MemError::Identity("could not sign the auth challenge"))?;
        let signature = format!("0x{}", crate::hex::encode(signature.as_bytes()));
        // The backend verifies this with stock Substrate tooling, so it signs the
        // same raw message bytes polkadot.js `pair.sign` would.
        let substrate_signature = identity.sign_substrate(challenge.message.as_bytes())?;
        let substrate_signature = format!("0x{}", crate::hex::encode(substrate_signature));

        // 3) Verify the signature, receiving a session bearer token.
        let verified: VerifyResp = self
            .post_json(
                AUTH_VERIFY_PATH,
                &VerifyReq {
                    signature,
                    substrate_signature,
                    address: address.clone(),
                    substrate_address,
                    challenge: challenge.challenge.clone(),
                    referral_code: None,
                    session_data: SessionData {
                        challenge: challenge.challenge,
                        address,
                    },
                },
                None,
                "verify",
            )
            .await?;

        // 4) Mint with the session token, exactly as an API-token caller does.
        self.mint_sub_token_with_api_token(&verified.token, bucket, name, limits)
            .await
    }

    /// Mint an S3 sub-token scoped to `bucket` with read+write, named `name`,
    /// authenticating with a console API token instead of a mnemonic.
    ///
    /// `api_token` is the account's DRF token, shown in hippius-console under
    /// Settings → API Token and sent as `Authorization: Token <api_token>`. It
    /// is the same credential the mnemonic flow obtains from `/api/auth/verify/`,
    /// so this is step 4 of [`Self::mint_sub_token`] on its own. Console accounts
    /// created by the backend (email or social sign-in) have no mnemonic the user
    /// holds, so this is the only way such an account can mint.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Storage`] for any HTTP/transport failure or non-2xx
    /// response (an invalid token is the backend's 401), and
    /// [`MemError::Malformed`] if a 2xx response body does not decode. Neither the
    /// API token nor the returned secret is ever placed in an error.
    pub async fn mint_sub_token_with_api_token(
        &self,
        api_token: &str,
        bucket: &str,
        name: &str,
        limits: &SubTokenLimits,
    ) -> Result<S3Creds, MemError> {
        let mut minted: SubTokenResp = self
            .post_json(
                SUB_TOKENS_PATH,
                &SubTokenReq {
                    name: name.to_owned(),
                    scope_type: SINGLE_BUCKET_SCOPE.to_owned(),
                    bucket_names: vec![bucket.to_owned()],
                    actions: vec!["read".to_owned(), "write".to_owned()],
                    allowed_prefixes: limits.allowed_prefixes.clone(),
                    ip_allowlist: Vec::new(),
                    not_before: None,
                    expires_at: limits.expires_at.clone(),
                },
                Some(api_token),
                "mint sub-token",
            )
            .await?;

        Ok(S3Creds {
            access_key_id: std::mem::take(&mut minted.access_key_id),
            secret: std::mem::take(&mut minted.secret),
        })
    }

    /// POST `body` as JSON to `path`, optionally with a `Token <bearer>` header,
    /// and deserialize the 2xx response into `R`.
    ///
    /// `step` names the stage for error messages. The success body is
    /// deserialized straight into `R` and never formatted into a string, so the
    /// secret-bearing sub-token response cannot leak into a log or error: a
    /// decode failure is reported WITHOUT the body for that reason. Only the
    /// non-2xx error body is surfaced, and only its first [`ERROR_BODY_CAP_CHARS`]
    /// characters — it comes from an external service, so it is capped defensively
    /// rather than trusted to be short and secret-free.
    async fn post_json<B, R>(
        &self,
        path: &str,
        body: &B,
        bearer: Option<&str>,
        step: &str,
    ) -> Result<R, MemError>
    where
        B: Serialize,
        R: serde::de::DeserializeOwned,
    {
        let url = format!("{}{path}", self.base_url);
        let mut request = self.http.post(&url).json(body);
        if let Some(token) = bearer {
            // Django REST Framework's `TokenAuthentication` scheme is `Token
            // <key>` (NOT `Bearer`), matching `useApiTokens.ts`. Marked
            // sensitive so reqwest never renders it in its own debug output.
            let mut value = reqwest::header::HeaderValue::try_from(format!("Token {token}"))
                .map_err(|_| {
                    MemError::Storage(format!(
                        "console {step}: the token contains characters an HTTP header cannot carry"
                    ))
                })?;
            value.set_sensitive(true);
            request = request.header(reqwest::header::AUTHORIZATION, value);
        }
        let mut response = request
            .send()
            .await
            .map_err(|err| MemError::Storage(format!("console {step} request failed: {err}")))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(MemError::Storage(format!(
                "console {step} answered with a redirect (HTTP {}); redirects are not followed",
                status.as_u16()
            )));
        }
        let (bytes, truncated) = read_capped(&mut response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|err| {
                MemError::Storage(format!("console {step} response could not be read: {err}"))
            })?;
        if !status.is_success() {
            // Cap the untrusted upstream body to a short prefix before it lands in
            // a loggable error (see `ERROR_BODY_CAP_CHARS`). `chars().take()` is
            // char-boundary-safe, so a multibyte body is never split mid-scalar.
            let body: String = String::from_utf8_lossy(&bytes)
                .chars()
                .take(ERROR_BODY_CAP_CHARS)
                .collect();
            return Err(MemError::Storage(format!(
                "console {step} returned HTTP {}: {body}",
                status.as_u16()
            )));
        }
        // A 2xx whose body will not decode is a malformed response (the backend
        // worked; the bytes are wrong) — `Malformed`, not `Storage` (a transport
        // fault). The body is still omitted: the sub-token response carries the
        // S3 secret, which must never reach an error string.
        let bytes = zeroize::Zeroizing::new(bytes);
        if truncated {
            return Err(MemError::Malformed(format!(
                "console {step} returned a response larger than {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        serde_json::from_slice::<R>(&bytes).map_err(|_| {
            MemError::Malformed(format!("console {step} returned a malformed response"))
        })
    }
}

/// Read at most `cap` bytes of `response`'s body, chunk by chunk, so an
/// endless or huge body is never buffered whole. Returns the bytes read and
/// whether the body went past `cap` (the rest is left unread).
#[cfg(feature = "console")]
async fn read_capped(
    response: &mut reqwest::Response,
    cap: usize,
) -> Result<(Vec<u8>, bool), reqwest::Error> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let room = cap.saturating_sub(out.len());
        if chunk.len() > room {
            out.extend_from_slice(chunk.get(..room).unwrap_or_default());
            return Ok((out, true));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, false))
}

/// Refuse to sign a challenge `message` that is not short sign-in text.
///
/// The mnemonic flow signs `message` verbatim with the account's ETH key
/// (EIP-191, whose prefix keeps it from being a transaction) and with its
/// sr25519 key under the stock `substrate` context, the context a chain
/// extrinsic is signed under. A server that can choose `message` must not be
/// able to get a signature over a transaction payload. A payload carries
/// binary fields (call indices, compact integers, little-endian versions
/// holding NUL bytes, the 32-byte genesis hash), and one over 256 bytes is
/// signed as its 32-byte hash. So text with no control characters cannot be a
/// payload, and a 32-byte message is accepted only when it is printable
/// ASCII, which a hash essentially never is.
///
/// What this does not check, because nothing here shows the backend's exact
/// wording: a fixed prefix, or that the text names the requesting address.
///
/// # Errors
///
/// [`MemError::Malformed`] naming the rule broken; the message is not echoed.
#[cfg(feature = "console")]
pub fn check_challenge_message(message: &str) -> Result<(), MemError> {
    let refuse = |why: &str| {
        Err(MemError::Malformed(format!(
            "refusing to sign the console's challenge message: {why}"
        )))
    };
    if message.trim().is_empty() {
        return refuse("it is empty");
    }
    if message.len() > MAX_CHALLENGE_MESSAGE_BYTES {
        return refuse("it is longer than a sign-in message");
    }
    // A 32-byte hash is printable ASCII throughout with probability
    // (95/256)^32, about 2^-46, so a 32-byte message made only of printable
    // ASCII is sign-in text, and only a 32-byte message with any other byte is
    // refused as a possible hashed payload.
    if message.len() == 32 && !message.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return refuse(
            "it is 32 bytes with non-printable-ASCII content, the shape of a hashed signing payload",
        );
    }
    if message
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return refuse("it contains control characters, so it is not sign-in text");
    }
    Ok(())
}

/// Whether `base_url`'s host is exactly a loopback address, where plain `http`
/// is acceptable (local mock servers, dev). Anything else over `http` trips the
/// [`ConsoleClient::new`] cleartext warning.
///
/// The host must END at a port (`:`), a path (`/`), or string end, so a spoof
/// like `http://localhost.evil.com` or `http://127.0.0.1@evil.com` does NOT
/// suppress the warning (a bare `starts_with` would). This is a best-effort
/// advisory check, not a parsed-URL authority, since `url` is not a dependency;
/// the real defense is using `https` in production.
#[cfg(feature = "console")]
#[must_use]
pub fn is_loopback_base_url(base_url: &str) -> bool {
    // Split scheme://authority case-insensitively, matching the https check, and
    // accept only a plain `http` scheme (loopback never needs https).
    let Some((scheme, rest)) = base_url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    // The authority ends at the first `/` (path) if present.
    let authority = rest.split('/').next().unwrap_or(rest);
    // Strip an optional `:port`, but reject userinfo (`@`) — `127.0.0.1@evil` is
    // NOT a loopback host. `[::1]` keeps its brackets before the port split.
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix("[::1]") {
        Some(after) => return after.is_empty() || after.starts_with(':'),
        None => authority.split(':').next().unwrap_or(authority),
    };
    host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost")
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests parse hand-built JSON fixtures whose shape cannot fail"
    )]

    use super::*;

    #[test]
    fn challenge_resp_deserializes_real_shape() {
        let raw = r#"{"challenge":"abc123","message":"Sign in to Hippius: abc123"}"#;
        let resp: ChallengeResp = serde_json::from_str(raw).expect("challenge parses");
        assert_eq!(resp.challenge, "abc123");
        assert_eq!(resp.message, "Sign in to Hippius: abc123");
    }

    #[test]
    fn verify_resp_deserializes_real_shape() {
        // The real verify response carries extra fields; serde must ignore them
        // and still extract the bearer token.
        let raw = r#"{
            "token":"sess-tok-xyz",
            "user_id":42,
            "username":"ouro",
            "substrate_address":"5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
            "is_new":false
        }"#;
        let resp: VerifyResp = serde_json::from_str(raw).expect("verify parses");
        assert_eq!(resp.token, "sess-tok-xyz");
    }

    #[test]
    fn sub_token_resp_extracts_creds_camel_case() {
        // The CREATE endpoint returns camelCase plus extra fields.
        let raw = r#"{
            "id":"tok-1",
            "name":"hippius-mem",
            "accessKeyId":"AKIAEXAMPLE",
            "secret":"s3cr3t-value",
            "createdAt":"2026-06-26T00:00:00Z"
        }"#;
        let resp: SubTokenResp = serde_json::from_str(raw).expect("sub-token parses");
        assert_eq!(resp.access_key_id, "AKIAEXAMPLE");
        assert_eq!(resp.secret, "s3cr3t-value");
    }

    #[test]
    fn sub_token_resp_accepts_snake_case_alias() {
        // The LIST endpoint (and any snake_case variant) must still parse.
        let raw = r#"{"access_key_id":"AKIASNAKE","secret":"snake-secret"}"#;
        let resp: SubTokenResp = serde_json::from_str(raw).expect("snake-case parses");
        assert_eq!(resp.access_key_id, "AKIASNAKE");
        assert_eq!(resp.secret, "snake-secret");
    }

    #[test]
    fn sub_token_req_serializes_expected_fields() {
        let req = SubTokenReq {
            name: "hippius-mem".to_owned(),
            scope_type: "single_bucket".to_owned(),
            bucket_names: vec!["team-bucket".to_owned()],
            actions: vec!["read".to_owned(), "write".to_owned()],
            allowed_prefixes: Vec::new(),
            ip_allowlist: Vec::new(),
            not_before: None,
            expires_at: None,
        };
        let value: serde_json::Value = serde_json::to_value(&req).expect("serializes");
        assert_eq!(value["name"], "hippius-mem");
        assert_eq!(value["scope_type"], "single_bucket");
        assert_eq!(value["bucket_names"][0], "team-bucket");
        assert_eq!(value["actions"], serde_json::json!(["read", "write"]));
        assert_eq!(value["allowed_prefixes"], serde_json::json!([]));
        assert_eq!(value["ip_allowlist"], serde_json::json!([]));
        // `None` must serialize to explicit JSON null, matching the console's
        // `expires_at: expires_at ?? null`.
        assert!(value["not_before"].is_null());
        assert!(value["expires_at"].is_null());
    }

    #[test]
    fn challenge_req_serializes_substrate_address_field() {
        let req = MnemonicChallengeReq {
            address: "0xabc".to_owned(),
            substrate_address: "5Grw".to_owned(),
        };
        let value: serde_json::Value = serde_json::to_value(&req).expect("serializes");
        assert_eq!(value["address"], "0xabc");
        assert_eq!(value["substrate_address"], "5Grw");
    }

    #[test]
    fn s3creds_debug_redacts_secret() {
        let creds = S3Creds {
            access_key_id: "AKIAEXAMPLE".to_owned(),
            secret: "top-secret-value".to_owned(),
        };
        let shown = format!("{creds:?}");
        assert!(
            !shown.contains("top-secret-value"),
            "Debug leaked the secret: {shown}"
        );
        assert!(shown.contains("AKIAEXAMPLE"), "access key id should show");
        assert!(
            shown.contains("redacted"),
            "secret should be marked redacted"
        );
    }
}

#[cfg(all(test, feature = "console"))]
mod console_tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on fixtures and a local mock where setup cannot fail"
    )]

    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The standard hardhat/anvil test mnemonic. Its keys are public, so it is
    /// safe to pin as an interoperability fixture.
    const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";
    /// Account 0 (`m/44'/60'/0'/0/0`) of [`TEST_MNEMONIC`], EIP-55 checksummed.
    const TEST_ETH_ADDR0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    #[test]
    fn loopback_detection_rejects_spoofed_hosts() {
        // Genuine loopback over http is allowed (no cleartext warning).
        assert!(super::is_loopback_base_url("http://127.0.0.1:8080"));
        assert!(super::is_loopback_base_url("http://localhost"));
        assert!(super::is_loopback_base_url("http://localhost:3000/api"));
        assert!(super::is_loopback_base_url("http://[::1]:9999"));
        // Spoofs that a bare prefix-match would wrongly accept must be rejected.
        assert!(!super::is_loopback_base_url("http://localhost.evil.com"));
        assert!(!super::is_loopback_base_url("http://127.0.0.1.evil.com"));
        assert!(!super::is_loopback_base_url("http://127.0.0.1@evil.com"));
        assert!(!super::is_loopback_base_url("https://api.hippius.com"));
    }

    #[test]
    fn eth_signer_from_mnemonic_known_vector() {
        let signer = eth_signer_from_mnemonic(TEST_MNEMONIC).expect("derives");
        assert_eq!(signer.address().to_checksum(None), TEST_ETH_ADDR0);
    }

    #[test]
    fn eth_signer_from_mnemonic_is_deterministic() {
        let a = eth_signer_from_mnemonic(TEST_MNEMONIC).expect("derives");
        let b = eth_signer_from_mnemonic(TEST_MNEMONIC).expect("derives");
        assert_eq!(a.address(), b.address());
    }

    #[test]
    fn eth_signer_from_mnemonic_rejects_garbage() {
        assert!(eth_signer_from_mnemonic("not a real mnemonic at all").is_err());
    }

    #[tokio::test]
    async fn eip191_signature_recovers_offline() {
        // Pin alloy's EIP-191 recovery-id byte layout (r||s||v with v
        // in 27/28 form) WITHOUT a network round-trip, so an upstream alloy change
        // that altered it is caught by CI rather than by a failed live mint. The
        // live test only asserts the backend accepts the signature; this asserts
        // the bytes themselves recover to the known signer.
        let signer = eth_signer_from_mnemonic(TEST_MNEMONIC).expect("derives");
        let message = b"hippius-memory offline recovery probe";
        let signature = signer.sign_message(message).await.expect("signs");

        // The signature recovers to the signer's own address — proving the byte
        // layout the backend's recovery relies on.
        let recovered = signature
            .recover_address_from_msg(message)
            .expect("recovers the signer");
        assert_eq!(recovered.to_checksum(None), TEST_ETH_ADDR0);

        // The v byte (index 64 of r ‖ s ‖ v) is in Ethereum's 27/28 form.
        let bytes = signature.as_bytes();
        assert_eq!(bytes.len(), 65, "r||s||v is 65 bytes");
        assert!(
            bytes[64] == 27 || bytes[64] == 28,
            "v must be 27 or 28, got {}",
            bytes[64]
        );
    }

    #[tokio::test]
    async fn mint_sub_token_with_api_token_skips_the_wallet_login() {
        let server = MockServer::start().await;

        // Only the mint route exists: a request to the challenge or verify route
        // would 404 and fail the test, proving the API-token path never signs in.
        Mock::given(method("POST"))
            .and(path(SUB_TOKENS_PATH))
            .and(header("authorization", "Token console-api-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "tok-2",
                "name": "laptop",
                "accessKeyId": "hip_from_api_token",
                "secret": "secret-from-api-token",
                "createdAt": "2026-12-04T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let creds = client
            .mint_sub_token_with_api_token(
                "console-api-token",
                "team-bucket",
                "laptop",
                &SubTokenLimits::default(),
            )
            .await
            .expect("mint succeeds");

        assert_eq!(creds.access_key_id, "hip_from_api_token");
        assert_eq!(creds.secret, "secret-from-api-token");

        let requests = server.received_requests().await.expect("requests recorded");
        assert_eq!(requests.len(), 1, "exactly one request: the mint");
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("mint body is json");
        assert_eq!(body["bucket_names"], serde_json::json!(["team-bucket"]));
        assert_eq!(body["scope_type"], "single_bucket");
        assert_eq!(body["actions"], serde_json::json!(["read", "write"]));
    }

    #[tokio::test]
    async fn mint_sub_token_happy_path() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path(AUTH_MNEMONIC_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge": "chal-123",
                "message": "Sign in to Hippius: chal-123",
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(AUTH_VERIFY_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "sess-token",
                "user_id": 1,
                "username": "ouro",
                "substrate_address": "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
                "is_new": false,
            })))
            .mount(&server)
            .await;

        // This mock only matches when the `Token <bearer>` header from the verify
        // step is present, so a passing test proves the bearer propagated.
        Mock::given(method("POST"))
            .and(path(SUB_TOKENS_PATH))
            .and(header("authorization", "Token sess-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "tok-1",
                "name": "my-token",
                "accessKeyId": "AKIA_FROM_MOCK",
                "secret": "secret-from-mock",
                "createdAt": "2026-06-26T00:00:00Z",
            })))
            .mount(&server)
            .await;

        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let creds = client
            .mint_sub_token(
                TEST_MNEMONIC,
                "team-bucket",
                "my-token",
                &SubTokenLimits::default(),
            )
            .await
            .expect("mint succeeds");

        assert_eq!(creds.access_key_id, "AKIA_FROM_MOCK");
        assert_eq!(creds.secret, "secret-from-mock");

        // Prove the EIP-191 signature was generated and sent: the verify request
        // body must carry a `0x`-prefixed 65-byte signature (132 chars).
        let requests = server.received_requests().await.expect("requests recorded");
        let verify = requests
            .iter()
            .find(|r| r.url.path() == AUTH_VERIFY_PATH)
            .expect("verify request sent");
        let body: serde_json::Value =
            serde_json::from_slice(&verify.body).expect("verify body is json");
        let signature = body["signature"].as_str().expect("signature present");
        assert!(signature.starts_with("0x"), "signature must be 0x-prefixed");
        assert_eq!(
            signature.len(),
            2 + 130,
            "65-byte sig is 0x + 130 hex chars"
        );

        // The sr25519 proof must verify, under Substrate's `substrate` context
        // (spelled out here rather than reusing the constant, so a changed
        // constant fails this test), against the key behind `substrate_address`
        // over the exact challenge message.
        let substrate_signature = body["substrate_signature"]
            .as_str()
            .and_then(|sig| sig.strip_prefix("0x"))
            .expect("0x-prefixed substrate_signature present");
        assert_eq!(
            substrate_signature.len(),
            128,
            "64-byte sig is 128 hex chars"
        );
        let substrate_signature = crate::hex::decode(substrate_signature)
            .expect("substrate_signature is 128 hex chars, checked above");
        let substrate_signature = schnorrkel::Signature::from_bytes(&substrate_signature)
            .expect("64 decoded bytes form an sr25519 signature");
        let identity = derive_identity(TEST_MNEMONIC, HIPPIUS_SS58_PREFIX).expect("derives");
        assert_eq!(body["substrate_address"], identity.ss58.as_str());
        let public = schnorrkel::PublicKey::from_bytes(identity.verifying_key.as_bytes())
            .expect("verifying_key is a valid sr25519 point");
        let message = b"Sign in to Hippius: chal-123";
        assert!(
            public
                .verify_simple(b"substrate", message, &substrate_signature)
                .is_ok(),
            "substrate_signature must verify under the `substrate` context"
        );
    }

    /// Cross-checks the login proof against an independent Substrate
    /// implementation: `subxt_signer` derives the key from the phrase itself and
    /// verifies with its own `substrate` context, as the backend does.
    #[cfg(feature = "chain")]
    #[test]
    fn substrate_signature_verifies_with_subxt_signer() {
        use subxt_signer::sr25519;

        let message = b"Please sign this message to verify your ownership: chal-123";
        let identity = derive_identity(TEST_MNEMONIC, HIPPIUS_SS58_PREFIX).expect("derives");
        let signature = identity.sign_substrate(message).expect("signs");

        let phrase = subxt_signer::bip39::Mnemonic::parse(TEST_MNEMONIC).expect("phrase");
        let keypair = sr25519::Keypair::from_phrase(&phrase, None).expect("keypair");
        assert!(sr25519::verify(
            &sr25519::Signature(signature),
            message,
            &keypair.public_key()
        ));
    }

    #[tokio::test]
    async fn mint_sub_token_maps_http_error_to_storage() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(AUTH_MNEMONIC_PATH))
            .respond_with(ResponseTemplate::new(500).set_body_string("upstream boom"))
            .mount(&server)
            .await;

        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let err = client
            .mint_sub_token(
                TEST_MNEMONIC,
                "team-bucket",
                "my-token",
                &SubTokenLimits::default(),
            )
            .await
            .expect_err("a 500 must surface as an error");
        assert!(
            matches!(err, MemError::Storage(_)),
            "expected Storage, got {err:?}"
        );
        // The mnemonic must never appear in the error string.
        assert!(!err.to_string().contains("junk"), "mnemonic leaked: {err}");
    }

    #[tokio::test]
    async fn a_huge_http_error_body_is_capped() {
        // The untrusted upstream error body is echoed into a loggable error, so it
        // is bounded to ERROR_BODY_CAP_CHARS — a 2000-char body must not surface
        // in full. Counting 'x' isolates the body: no prefix word contains 'x'.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(AUTH_MNEMONIC_PATH))
            .respond_with(ResponseTemplate::new(500).set_body_string("x".repeat(2000)))
            .mount(&server)
            .await;

        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let err = client
            .mint_sub_token(
                TEST_MNEMONIC,
                "team-bucket",
                "my-token",
                &SubTokenLimits::default(),
            )
            .await
            .expect_err("a 500 must surface as an error");
        // Exactly the cap must survive: the body is 2000 all-'x' and no prefix
        // word contains 'x', so `== cap` (not `<= cap`) also rejects a degenerate
        // `take(0)` / off-by-cap regression that `<=` would silently pass.
        let body_chars = err.to_string().chars().filter(|&c| c == 'x').count();
        assert_eq!(
            body_chars, ERROR_BODY_CAP_CHARS,
            "the echoed error body must be capped to exactly {ERROR_BODY_CAP_CHARS}, saw {body_chars}"
        );
    }

    #[tokio::test]
    async fn mint_sub_token_maps_malformed_2xx_to_malformed() {
        // L1 regression: a 2xx whose body does not decode is a Malformed response
        // (the backend answered; the bytes are wrong), distinct from the Storage a
        // transport failure or non-2xx status yields.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(AUTH_MNEMONIC_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("{ not the expected shape"))
            .mount(&server)
            .await;

        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let err = client
            .mint_sub_token(
                TEST_MNEMONIC,
                "team-bucket",
                "my-token",
                &SubTokenLimits::default(),
            )
            .await
            .expect_err("a malformed 2xx body must error");
        assert!(
            matches!(err, MemError::Malformed(_)),
            "expected Malformed, got {err:?}"
        );
    }

    /// A plain-http console on a real host would carry the signed login proof
    /// and the minted secret in cleartext: the client refuses to target it.
    #[test]
    fn a_plain_http_console_off_loopback_is_refused() {
        let err = ConsoleClient::new("http://console.example")
            .expect_err("a non-loopback http console must be refused");
        assert!(err.to_string().contains("https"), "{err}");
        assert!(
            ConsoleClient::new("http://127.0.0.1:9").is_ok(),
            "loopback mocks"
        );
        assert!(ConsoleClient::new("https://api.hippius.com").is_ok());
    }

    /// A 307 would re-send the request, bearer header included, to wherever
    /// the server points. The client must not follow it.
    #[tokio::test]
    async fn a_redirect_from_the_console_is_not_followed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUB_TOKENS_PATH))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/elsewhere/", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/elsewhere/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessKeyId": "AKIA_REDIRECTED",
                "secret": "secret-via-redirect",
            })))
            .mount(&server)
            .await;

        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let err = client
            .mint_sub_token_with_api_token(
                "console-api-token",
                "team-bucket",
                "laptop",
                &SubTokenLimits::default(),
            )
            .await
            .expect_err("a redirect must not be followed");
        assert!(err.to_string().contains("redirect"), "{err}");
        let requests = server.received_requests().await.expect("requests recorded");
        assert_eq!(requests.len(), 1, "the redirect target was never contacted");
    }

    /// A 2xx body past the cap is refused, not buffered and parsed whole.
    #[tokio::test]
    async fn an_oversized_console_answer_is_refused() {
        let server = MockServer::start().await;
        let padded = format!(
            "{{\"accessKeyId\":\"AKIA_BIG\",\"secret\":\"s\"{}}}",
            " ".repeat(MAX_RESPONSE_BYTES + 1)
        );
        Mock::given(method("POST"))
            .and(path(SUB_TOKENS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string(padded))
            .mount(&server)
            .await;
        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let err = client
            .mint_sub_token_with_api_token("tok", "team-bucket", "x", &SubTokenLimits::default())
            .await
            .expect_err("an oversized answer must be refused");
        assert!(matches!(err, MemError::Malformed(_)), "{err:?}");
    }

    /// A console that never answers fails the call instead of hanging it.
    #[tokio::test]
    async fn a_console_that_stalls_times_out() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUB_TOKENS_PATH))
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(5)))
            .mount(&server)
            .await;
        let client = ConsoleClient::build(&server.uri(), std::time::Duration::from_millis(200))
            .expect("a loopback client builds");
        let err = client
            .mint_sub_token_with_api_token("tok", "team-bucket", "x", &SubTokenLimits::default())
            .await
            .expect_err("a stalled console must time out");
        assert!(matches!(err, MemError::Storage(_)), "{err:?}");
    }

    /// The challenge message is signed raw by the account's sr25519 key: one
    /// that is not sign-in text is refused before anything is signed or sent.
    #[tokio::test]
    async fn a_challenge_message_that_is_not_sign_in_text_is_never_signed() {
        for hostile in [
            // Binary bytes, as a transaction payload carries.
            "\u{5}\u{3}\u{0}payload-with-call-index-bytes".to_owned(),
            // 32 bytes that are not printable ASCII: the shape of a hashed
            // signing payload that happens to be valid UTF-8.
            "\u{e9}".repeat(16),
            "x".repeat(MAX_CHALLENGE_MESSAGE_BYTES + 1),
            "   ".to_owned(),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(AUTH_MNEMONIC_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "challenge": "chal-1",
                    "message": hostile,
                })))
                .mount(&server)
                .await;
            let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
            let err = client
                .mint_sub_token(
                    TEST_MNEMONIC,
                    "team-bucket",
                    "my-token",
                    &SubTokenLimits::default(),
                )
                .await
                .expect_err("a hostile challenge must be refused");
            assert!(matches!(err, MemError::Malformed(_)), "{err:?}");
            let requests = server.received_requests().await.expect("requests recorded");
            assert!(
                requests.iter().all(|r| r.url.path() != AUTH_VERIFY_PATH),
                "no signature may be sent for a refused message"
            );
        }
        assert!(check_challenge_message("Sign in to Hippius: chal-123").is_ok());
        assert!(check_challenge_message("Line one\nLine two: chal-123").is_ok());
        // A legitimate sign-in text that happens to be exactly 32 bytes long.
        let thirty_two = "Sign in to Hippius: nonce-0a1b2c";
        assert_eq!(thirty_two.len(), 32);
        assert!(check_challenge_message(thirty_two).is_ok());
    }

    /// The caller's limits travel as the console's own field names.
    #[tokio::test]
    async fn sub_token_limits_reach_the_create_payload() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(SUB_TOKENS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessKeyId": "AKIA_SCOPED",
                "secret": "scoped-secret",
            })))
            .mount(&server)
            .await;
        let client = ConsoleClient::new(server.uri()).expect("a loopback client builds");
        let limits = SubTokenLimits {
            allowed_prefixes: vec!["acme/".to_owned()],
            expires_at: Some("2026-12-25T00:00:00Z".to_owned()),
        };
        client
            .mint_sub_token_with_api_token("tok", "team-bucket", "alice", &limits)
            .await
            .expect("mint succeeds");
        let requests = server.received_requests().await.expect("requests recorded");
        let body: serde_json::Value =
            serde_json::from_slice(&requests[0].body).expect("mint body is json");
        assert_eq!(body["allowed_prefixes"], serde_json::json!(["acme/"]));
        assert_eq!(body["expires_at"], "2026-12-25T00:00:00Z");
    }

    /// Live end-to-end mint against the real backend. `#[ignore]`d: it needs a
    /// real mnemonic, a real bucket, and network. Run explicitly with, e.g.:
    ///
    /// ```text
    /// HIPPIUS_MEM_MNEMONIC="word word ..." HIPPIUS_MEM_TEST_BUCKET="my-bucket" \
    ///   cargo test -p hippius-mem-core --features console -- --ignored live_
    /// ```
    #[tokio::test]
    #[ignore = "live: needs HIPPIUS_MEM_MNEMONIC, HIPPIUS_MEM_TEST_BUCKET, and network"]
    async fn live_mint_sub_token_against_real_backend() {
        let mnemonic = std::env::var("HIPPIUS_MEM_MNEMONIC").expect("set HIPPIUS_MEM_MNEMONIC");
        let bucket = std::env::var("HIPPIUS_MEM_TEST_BUCKET").expect("set HIPPIUS_MEM_TEST_BUCKET");
        let base = std::env::var("HIPPIUS_MEM_CONSOLE_URL")
            .unwrap_or_else(|_| DEFAULT_CONSOLE_BASE_URL.to_owned());

        let client = ConsoleClient::new(base).expect("the console client builds");
        let creds = client
            .mint_sub_token(
                &mnemonic,
                &bucket,
                "hippius-mem-live-test",
                &SubTokenLimits::default(),
            )
            .await
            .expect("real mint succeeds");
        // Never print the secret; just assert both halves came back non-empty.
        assert!(!creds.access_key_id.is_empty(), "access_key_id returned");
        assert!(!creds.secret.is_empty(), "secret returned");
    }
}
