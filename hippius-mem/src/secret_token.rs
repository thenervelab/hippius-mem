//! Loopback bearer-token primitives shared by the dashboard and the HTTP MCP
//! daemon.
//!
//! Both surfaces gate a loopback listener on a random token. One copy of the
//! minting and the constant-time comparison means a hardening fix cannot land
//! on one surface and miss the other.

use subtle::ConstantTimeEq as _;

/// 16 OS-CSPRNG bytes as 32 lowercase hex characters.
///
/// Hex is inherently non-empty and URL-safe, so the dashboard can compare the
/// raw, un-percent-decoded `?t=` value.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG is unavailable (`getrandom::fill` fails).
/// The failure is never downgraded to a weaker source: no token is safer than
/// a guessable one.
#[cfg(any(test, feature = "dashboard", feature = "http-mcp"))]
pub(crate) fn generate() -> anyhow::Result<String> {
    use zeroize::Zeroize as _;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| anyhow::anyhow!("OS CSPRNG unavailable for a loopback token: {err}"))?;
    let encoded = hippius_mem_core::hex::encode(bytes);
    bytes.zeroize();
    Ok(encoded)
}

/// Constant-time equality for equal-length secrets.
///
/// A length mismatch returns `false` immediately: the tokens are fixed 32-hex,
/// so a length leak is not useful.
pub(crate) fn constant_time_eq(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests assert on fixtures where construction cannot fail"
    )]

    use super::{constant_time_eq, generate};

    #[test]
    fn generate_is_thirty_two_lowercase_hex_and_unique() {
        let a = generate().unwrap();
        let b = generate().unwrap();

        assert_eq!(a.len(), 32);
        assert!(
            a.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_ne!(a, b);
    }

    #[test]
    fn constant_time_eq_rejects_prefix_and_length_mismatch() {
        assert!(constant_time_eq("abcd", "abcd"));
        assert!(!constant_time_eq("abcd", "abce"));
        assert!(!constant_time_eq("abcd", "abc"));
        assert!(!constant_time_eq("abcd", "abcde"));
    }
}
