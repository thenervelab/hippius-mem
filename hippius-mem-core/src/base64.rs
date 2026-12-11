//! Standard base64 (RFC 4648 §4, padded) for binary payloads inside JSON.
//!
//! First-party for the same reason as [`crate::hex`]: `encode` and `decode` are
//! the whole surface needed. The callers are the index checkpoint, whose sealed
//! records and embedding vectors used to be written as JSON arrays of numbers
//! (about 3.6 characters per byte; base64 is 4 characters per 3 bytes), and the
//! binary fields of the team's trust-root objects (through
//! `serde_compact::bytes`, as in [`crate::PqSignature`]), which are
//! read from the bucket. `serde_compact` also still reads the legacy number
//! array form.
//!
//! Decoding is strict — canonical padded input only: no whitespace, no URL-safe
//! alphabet, no missing or extra padding, and no non-zero bits in the final
//! padded group. This module's own encoder is the only writer, so accepting
//! anything looser would only widen what a tampered object could smuggle past
//! the signature or envelope that authenticates it.

use core::fmt;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Lookup table mapping ASCII byte -> 6-bit base64 value, or `0xff` for invalid.
#[expect(
    clippy::cast_possible_truncation,
    reason = "const table construction: index is bounded by 0..64 and fits in u8"
)]
const DECODE_LUT: [u8; 256] = {
    let mut table = [0xff_u8; 256];
    let mut i = 0;
    while i < 64 {
        table[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// Render `bytes` as padded standard base64.
#[must_use]
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let group = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.extend_from_slice(&[
            ALPHABET[((group >> 18) & 0x3f) as usize],
            ALPHABET[((group >> 12) & 0x3f) as usize],
            ALPHABET[((group >> 6) & 0x3f) as usize],
            ALPHABET[(group & 0x3f) as usize],
        ]);
    }
    match rem {
        [b0] => {
            let group = u32::from(*b0) << 16;
            out.extend_from_slice(&[
                ALPHABET[((group >> 18) & 0x3f) as usize],
                ALPHABET[((group >> 12) & 0x3f) as usize],
                b'=',
                b'=',
            ]);
        }
        [b0, b1] => {
            let group = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            out.extend_from_slice(&[
                ALPHABET[((group >> 18) & 0x3f) as usize],
                ALPHABET[((group >> 12) & 0x3f) as usize],
                ALPHABET[((group >> 6) & 0x3f) as usize],
                b'=',
            ]);
        }
        _ => {}
    }
    // Every byte pushed above is ASCII from `ALPHABET` or `b'='`.
    String::from_utf8(out).unwrap_or_default()
}

/// Why a string failed to decode. No payload: the input is sealed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The length is not a multiple of four.
    Length,
    /// A character outside the standard alphabet, or `=` anywhere but the end.
    InvalidChar,
    /// Padding that is not canonical: more than two `=`, or non-zero bits
    /// in the final group that padding says are unused.
    NonCanonical,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => f.write_str("base64 length is not a multiple of four"),
            Self::InvalidChar => f.write_str("base64 contains a character outside the alphabet"),
            Self::NonCanonical => f.write_str("base64 padding is not canonical"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decode padded standard base64.
///
/// # Errors
///
/// A [`DecodeError`] for any input [`encode`] could not have produced.
pub fn decode(s: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
    let raw = s.as_ref();
    if raw.len() % 4 != 0 {
        return Err(DecodeError::Length);
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let (quads, _) = raw.as_chunks::<4>();
    let (body, [last]) = quads.split_at(quads.len() - 1) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(quads.len() * 3);

    // Hot path: every non-final quad must consist solely of 4 valid alphabet bytes.
    for &[c0, c1, c2, c3] in body {
        let v0 = DECODE_LUT[usize::from(c0)];
        let v1 = DECODE_LUT[usize::from(c1)];
        let v2 = DECODE_LUT[usize::from(c2)];
        let v3 = DECODE_LUT[usize::from(c3)];
        if (v0 | v1 | v2 | v3) == 0xff {
            return Err(if c3 == b'=' {
                DecodeError::NonCanonical
            } else {
                DecodeError::InvalidChar
            });
        }
        let group =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        let bytes = group.to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    }

    // Final quad may carry 0, 1, or 2 trailing `=` padding bytes.
    let padding = last.iter().rev().take_while(|&&c| c == b'=').count();
    if padding > 2 {
        return Err(DecodeError::NonCanonical);
    }
    let mut group = 0_u32;
    for &c in &last[..4 - padding] {
        let v = DECODE_LUT[usize::from(c)];
        if v == 0xff {
            return Err(DecodeError::InvalidChar);
        }
        group = (group << 6) | u32::from(v);
    }
    group <<= 6 * padding;

    let bytes = group.to_be_bytes();
    let kept = 3 - padding;
    if bytes[1 + kept..].iter().any(|&byte| byte != 0) {
        return Err(DecodeError::NonCanonical);
    }
    out.extend_from_slice(&bytes[1..=kept]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{DecodeError, decode, encode};

    /// RFC 4648 §10 test vectors.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn matches_the_rfc_vectors() {
        for (plain, encoded) in VECTORS {
            assert_eq!(encode(plain), encoded);
            assert_eq!(decode(encoded), Ok(plain.as_bytes().to_vec()));
        }
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(decode("Zg="), Err(DecodeError::Length));
        assert_eq!(decode("Zg=\n"), Err(DecodeError::InvalidChar));
        assert_eq!(decode("Zm-v"), Err(DecodeError::InvalidChar));
        assert_eq!(decode("Z==="), Err(DecodeError::NonCanonical));
        assert_eq!(decode("Zg==Zm9v"), Err(DecodeError::NonCanonical));
        assert_eq!(decode("Zm=v"), Err(DecodeError::InvalidChar));
    }

    #[test]
    fn rejects_non_zero_padding_bits() {
        // "Zh==" and "Zg==" would otherwise both decode to "f".
        assert_eq!(decode("Zh=="), Err(DecodeError::NonCanonical));
        assert_eq!(decode("Zm9=",), Err(DecodeError::NonCanonical));
    }

    proptest! {
        #[test]
        fn round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
            let text = encode(&bytes);
            prop_assert_eq!(text.len(), bytes.len().div_ceil(3) * 4);
            prop_assert_eq!(decode(&text), Ok(bytes));
        }
    }
}
