//! Process-wide TLS crypto provider.
//!
//! Most of our TLS clients already pick a provider themselves: the S3 client
//! pins aws-lc-rs, and reqwest uses aws-lc-rs when no process default exists.
//! Two dependencies do not:
//!
//! - ureq (fastembed → hf-hub, the `embeddings` model download) uses the
//!   process default and otherwise falls back to *ring*, which has no ML-KEM;
//! - jsonrpsee (subxt, the `chain` feature) installs *ring* as the process
//!   default on its first `wss://` connect, which every rustls client built
//!   afterwards in that process then inherits.
//!
//! [`install_default_tls_provider`] installs aws-lc-rs with its default
//! key-exchange groups before either can run. With `prefer-post-quantum` that
//! list is `X25519MLKEM768, X25519, secp256r1, secp384r1`: the hybrid
//! post-quantum group comes first, and nothing is removed, so peers that only
//! speak X25519 or a NIST curve still connect without a `HelloRetryRequest`.

/// Install aws-lc-rs (post-quantum hybrid key exchange first) as the
/// process-wide rustls [`rustls::crypto::CryptoProvider`].
///
/// Call it once, at the very start of `main`, before any TLS client exists.
/// It is idempotent: if a default is already installed (by an earlier call, or
/// by a dependency that ran first), that default is kept, because rustls allows
/// exactly one per process.
pub fn install_default_tls_provider() {
    // `install_default` fails only when a default already exists, which is the
    // idempotent case above.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// These tests read the process-global default. They are order-independent
// because this crate installs only this provider: the two library paths that
// could install ring (`FastEmbedder::try_with`, `SubxtAnchor::connect`) call
// `install_default_tls_provider` first. Keep it that way.
#[cfg(test)]
mod tests {
    use rustls::NamedGroup;
    use rustls::crypto::CryptoProvider;

    use super::install_default_tls_provider;

    /// The process default's key-exchange groups, in offer order.
    fn default_groups() -> Vec<NamedGroup> {
        CryptoProvider::get_default()
            .map(|p| p.kx_groups.iter().map(|g| g.name()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn installed_provider_offers_hybrid_pq_first_and_keeps_classical_groups() {
        install_default_tls_provider();
        assert_eq!(
            default_groups(),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ],
        );
    }

    #[test]
    fn a_later_install_by_a_dependency_does_not_replace_it() {
        // Models jsonrpsee: it calls `install_default` with its own provider on
        // first connect and ignores the error. Ours must stay in place.
        install_default_tls_provider();
        let mut classical_only = rustls::crypto::aws_lc_rs::default_provider();
        classical_only
            .kx_groups
            .retain(|g| g.name() != NamedGroup::X25519MLKEM768);
        assert!(classical_only.install_default().is_err());

        assert_eq!(default_groups().first(), Some(&NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn repeated_calls_are_harmless() {
        install_default_tls_provider();
        let first = default_groups();
        install_default_tls_provider();
        assert_eq!(default_groups(), first);
    }
}
