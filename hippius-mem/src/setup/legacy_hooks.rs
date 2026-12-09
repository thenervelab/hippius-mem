//! SHA-256 of every hook script a release wrote into `.claude/hooks/` before
//! hooks became shims (0.1.0 to 0.12.0), generated from the release tags.
//!
//! A script whose bytes match a row is one hippius-mem wrote and nobody
//! edited, so replacing it with a shim loses nothing of the user's. `set` is
//! the lowest hook set (see `HOOK_SET` in `hooks.rs`) of any release that shipped
//! those bytes: finding them proves the repository was offered at least that
//! set.

/// One script body a past release installed.
pub(super) struct LegacyScript {
    /// The hook's name (`recall-preflight`, ...).
    pub(super) name: &'static str,
    /// Lowercase hex SHA-256 of the script, with LF line endings.
    pub(super) sha256: &'static str,
    /// The lowest hook set of a release that shipped it.
    pub(super) set: u32,
}

/// Every script body released before shims.
pub(super) const LEGACY_SCRIPTS: &[LegacyScript] = &[
    // v0.1.0 to v0.6.0
    LegacyScript {
        name: "recall-preflight",
        sha256: "6f6f302e5060c5f393da6d673477c63887b8fea2831b87e4fb4b216cb0c97ca7",
        set: 1,
    },
    // v0.1.0 to v0.7.0
    LegacyScript {
        name: "recall-token",
        sha256: "c6b5c0383f4c04ef94e32ff408ed49e1d0908d1e767eabd339e410d905ebaad8",
        set: 1,
    },
    // v0.1.0 to v0.8.1
    LegacyScript {
        name: "remember-nudge",
        sha256: "9316fe42aa1d0772e44c301efac1d653ba3153355c3a9600540b42fb30473e2f",
        set: 1,
    },
    // v0.1.0 to v0.8.1
    LegacyScript {
        name: "seed-nudge",
        sha256: "6e83904edef2571805a131b89d0ddb6c272f2bf7b466bc6ca092d91109b5fbd9",
        set: 1,
    },
    // v0.1.0 to v0.8.1
    LegacyScript {
        name: "session-brief",
        sha256: "6dba88a3f68f7fc8352f7c80e2a36a81645f825863c60a0c4aeda176b88d8c28",
        set: 1,
    },
    // v0.7.0
    LegacyScript {
        name: "recall-preflight",
        sha256: "f5518c3a231374e2a7bfc837afca6961211b99ec09cca9f61cebdcc0d1db1742",
        set: 1,
    },
    // v0.7.1 to v0.8.0
    LegacyScript {
        name: "recall-preflight",
        sha256: "3ac79815c8d2e75d104f6510f481a0545bf2643f6115d33a2ad2a5e0408daa2e",
        set: 1,
    },
    // v0.7.1 to v0.8.1
    LegacyScript {
        name: "recall-token",
        sha256: "e67ae433b6b685ce3b208f5a7eff0582b17b1e8b25ed84f5988941529f39e6e1",
        set: 1,
    },
    // v0.8.1
    LegacyScript {
        name: "recall-preflight",
        sha256: "f0cd11fb232d1475dafb16daebaaabb014f0c83b71bea063b1fcb36a6c965fba",
        set: 1,
    },
    // v0.9.0 to v0.9.1
    LegacyScript {
        name: "recall-preflight",
        sha256: "1e7669cd4ec00f06271f314395c77de9a179bb34d646e98b17b354369d6bf39c",
        set: 1,
    },
    // v0.9.0 to v0.9.1
    LegacyScript {
        name: "recall-token",
        sha256: "5644b2a4c6f600aef1864c7b19540b74e8c96b88c9ae59c801c4a9aa366e1ec3",
        set: 1,
    },
    // v0.9.0 to v0.10.0
    LegacyScript {
        name: "remember-nudge",
        sha256: "c93128bde218264623fd8487bfe1ca6d21a3a113725c2a31429352dfceddde93",
        set: 1,
    },
    // v0.9.0 to v0.11.0
    LegacyScript {
        name: "seed-nudge",
        sha256: "1ac77ebd68afead4d006a20482683687c43282cc02ae08d289a65539f3dc6e2b",
        set: 1,
    },
    // v0.9.0 to v0.11.0
    LegacyScript {
        name: "session-brief",
        sha256: "8079c816b02ba4279d77e15c5ea6695477b6d4cbacdbe44ba64e31c3d5dd133f",
        set: 1,
    },
    // v0.10.0
    LegacyScript {
        name: "recall-preflight",
        sha256: "494b21182f3f0cb377423f504c6604b76659d791eae4eb915097d9fee9fa5a47",
        set: 1,
    },
    // v0.10.0 to v0.12.0
    LegacyScript {
        name: "recall-token",
        sha256: "ed322ac0965558f7fc1a8fcba22abd10ce6e7aec92d93550b6c7653660c6ae20",
        set: 1,
    },
    // v0.11.0
    LegacyScript {
        name: "recall-preflight",
        sha256: "3beea1a4b6c8ac17ad52877a7bb6cd902b7cfbe6dfd8f70115b236b4c50a0697",
        set: 1,
    },
    // v0.11.0 to v0.12.0
    LegacyScript {
        name: "remember-nudge",
        sha256: "e1454e1c0a28225cc280a10f42cbe7da3d1d6f5d85ef64914db5213a45d84e5c",
        set: 1,
    },
    // v0.12.0
    LegacyScript {
        name: "recall-preflight",
        sha256: "6ee4d82408e8716bd88f347bb8a035642214d00b4e83069aaeeb92378273728b",
        set: 2,
    },
    // v0.12.0
    LegacyScript {
        name: "seed-nudge",
        sha256: "a76da9f55ed4c744216de5f96608a600f1c20ee01d8fffb5c820b611081c35bc",
        set: 2,
    },
    // v0.12.0
    LegacyScript {
        name: "session-brief",
        sha256: "c385627833917e93e55987b07d80049439661cb09d3c1043f8444ce562e59e1e",
        set: 2,
    },
    // v0.12.0
    LegacyScript {
        name: "taste-check",
        sha256: "6d19f74d4668f22fc7b8510e6e0f5b8f79c315e843ae147ff526d4cee3d4d0ab",
        set: 2,
    },
];
