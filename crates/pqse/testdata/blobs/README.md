# Observed key blob layouts

Reference layouts of Secure Enclave key blobs (`SecureEnclave.MLDSA87.PrivateKey.dataRepresentation`),
one for each of the four pqse policies and two protection classes, as CryptoKit wrote them on
macOS 27.2.1 (M2 Max), with every key-specific byte set to zero: the contents of `rk.bid`,
`rk.pub`, `rk.wk`, `rk.kid`, `rk.rkm` and of the enrollment hashes `pbioc` and `pbioh`. The files
hold no key material. What remains is the layout, which pqse's check (`src/apple/blob.rs`)
accepts and nothing else.

The unit tests of `src/apple/blob.rs` run the layout check on them, and the fresh-key layout test
(`fresh_blobs_have_the_observed_layout` in `tests/secure_enclave.rs`) compares new keys, with their
key-specific bytes zeroed, against them.

The two protection classes differ only in `rk.bc` (9 when-unlocked, 10 after-first-unlock).
Twelve real blobs made at different times on that Mac (these eight, one more `none` key, and three
key files) all had exactly these layouts.
