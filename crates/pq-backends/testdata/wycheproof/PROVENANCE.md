# Wycheproof vectors (ML-DSA-87 and ECDSA P-384)

Copied unmodified (then gzip-compressed with `gzip -9 -n`) from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof), commit
`20b256949ea8f21a11375619b1825027ca0668bd` (2026-10-12, "mldsa: regenerate FIPS 204 edge cases").

| File | Source path | SHA-256 of the uncompressed JSON | Tests |
|---|---|---|---|
| `mldsa_87_verify_test.json.gz` | `testvectors_v1/mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` | 241 (71 valid, 170 invalid) |
| `mldsa_87_sign_seed_test.json.gz` | `testvectors_v1/mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` | 96 (92 valid, 4 invalid) |
| `ecdsa_secp384r1_sha384_test.json.gz` | `testvectors_v1/ecdsa_secp384r1_sha384_test.json` | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` | 504 (194 valid, 310 invalid) |

The test harness (`src/testkit/wycheproof.rs`) checks these hashes after decompressing, so a
modified file fails loudly rather than silently changing what is tested.

To refresh:

```sh
C=<commit>
for f in mldsa_87_verify_test.json mldsa_87_sign_seed_test.json ecdsa_secp384r1_sha384_test.json; do
  curl -sSfL "https://raw.githubusercontent.com/C2SP/wycheproof/$C/testvectors_v1/$f" | tee "$f" | shasum -a 256
  gzip -9 -n -c "$f" > "$f.gz"
done
```

then update the hashes here and in `src/testkit/wycheproof.rs`.

License: Apache License 2.0, see `LICENSE` in this directory (copied from the same commit).
