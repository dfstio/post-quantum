# pqse: ML-DSA-87 keys in the Apple Secure Enclave

`pqse` is a command-line demo for macOS 26 and later. It shows four things:

1. An **ML-DSA-87** private key (FIPS 204, security category 5, the strongest parameter set) is
   created **inside the Secure Enclave** and never leaves it.
2. A key can require **Touch ID** before it signs, and `pqse touchid-check` tests whether it can
   in fact sign without it. One touch approves a process, not a single signature (see the
   [threat model](#threat-model)).
3. Signatures are checked by **7 implementations from 6 lineages**: Apple CryptoKit, RustCrypto
   `ml-dsa`, the Lean-verified `ml-dsa-lean`, `libcrux-ml-dsa`, `fips204`, `aws-lc-rs` and, when
   installed, the OpenSSL 3.5+ command line. `verify` and `touchid-check` use all of them, `stress`
   adds OpenSSL only with `--openssl`, and `sign` checks with CryptoKit and RustCrypto before it
   writes the signature.
4. A **composite key** (RFC 10073) joins ML-DSA-87 with P-384, both private keys in the Secure
   Enclave. Its signatures are valid only if both halves are
   ([more](#composite-keys-ml-dsa-87-and-p-384)).

It needs no Apple Developer account and no entitlements. The binary is ad-hoc signed by the linker,
and the key blob the Secure Enclave returns is kept in a file, not in the keychain.

ML-KEM is the next stage ([below](#next-ml-kem)).

## Requirements

- A Mac with a Secure Enclave and macOS 26 or later. Everything below was measured on an M2 Max
  with macOS 27.2.1. pqse uses only the key blob layouts seen there: if another macOS writes
  another layout, `keygen` refuses the key (see [the key blob](#the-key-blob)).
- Xcode with Swift 6.3 or later: `crates/pqse/build.rs` compiles a small Swift bridge to Apple's
  frameworks. Measured with Xcode 27.2 (Swift 6.4.2) and 27.3 (Swift 6.4.4).
- Rust 1.95 or later.
- Touch ID, for the Touch ID parts.
- Optional: OpenSSL 3.5 or later (`brew install openssl@3`) as the seventh implementation.
  `/usr/bin/openssl` is LibreSSL, which has no ML-DSA.
- A logged-in GUI session with the screen unlocked; `pqse info` tells you whether the Secure
  Enclave can sign. Over SSH, in a tmux session started elsewhere, or in a sandbox, the Secure
  Enclave token service and the Touch ID dialog may be out of reach. While the screen is locked,
  keys with the default protection (`when-unlocked`) cannot sign, and some Secure Enclave tests
  fail.

## Quick start

```sh
cargo build --release --locked        # or: cargo install --locked --path crates/pqse
alias pqse="$PWD/target/release/pqse"   # Cargo's default target directory

pqse info                             # Secure Enclave, Touch ID, the implementations
pqse keygen alice --auth touch-id     # the key is created inside the Secure Enclave
pqse touchid-check alice              # can it sign without you? exit 10: no
pqse sign alice -m 'pay 10 to carol' --context demo --out order.sig     # Touch ID dialog
pqse verify --key alice -m 'pay 10 to carol' --context demo --sig order.sig
pqse stress alice -n 1000             # one touch, then 1000 signatures, all verified

pqse keygen bob --composite --auth touch-id     # a composite key: ML-DSA-87 and P-384
```

Or run the guided demo. It prints each real command before running it, uses a throwaway key
directory, and deletes that directory at the end:

```sh
scripts/demo.sh             # you answer the Touch ID and password dialogs
scripts/demo.sh --no-touch  # only the steps that need nobody at the Mac
```

## What it looks like

Real output of `scripts/demo.sh --no-touch` (release build): selected commands from one run,
without the demo's `#` headings; a line holding only `…` marks omitted output.
The key `bob` was created with `--auth none`, `alice` with `--auth touch-id`.

```text
$ pqse touchid-check bob
Key 'bob': declared policy none, protection when-unlocked
The key's ACL (inside the Secure Enclave blob) requires for signing: no authentication
Touch ID: available

[1/2] Control: a throwaway key without authentication (when-unlocked) signs silently … OK (26.7 ms)
[2/2] Silent: sign with 'bob', no dialog allowed … SIGNED in 15.6 ms
      the signature verifies with all 7 implementations

Can 'bob' sign without Touch ID? YES — it needs no authentication at all.
(exit 0)
$ pqse touchid-check alice
Key 'alice': declared policy touch-id, protection when-unlocked
The key's ACL (inside the Secure Enclave blob) requires for signing: biometry, current enrollment only
Touch ID: available

[1/2] Control: a throwaway key without authentication (when-unlocked) signs silently … OK (25.0 ms)
[2/2] Silent: sign with 'alice', no dialog allowed … REFUSED
      user interaction required, but no dialog was allowed or possible [LA -1004]: com.apple.LocalAuthentication (-1004): User interaction required. [User interaction is required.]
      error chain: LA -1004

Can 'alice' sign without Touch ID? NO — not silently, and its ACL accepts biometry only (password not tested: add --interactive).
(exit 10)

$ pqse verify --key bob --in forged.txt --context demo --sig order.sig
…
INVALID: rejected by all 6 implementations (1 could not take this input).
(exit 1)

$ pqse stress bob -n 1000
…
Secure Enclave signing: p50 12.3 ms, p95 24.6 ms, max 44.2 ms, mean 14.2 ms (n=1023)
┌────────────┬──────────┬──────────┬─────────────┬──────────┬────────┬────────┐
│ verifier   ┆ accepted ┆ rejected ┆ unsupported ┆ panicked ┆ p50    ┆ p95    │
╞════════════╪══════════╪══════════╪═════════════╪══════════╪════════╪════════╡
│ cryptokit  ┆ 1023     ┆ 0        ┆ 0           ┆ 0        ┆ 126 µs ┆ 147 µs │
│ rustcrypto ┆ 1023     ┆ 0        ┆ 0           ┆ 0        ┆ 200 µs ┆ 223 µs │
│ lean       ┆ 1023     ┆ 0        ┆ 0           ┆ 0        ┆ 68 µs  ┆ 78 µs  │
│ libcrux    ┆ 1023     ┆ 0        ┆ 0           ┆ 0        ┆ 104 µs ┆ 117 µs │
│ fips204    ┆ 1023     ┆ 0        ┆ 0           ┆ 0        ┆ 191 µs ┆ 216 µs │
│ aws-lc     ┆ 513      ┆ 0        ┆ 510         ┆ 0        ┆ 55 µs  ┆ 62 µs  │
└────────────┴──────────┴──────────┴─────────────┴──────────┴────────┴────────┘
(unsupported: the implementation's API takes no context string, and the message had one; p50 and p95 count only the signatures it verified)
hedging: 3 signatures of one message: all different, all valid; 20 message(s) signed twice: 20 gave new bytes
after invalidating the context: still signs (the key needs no authentication)

PASS: 1023 signatures, each accepted by every implementation that could judge it.
(exit 0)
```

## Commands

| Command | What it does |
|---|---|
| `info [--no-probe]` | macOS, the Secure Enclave (a throwaway key of each type must sign and verify), Touch ID, and the implementations with their lineage and claimed assurance. |
| `keygen LABEL --auth POLICY [--composite] [--protection CLASS]` | Creates the key in the Secure Enclave: ML-DSA-87, or with `--composite` [ML-DSA-87 and P-384](#composite-keys-ml-dsa-87-and-p-384). Reads the ACL back from the key blob, checks that it is the one requested, and saves `LABEL.json`. |
| `list` | Every key: its algorithm, the policy recorded in its file next to the one its blob's ACL enforces, and a check that the stored public key is the blob's. A key file from another Mac or user, or with a blob in a layout pqse does not know, is listed but not opened. After an error that is not about one key, such as the Secure Enclave being unreachable, the remaining keys are listed without being opened: they would fail the same way. After such an error in the P-384 half of a composite key, that goes for the composite keys only. |
| `pubkey LABEL [--format raw\|hex\|base64\|pem] [-o FILE]` | The public key, derived from the blob. PEM is a SubjectPublicKeyInfo; OpenSSL reads the one of an ML-DSA-87 key. |
| `sign LABEL [MESSAGE] [CONTEXT] [-o FILE] [--no-prompt] [--reason TEXT] [--timeout SECS]` | Signs silently if the key allows it. If the Secure Enclave refuses (LA -1004), shows the authentication dialog; with `--no-prompt`, exits 1 instead. CryptoKit and RustCrypto check the signature before it is written. |
| `verify (--key LABEL \| --pubkey FILE) --sig FILE [MESSAGE] [CONTEXT] [--only IDS] [--no-openssl]` | One verdict per implementation, with timing; for a composite key, on each half. |
| `stress LABEL [-n N] [--auth-mode session\|evaluate] [--seed U64] [--max-len BYTES] [--openssl]` | One authentication, then N signatures of random messages (up to `--max-len`, at most 1 MiB) and contexts with dialogs forbidden. CryptoKit and the five Rust implementations verify each signature; `--openssl` adds the OpenSSL command line, when installed (one process per signature, two for a composite one, so slow). Reports latency percentiles and checks that signing is randomized. Keeps the Mac awake during the run. |
| `touchid-check LABEL [--interactive] [--reuse-unlock SECS]` | Can this key sign without Touch ID? See below. |
| `delete LABEL [--yes]` | Deletes the key file. |

- MESSAGE is one of `-m TEXT`, `-i FILE` or `--message-hex HEX`. Standard input is the default,
  and `-i -` reads it explicitly. `sign` takes at most 1 MiB, the longest message measured with
  the Secure Enclave; to sign a larger file, sign its SHA-256 digest. A composite key signs a hash
  of the message itself and takes any length.
- CONTEXT is the FIPS 204 context string (for a composite key, that of RFC 10073), `--context TEXT`
  or `--context-hex HEX`, 0 to 255 bytes. Leaving it out is the same as an empty context.
- `--keystore DIR` or `PQSE_KEYSTORE` sets the key directory. The default is
  `~/Library/Application Support/pqse/keys`.

### Key policies (`--auth`, required)

| `--auth` | Access control flags | Who can make the key sign |
|---|---|---|
| `none` | `.privateKeyUsage` | Any process running as you, silently. The key file works as a bearer token on this Mac. |
| `touch-id` | `.privateKeyUsage`, `.biometryCurrentSet` | Touch ID with a finger enrolled now. Adding or removing a finger disables the key. |
| `touch-id-any` | `.privateKeyUsage`, `.biometryAny` | Touch ID with any enrolled finger, including fingers added later. |
| `user-presence` | `.privateKeyUsage`, `.userPresence` | Touch ID, the login password, or an Apple Watch paired with this Mac (a double-click of its side button). |

`--protection when-unlocked` (the default) limits use of the key to times when the Mac is unlocked.
`--protection after-first-unlock` allows it from the first unlock after boot.

### `touchid-check`: is Touch ID really required?

1. **Control.** A throwaway key without authentication, with the same protection class, must sign
   with dialogs forbidden. If it cannot (locked screen, SSH, sandbox), a refusal from the real key
   would prove nothing: the result is INCONCLUSIVE (exit 2).
2. **Silent probe.** The key signs with dialogs forbidden (`interactionNotAllowed`), under a
   15-second watchdog.
   - If it signs, the key needs no authentication (exit 0), and every implementation checks the
     signature. If the key's ACL asks for authentication and the signature took over a second, a
     dialog may have been answered: INCONCLUSIVE (exit 2).
   - If it is refused, authentication is required (exit 10). No answer within the 15 seconds is
     FAIL (exit 2): a dialog may have appeared anyway. Any other error is INCONCLUSIVE (exit 2).
   - A key whose ACL asks for no authentication and does not sign, refused or not answering, is
     INCONCLUSIVE (exit 2).
3. **Password probe** (`--interactive`). You authenticate with the login password only
   (`.devicePasscode`). pqse then signs with that authentication, dialogs forbidden. `touch-id`
   and `touch-id-any` keys refuse; a `user-presence` key signs. That signature is judged like
   those of step 2: over a second is INCONCLUSIVE, no answer is FAIL.
4. **Touch ID** (`--interactive`). A real touch must sign. Cancel gives a refusal.

With `--reuse-unlock SECS`, a recent Touch ID screen unlock may stand in for a touch. To test it,
lock the screen, unlock it with Touch ID, and run the check within SECS seconds. The silent probe
runs as above first. Only if the key refuses does pqse try again, dialogs still forbidden, now
accepting a Touch ID screen unlock within the last SECS seconds. A signature within a second then
credits the unlock (exit 0). As in step 2, a slower one is INCONCLUSIVE, and no answer within the
15 seconds is FAIL (exit 2).

Every signature a step gets is checked by every implementation; one that fails anywhere ends the
check with FAIL (exit 2).

A composite key is two keys to the Secure Enclave, so the steps without a touch ask each half on its
own. If a key needs authentication and only one half signs without it, that half lacks the protection
the key claims: FAIL (exit 2). In step 3 both halves share one password dialog. If one half of a
`user-presence` key wants a dialog of its own, the result is INCONCLUSIVE (exit 2).

The answer is one line, such as:

- `YES — it needs no authentication at all.`
- `YES — a Touch ID screen unlock within the last SECS s stood in for a touch (…).`
- `YES — the login password alone unlocked signing (an Apple Watch paired with this Mac can approve it too).`
- `NO — biometry required: it refuses to sign silently, and the login password does not unlock it.`
- `NO — not silently, and its ACL accepts biometry only (…).`
- `NOT SILENTLY — it needs user authentication, but its ACL accepts the login …`

With `--interactive`, a NO or NOT SILENTLY answer is followed by the result of step 4:
`Positive control: a touch signed (…).` or `Positive control not completed (…): …`, which warns
that the refusals could also mean the key cannot sign at all.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success: signed; every implementation accepted; or (`touchid-check`) the key signed without a touch: with no authentication, with a recent Touch ID screen unlock (`--reuse-unlock`), or with the login password (`--interactive`). |
| 1 | A definite no: `verify` or `stress` found a signature an implementation rejected (or, in `stress`, signing that was not randomized); signing was refused or canceled; or `delete` was declined. |
| 2 | Usage or environment error, or an inconclusive check. Also a key file pqse refuses (modified, from another Mac or user or not saying which, or with a blob in a layout pqse does not know); `list` when any key has a problem, such as a MISMATCH; `sign` when its own check rejects the signature (nothing is written); and every `touchid-check` FAIL: a signature an implementation rejected, no answer within 15 s with dialogs forbidden, or only one half of a composite key signing without the authentication the key asks for. |
| 3 | `stress`: a signature after the first needed a new authentication: it expired, or the screen was locked. |
| 10 | `touchid-check`: the key did not sign by any route the check tried without a touch. |

## Composite keys: ML-DSA-87 and P-384

```sh
pqse keygen dave --composite --auth touch-id
pqse sign dave -m 'pay 10 to carol' -o order.sig                     # one file, both signatures
pqse verify --key dave -m 'pay 10 to carol' --sig order.sig
pqse pubkey dave -o dave.pem                                         # one PEM block for both keys
pqse verify --pubkey dave.pem -m 'pay 10 to carol' --sig order.sig   # sees that the key is composite
```

A composite key follows RFC 10073, algorithm `id-MLDSA87-ECDSA-P384-SHA512` (OID
1.3.6.1.5.5.7.6.49). It is an ML-DSA-87 key and a P-384 key, both made in the Secure Enclave with the
same policy and protection class. A signature is valid only if both halves are. Per the RFC, to forge
one means to break both algorithms or to find a SHA-512 collision. A quantum computer would break
P-384, so against one only the ML-DSA-87 half protects.

| Half | Public key | Signature | Checked by |
|---|---|---|---|
| ML-DSA-87 | 2592 B | 4627 B | CryptoKit, RustCrypto, ml-dsa-lean, libcrux, fips204, OpenSSL |
| P-384 (ECDSA with SHA-384) | 97 B, uncompressed point | DER, at most 104 B | CryptoKit, RustCrypto `p384`, aws-lc-rs, OpenSSL |
| Together, in this order | 2689 B | at most 4731 B | |

- Both halves sign the same value: a fixed prefix, the algorithm's label, the `--context` and the
  SHA-512 of the message. A half taken out of a signature is therefore no ordinary ML-DSA-87 or
  ECDSA signature of the message. pqse signs nothing else with the halves, because the RFC forbids
  it.
- None of the libraries knows composite signatures. `verify` gives each half to every library that
  knows its algorithm. The answer is VALID only if, for each half, at least one accepted it and none
  rejected it, and INVALID if a half was rejected. If nobody can judge a half and the other one was
  not rejected, the answer is INCONCLUSIVE (exit 2), for example with `--only lean`: ml-dsa-lean knows
  no P-384.
- `sign` asks the ML-DSA-87 half first, then the P-384 half with the same authentication and
  dialogs forbidden. Measured with a `touch-id` key: one touch was enough for both halves, in `sign`
  and for every signature of a `stress` run. Should the Secure Enclave refuse the P-384 half, a
  second dialog would appear and say that it is for that half.

Real output of `scripts/demo.sh --no-touch`; `half.sig` is `both.sig` without its last part, the P-384
half:

```text
$ pqse verify --key dave --in order.txt --context demo --sig both.sig
…
VALID: accepted in both halves. ML-DSA-87: accepted by all 6 implementations that could judge it (1 could not take this input); P-384: accepted by all 4 implementations that could judge it.
(exit 0)
$ pqse verify --key dave --in order.txt --context demo --sig half.sig
…
INVALID: rejected in the P-384 half; a composite signature needs two valid halves. ML-DSA-87: accepted by all 6 implementations that could judge it (1 could not take this input); P-384: rejected by all 4 implementations.
(exit 1)
```

**The P-384 half.** Of the elliptic curves, CryptoKit offers only P-256 in the Secure Enclave. pqse
makes and uses the P-384 key through the Security framework, with the calls of Apple's own `sc_auth
create-ctk-identity -k p-384-ne`, and keeps its key blob in the key file next to the other one.

**Limits**

- A macOS update could stop these keys from signing. Apple documents P-384 in the Secure Enclave for
  `sc_auth` only: its header promises other programs 256-bit elliptic-curve keys, and the attribute
  that holds the key blob is in no header.
- `sc_auth` can neither list nor delete these keys; use `pqse list` and `pqse delete`.
- Anyone who has a valid composite signature can make another valid one for the same message (RFC
  10073, section 9.2.2). ML-DSA-87 alone is designed to rule that out.
- pqse cannot tell if someone exchanged a half in the key file for that of another key, or dropped
  the P-384 half: the file then holds another key. Compare the fingerprint with the one `keygen`
  printed, or verify with the exported PEM.
- OpenSSL cannot read a composite PEM. `scripts/demo.sh` shows how to check both halves with
  `openssl` alone.

## Seven implementations, six lineages

| id | Implementation | Lineage | Context | Assurance claimed upstream (not checked by pqse) |
|---|---|---|---|---|
| `cryptokit` | CryptoKit (macOS) | Apple corecrypto | 0–255 B | Closed source; Apple's own implementation. |
| `rustcrypto` | `ml-dsa` 0.1.2 | RustCrypto | 0–255 B | Tested against NIST vectors; never independently audited. |
| `lean` | `ml-dsa-lean` 0.3.0 | Derived from RustCrypto's structure, rewritten for proof | 0–255 B | Lean 4 proofs of no panics and of functional equality with FIPS 204; no unsafe code. |
| `libcrux` | `libcrux-ml-dsa` 0.0.12 | Cryspen libcrux | 0–255 B | Field arithmetic, NTT and serialization verified with hax/F*. |
| `fips204` | `fips204` 0.5.1 | IntegrityChain fips204 | 0–255 B | No unsafe code; constant-time per signing attempt; fuzzed. |
| `aws-lc` | `aws-lc-rs` 1.19.0 | mldsa-native (PQ Code Package) in AWS-LC | Empty only | mldsa-native's C proved memory-safe with CBMC. |
| `openssl` | OpenSSL 3.5+ command line | OpenSSL | 0–255 B | OpenSSL's own ML-DSA, run as `openssl pkeyutl -verify`. |

- `ml-dsa-lean` started from RustCrypto's code structure, so the two count as one lineage.
- `aws-lc-rs` has no context parameter. For a signature made with a non-empty context, it reports
  UNSUPPORTED instead of a verdict.
- The P-384 half of composite keys has four implementations from three lineages: CryptoKit (Apple
  corecrypto), RustCrypto `p384` 0.14.0 (never independently audited), `aws-lc-rs` 1.19.0 and
  OpenSSL. AWS-LC descends from OpenSSL, so the last two count as one; it has field arithmetic of
  its own, formally verified.
- pqse looks for OpenSSL 3.5 or later in this order: `PQSE_OPENSSL`, Homebrew's `openssl@3`, then
  `openssl` on the PATH.

## Tests

```sh
cargo test --workspace            # every default test; the Secure Enclave tests need an unlocked GUI session
cargo test -p pq-backends         # any OS (aws-lc-rs needs a C compiler)
PQ_SIGS=10000 PQ_ACCUMULATED=10000 cargo test --release -p pq-backends     # the long run
PQSE_INTERACTIVE=1 cargo test -p pqse --test touch_id scenario -- --ignored --nocapture
PQSE_INTERACTIVE=1 cargo test -p pqse --test touch_id composite -- --ignored --nocapture
```

The last two commands are interactive: they need you at the Mac and tell you what to do before each
dialog. A finger left on the sensor may answer a dialog the moment it appears, so lift it whenever a
step asks you to. The first one shows eight dialogs:

- For a `touch-id` key and a `user-presence` key, the login password instead of Touch ID.
- One touch, then 20 signatures without a dialog, in both `stress` modes.
- A dialog nobody answers, which must close after 10 s with no signature.
- A renamed copy of the binary, to see which program the dialog names.

The second one shows five for composite keys, because one touch is enough for both halves: one
signature, the login password and a touch in `touchid-check`, and one touch for 20 signatures. The
last touch is for a new key; then four other keys, made separately, are asked to sign in the same
process with dialogs forbidden. On macOS 27.2.1 all four signed.

`pq-backends` needs no Apple frameworks and builds and tests on any OS. Its implementations are pure
Rust except aws-lc-rs, which compiles AWS-LC's C code and so needs a C compiler:

| Test | What it checks |
|---|---|
| `interop` | The same 32-byte seed gives the same public key in every implementation. Deterministic signatures, and signatures with the same explicit randomness, are byte-identical across RustCrypto, ml-dsa-lean, libcrux and fips204. Every signer is checked against every verifier, with messages from empty to 64 KiB plus one of 1 MiB, and contexts absent, empty, 1–254 B and 255 B. |
| `vectors` | Wycheproof `mldsa_87_verify_test` (241 cases) through every verifier. `mldsa_87_sign_seed_test`: key generation and deterministic signatures match byte for byte. The vectors are vendored and pinned by SHA-256. |
| `accumulated` | The C2SP CCTV accumulated test, for each deterministic signer: 100 iterations (`8c3ad714…061b`) or 10,000 (`80a8cf39…5e60`). |
| `negative` | Bit flips in every part of a signature; wrong lengths; a changed message, context or public key. Every verifier must reject. |
| `p384` | Wycheproof `ecdsa_secp384r1_sha384_test` (504 cases) through both P-384 libraries, the same public key from the same private key, every signer against every verifier, and only the uncompressed point as public key. |
| `composite` | RFC 10073's own vector: its signatures, its certificate, and signing with its private key. Software composite keys: four ML-DSA-87 signers with two P-384 signers, every half through every verifier that can judge it. Rejected: a half missing, changed, or taken from another message, context or key; ordinary signatures of the message used as halves; another encoding of the key; a 256-byte context. |

`pqse` needs macOS 26 or later:

| Test | What it checks |
|---|---|
| `cryptokit` | CryptoKit software keys: the same public keys as the Rust libraries, the cross-verification matrix, Wycheproof, both verification APIs (with and without a context argument), and a 256-byte context. The P-384 cases of Wycheproof through CryptoKit and OpenSSL too. |
| `secure_enclave` | Secure Enclave signatures verified everywhere; a 1 MiB message; randomized signing; reloading a key from its blob; mutated signatures rejected everywhere; fresh keys of every policy and protection class have the observed blob layout. |
| `composite` | The same as in `pq-backends` with CryptoKit as signer and verifier of both halves, and OpenSSL on samples. Secure Enclave composite keys: signatures verified everywhere, changed ones rejected, both halves randomized, a reload from the blobs, blobs listed with another key's public key refused, and the observed layouts of both blobs for every policy and protection class. |
| `touch_id` | `touchid-check` on a key of every policy, ML-DSA-87 and composite, without dialogs: exit 0 for `none`, 10 for the others. Also the interactive tests above. |
| `cli` | The binary end to end: keygen, sign, verify, a tampered signature or message, usage errors, untrusted key-file metadata, key files from another Mac or user, inputs over the size limits, and OpenSSL reading the exported key. Composite keys go through the same, except OpenSSL, which cannot read them, and with a half missing or exchanged in the signature or in the key file. Two tests need no Secure Enclave and also run with `PQSE_SKIP_SE=1`: every command that opens a key refuses key files from another Mac or user, key files that do not say which, key files with a blob in a layout pqse does not know, and key files that contradict themselves; `sign` and `stress` refuse inputs over the size limits. |

This version passed every default test with the Secure Enclave required
(`PQSE_REQUIRE_SE=1 cargo test --workspace`, debug build) on an M2 Max with macOS 27.2.1. So did
release runs of the composite tests with 55,000 composite signatures by software keys
(`PQ_SIGS=5000` in `pq-backends`, `PQ_SIGS=1000` in `pqse`) and 1000 by a Secure Enclave key
(`PQSE_SE_SIGNATURES=1000`): every library accepted every half it can judge. The interactive
`composite` test passed as well. The long release run of the ML-DSA-87 tests used an earlier build
of pqse, and every test passed:

- It made 125,000 signatures and 565,000 verifications.
- All four deterministic signers reached the published 10,000-iteration CCTV hash.
- CryptoKit and the five Rust libraries agree with Wycheproof on the 241 verify cases.
  aws-lc reports the 7 cases with a non-empty context as unsupported.

### Test settings

| Variable | Effect |
|---|---|
| `PQSE_SKIP_SE=1` | Skip every Secure Enclave test, for a Mac or session where it cannot be used (CI, SSH). pqse itself then exits 2 wherever it would use the Secure Enclave, so the other tests behave the same everywhere. Any value but empty or `0` counts. |
| `PQSE_REQUIRE_SE=1` | Fail instead of skipping when the Secure Enclave cannot sign here. |
| `PQSE_SE_SIGNATURES` | Secure Enclave signatures in `secure_enclave` (default 200 in debug builds, 1000 in release) and `composite` (100 / 500). |
| `PQSE_SE_NEGATIVE` | Secure Enclave signatures put through the mutators (default 8 / 32, in `composite` 4 / 12). |
| `PQSE_INTERACTIVE=1` | Run the interactive tests (together with `--ignored`). |
| `PQ_SIGS` | Cases per signer mode in the cross-verification matrix (default 100 / 1000 in `pq-backends`, 50 / 300 in `cryptokit`, 40 / 300 in `composite` of `pqse`). |
| `PQ_ACCUMULATED` | CCTV iterations (default 100). |
| `PQ_KEYGEN`, `PQ_AGREE`, `PQ_NEGATIVE` | Public-key agreement seeds, deterministic-signature cases, negative cases. |
| `PQ_SEED` | The random seed. Each test prints its seed, so a failure can be replayed. |

## Measured facts

Measured on an M2 Max with macOS 27.2.1 (26B131), Xcode 27.2, Rust 1.99.1; composite keys, the row
"One touch, other keys" and the run of `scripts/demo.sh` shown above, with Xcode 27.3, Rust 1.100.1.

| Fact | Measurement |
|---|---|
| Developer account, entitlements | Neither is needed. An ad-hoc, linker-signed Rust binary creates Secure Enclave ML-DSA-87 keys and signs with them. |
| Sizes | Public key 2592 B. Signature 4627 B. Key blob: 2857 B (`none`), 3102 B (`touch-id`), 2969 B (`touch-id-any`), 2960 B (`user-presence`). Composite: public key 2689 B, signature 4728 to 4731 B (2000 signatures), and a second key blob of 358, 603, 470 and 461 B for the same policies. |
| Key generation in the Secure Enclave | p50 9.4 ms, p95 21.8 ms; a composite key p50 21.5 ms, p95 30.9 ms (release build, n=100 each). |
| Signing in the Secure Enclave | p50 12.3 ms, p95 24.6 ms, max 44.2 ms with one key (release build, n=1023, messages up to 4 KiB). How long it takes depends on the key, and stays about the same for that key: of 50 new keys, the fastest had a median of 11 ms, the slowest 29 ms, and half were under 15.3 ms; two others took 44 and 46 ms. The reason is not known. |
| Signing with a composite key | The ML-DSA-87 half as above, plus 12.4 ms for the P-384 half, with each of the 50 keys. |
| Verification, p50 (release) | aws-lc 55 µs (its 513 signatures with an empty context), ml-dsa-lean 68 µs, libcrux 104 µs, CryptoKit 126 µs, fips204 191 µs, RustCrypto 200 µs. The P-384 half: aws-lc 175 µs, CryptoKit 342 µs, RustCrypto 573 µs. The OpenSSL command line takes about 8 ms, mostly process start. |
| Randomized signing | The same message signed 3 times gave 3 different signatures, all valid. |
| Silent signing with a key that needs authentication | Refused in 10–26 ms with LA -1004 ("User interaction required") and no dialog. Measured for `touch-id`, `touch-id-any` and `user-presence`, in both protection classes. Each half of a composite key refuses the same way. |
| Public key of a key that needs authentication | Read from its blob without a dialog, in about 3 ms. |
| Login password instead of Touch ID | The login password alone was accepted (`.devicePasscode`); then the key was asked to sign with that authentication, dialogs forbidden. `touch-id` and `touch-id-any` keys refused (LA -1004); a `user-presence` key signed. Both halves of a composite `touch-id` key refused. |
| Apple Watch | With a Watch set up to approve on this Mac (System Settings > Touch ID & Password), a `user-presence` key signed after a double-click of the Watch's side button, with no touch and no password (6.7 s, including the wait). Its dialog mentioned the Watch, and the Watch asked for approval. For a `touch-id` key neither happened, and the dialog was canceled after about 29 s (LA -2). This matches Apple's documentation of the policy the `user-presence` ACL names (`LAPolicy.deviceOwnerAuthentication`); that of the `.userPresence` flag mentions only biometry and passcode. |
| A dialog nobody answers | pqse closes it at its timeout. `sign --timeout 10` ended after 10.1 s with exit 1 and no signature: LA -9 ("Invalidated by client"). |
| Cancel | Exit 1 and no signature: LA -2 ("Canceled by user"). |
| The program named in the dialog | The binary's file name: a copy of pqse renamed `renamed-tool` was named `renamed-tool`. |
| A recent Touch ID screen unlock | Did not stand in for a touch on the one path tried. `touchid-check --reuse-unlock 73` signs with a new context that forbids dialogs and accepts a Touch ID unlock from the last 73 s, with no evaluation first. At most about 21 s after a Touch ID unlock, a `touch-id` key still refused (LA -1004). |
| Screen locked | A `when-unlocked` key without authentication did not sign and could not be created: OSStatus -25308 (`errSecInteractionNotAllowed`), which pqse reports like a forbidden dialog. CryptoKit still read its public key from the blob. An `after-first-unlock` key without authentication still signed (22–25 ms). Signing was tried about 20 and 50 s after the screen was locked; macOS reported it locked before and after each try. Composite keys, tried after 30 minutes, did the same with each half; an `after-first-unlock` one could also be created. |
| One authentication, many signatures | After one touch, the rest of the run (22 and 23 signatures) went through with dialogs forbidden and no further dialog. This worked with the touch on the first signature (`stress --auth-mode session`) and with `evaluateAccessControl` up front (`--auth-mode evaluate`). With a composite `touch-id` key, one touch on the first signature covered both halves of it and of the other 22 (`stress -n 20`, session mode). |
| One touch, other keys | A touch for one key let other keys sign too. After one touch for a new composite `touch-id` key, four other keys, each made on its own, signed in the same process on the same context, with dialogs forbidden and no further dialog: a composite `touch-id` key and ML-DSA-87 keys with `touch-id`, `touch-id-any` and `user-presence` (10–28 ms each, debug build). Every signature verified. Before the touch, each of them refused to sign silently on a context of its own. |
| Signing once authenticated | p50 13.8 ms (session mode) and 15.3 ms (evaluate mode), debug build: about as fast as a key without authentication. A second run, with another key and on a busier Mac, gave 30.9 and 26.1 ms. A composite key, both halves: p50 27.9 ms (session mode, debug build, n=22). |
| After `LAContext.invalidate()` | With an ML-DSA-87 key the authentication survives: the invalidated context signed again in 20–30 ms, without a dialog, in both modes. With a composite `touch-id` key, both halves were refused (TK -2), as with a composite key that needs no authentication (below). |
| A new process | Starts without the authentication: its silent attempt is refused (LA -1004), for a composite key in both halves. |
| Key-file metadata | Not trusted. A key file whose metadata claims `none` is still refused silently (LA -1004). A replaced public key is detected. |
| Key blob layout | One layout per policy and protection class, 8 for each algorithm. Twelve ML-DSA-87 blobs made at different times all had exactly these layouts. |
| Context longer than 255 bytes in CryptoKit | Signing fails (corecrypto error -7); verification returns false. |
| CryptoKit and the Rust libraries | The same seed gives the same public key. |
| A `none` key after its authentication context is invalidated | Still signs: there is nothing to authenticate. A composite `none` key does not: both halves were refused (TK -2). So for composite keys a refusal after `invalidate()` does not show whether an authentication ended. The reason is not known; with a new context the key signs. |
| Binary | Minimum macOS 26.0. Links only system libraries under `/System` and `/usr/lib`. |

### Not measured yet

These need someone at the Mac.

- Composite keys in the rows on the Apple Watch, an unanswered or canceled dialog, a screen unlock,
  the login password with a `user-presence` key, and `stress --auth-mode evaluate`. Those come from
  ML-DSA-87 keys.
- How long an authentication lasts in a process that keeps its context.
- Whether a recent Touch ID screen unlock lets a key sign without a touch with another policy or
  on another path. Only a `touch-id` key was tried, signing straight away with dialogs forbidden,
  and it refused. Not tried: `touch-id-any` and `user-presence` keys; an evaluation with the reuse
  set (`evaluateAccessControl` or `evaluatePolicy`, the case Apple's header describes), with
  dialogs forbidden or allowed; signing with a dialog allowed. The last two also need a pqse
  change: no command evaluates with the reuse set or allows a dialog with it.
- Whether a paired Apple Watch can approve a `touch-id-any` key. It did not approve a `touch-id`
  key.
- Whether adding or removing a finger disables a `touch-id` key, as Apple documents for
  `.biometryCurrentSet`, and whether the key works again once the change is undone; and whether a
  newly enrolled finger can sign with a `touch-id-any` key, as Apple documents for `.biometryAny`.

## The key blob

The Secure Enclave hands back the private key wrapped for this Mac's Secure Enclave, as an opaque
blob (`dataRepresentation`). pqse stores it, base64-encoded, in `LABEL.json` together with the
public key and some metadata, including this Mac's hardware UUID and your user ID. The format is
undocumented. On macOS 27.2.1 it is a property list written as DER, where a dictionary is a SET
of `SEQUENCE { UTF8String key, value }`, always with these entries in this order:

```text
OCTET STRING {
  "rk": { "bid": 4 bytes, "pub": the 2592-byte public key, "rko": 0, "kt": 0x10,
          "wk": 40 bytes (the wrapped key), "bc": 9 (when-unlocked) or 10 (after-first-unlock),
          "kv": 2, "kid": 16 bytes, "rkm": 32 bytes }
  "ed": { "acl": { "ock": C, "odel": true, "osgn": C, "oa": true, "okd": C } }
}
```

The blob of the P-384 half of a composite key has the same layout with two differences: `pub` is the
97-byte point, and `kt` is 0x07.

C is one constraint written three times; `osgn` is the one for signing:

| C | Meaning |
|---|---|
| `true` | No authentication (`none`). |
| `{ cbio: { pbioc } }` | Biometry, any enrolled finger (`touch-id-any`). |
| `{ cbio: { pbioc, pbioh } }` | Biometry, the fingers enrolled when the key was made (`touch-id`). |
| `{ cpo: "DeviceOwnerAuthentication" }` | Biometry, the login password or a paired Apple Watch (`user-presence`). |

pqse does not rely on the metadata in `LABEL.json`:

- Every command that uses a key checks that the file was made on this Mac by this user, that the
  blob has one of the observed layouts, and that the public key inside the blob is the one in the
  file. macOS then derives the public key from the blob, without a dialog, and it must match too.
- A composite key file has two blobs. Each is checked like this, and both must ask for the same
  authentication and protection class.
- `keygen` checks that the new key's ACL and protection class are the ones requested.
- `list` shows what the ACL requires next to what the file claims, and marks any MISMATCH.
- `touchid-check` and `stress` take the policy and protection class from the blob. For a layout
  pqse does not know, which needs `PQSE_UNCHECKED_BLOBS=1`, `stress` falls back to the file's
  claims for both. `touchid-check` falls back only for the protection class: it treats the policy
  as unknown and only prints the file's claim.

pqse trusts only the policy it reads from the blob, never the file's claim, so it uses only blobs
it can read exactly: a key whose ACL pqse cannot read might sign with less authentication than its
file says. It checks its inputs:

- The blob must match one of the eight observed layouts of its algorithm exactly
  (`crates/pqse/src/apple/blob.rs`). Anything else is refused, and `keygen` does not save a key whose
  blob has another layout.
- A key file from another Mac or another user is refused, and so is one that does not say which
  Mac and user made it. So is a blob whose public key differs from the file's.
- `list` does not open a key whose file fails these checks.
- `sign` takes messages up to 1 MiB (any length with a composite key, which signs a hash) and
  contexts up to 255 bytes.
- `PQSE_UNCHECKED_BLOBS=1` turns the layout check off, for a future macOS with another layout.
  pqse then prints a warning.

## Threat model

**What the Secure Enclave gives you**

- The private key is generated and used inside the Secure Enclave, and it cannot be exported.
- The blob is wrapped by this Mac's Secure Enclave. Per Apple's documentation it is useless on
  another Mac. pqse refuses key files made on another Mac and says why.
- macOS offers no attestation for these keys. A verifier cannot tell a Secure Enclave signature
  from one made by a software key.

**What the key file gives an attacker**

- The blob is not bound to pqse. Any process running as you can load it and ask the Secure Enclave
  to sign.
- A `none` key is therefore a bearer token. It signs for anything running as you: while the Mac is
  unlocked (`when-unlocked`), or at any time after your first login (`after-first-unlock`).
- Deleting the key file does not destroy the key. Copies, including backups, keep working on this
  Mac.

**What Touch ID approves**

- Touch ID approves a process's authentication context, not a particular message or even a
  particular key. The dialog shows a reason text chosen by the calling program, and names the
  program by its file name: a renamed copy of pqse appeared under its new name. Malware holding a
  `touch-id` blob can therefore ask for a touch under a trusted name, with a convincing reason.
- One approval covers many signatures. After one touch, a process signed more than 20 times with
  dialogs forbidden, whether the touch came with the first signature or up front through
  `evaluateAccessControl`. With a composite key, one touch on the first signature covered both
  halves of every signature that followed. For an ML-DSA-87 key, invalidating the context does not stop it: an
  invalidated context signed again within 30 ms, without a dialog. How long it lasts while a
  process keeps the context was not measured. A new process starts without the authentication.
- One approval also covers other keys. After one touch for a new key, four other keys made
  separately signed in the same process with dialogs forbidden: `touch-id`, `touch-id-any` and
  `user-presence` keys, composite and ML-DSA-87. The dialog shows only the program's name and its
  reason text, so it cannot tell you which keys will sign. A process holding several key blobs can
  therefore sign with all of them after one touch for any one. What a context unlocks depends on
  how it was authenticated: after the login password, `touch-id` and `touch-id-any` keys still
  refused. No pqse command signs with more than one key that needs authentication, and each
  command makes a new context.
- A process can ask to accept a Touch ID screen unlock from the last 5 minutes instead of a touch
  (`touchIDAuthenticationAllowableReuseDuration`). Apple's header describes this for an
  evaluation. pqse tried only signing straight away with a context that forbade dialogs and
  allowed the reuse: right after such an unlock, a `touch-id` key still refused. Other policies,
  evaluating first, and allowing a dialog were not tried; pqse has no command for the last two.

**How strong each policy is**

- A `user-presence` key is only as strong as the weakest of Touch ID, the login password and a
  paired Apple Watch: an Apple Watch set up to approve on this Mac signed with such a key after a
  double-click of its side button, with no touch and no password. A `touch-id` key's dialog did
  not offer the Watch.
- Per Apple's documentation, a `touch-id-any` key keeps working when fingers are added, and adding
  a fingerprint needs the login password: anyone who knows it can enroll a new finger and then
  sign (not tested here).
- Per Apple's documentation, any change to the enrolled fingers disables a `touch-id` key (not
  tested here).

**The host**

- The binary is ad-hoc signed without the hardened runtime, so `DYLD_INSERT_LIBRARIES` can inject
  code into it. `codesign -f -s - -o runtime target/release/pqse` should turn the hardened runtime
  on without a developer account. This is untested here.
- ML-DSA-87 is category 5 against cryptanalysis. In practice, security is bounded by Touch ID, the
  login password, a paired Apple Watch (for `user-presence` keys) and the host.

**Signatures**

- Signatures are randomized: the same message gives different bytes each time. Never use signature
  bytes as an identifier, for example in a transaction hash. For a composite key that matters even
  more: without the private key, anyone can turn one valid signature into another.

**Distribution**

- A Developer ID is needed only to distribute or notarize the binary. A bare Mach-O binary cannot
  be stapled.

## Layout

```text
Cargo.toml                 workspace; dependency versions pinned
.cargo/config.toml         MACOSX_DEPLOYMENT_TARGET=26.0 for the Rust side
scripts/demo.sh            the guided demo
crates/pq-backends/        Rust (and AWS-LC's C), any OS
  src/mldsa87/             one adapter per Rust implementation (Verifier, SeedSigner)
  src/p384/                the same for ECDSA P-384 (Verifier, Signer)
  src/composite.rs         keys and signatures of RFC 10073, from one implementation of each
  src/testkit/             Wycheproof and CCTV runners, cross-verification matrices, mutators
  testdata/wycheproof/     vendored vectors with their provenance and license
  testdata/rfc10073/       the RFC's own vector, the same way
  tests/                   interop, vectors, accumulated, negative, p384, composite
crates/pqse/               macOS 26+
  build.rs                 compiles the Swift bridge with swiftc and links it statically
  swift/PqseBridge.swift   C-callable functions over CryptoKit, Security and LocalAuthentication
  src/apple/               safe Rust API: keys, authentication contexts, errors, policies, blob reader
  src/key.rs               a key with one half or two, as the commands use it
  src/adapters.rs          CryptoKit and OpenSSL as verifiers
  src/keystore.rs          key files
  src/cmd/                 the commands
  tests/                   cryptokit, secure_enclave, composite, touch_id, cli
```

## Next: ML-KEM

The next stage adds ML-KEM-1024 in the same shape:

- **Apple:** `SecureEnclave.MLKEM1024`.
- **Rust:** RustCrypto `ml-kem`, `fips203`, `libcrux-ml-kem` and `aws-lc-rs`, plus a Lean-verified
  candidate.
- **Vectors:** Wycheproof's `mlkem_1024` vectors.

## License

Apache-2.0 (see `LICENSE`). The vendored Wycheproof vectors are also Apache-2.0; see
`crates/pq-backends/testdata/wycheproof/`. RFC 10073's test vector is under the Revised BSD License;
see `crates/pq-backends/testdata/rfc10073/`.
