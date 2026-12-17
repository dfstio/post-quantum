//! `pqse stress`: one authentication, then many signatures, each verified by CryptoKit and the
//! five Rust implementations (`--openssl` adds the OpenSSL command line). With a composite key,
//! both halves of each signature are verified, and each half must be judged by someone.
//!
//! After the authentication the context is switched to "no dialogs": if the system wanted to
//! ask again, the next signature fails with `InteractionNotAllowed` instead (exit 3), so a run
//! that completes proves "one authentication, N signatures, no further prompts". (With the first
//! signature of a composite key, the P-384 half may ask for a dialog of its own: the run says so
//! if it does.) What a locked screen does to such a run is not measured: no authenticated `stress`
//! run was tried with the screen locked. Of two keys without authentication, the `when-unlocked`
//! one failed with the same error (OSStatus -25308) and the `after-first-unlock` one kept signing.
//!
//! At the end the context is invalidated and used once more, to show whether that ends the
//! authentication (a measurement, reported but not part of PASS/FAIL).

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use comfy_table::Cell;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;

use pq_backends::CTX_MAX;
use pq_backends::common::Verdict;
use pq_backends::composite::{Half, LABEL};
use pqse::adapters::Verifiers;
use pqse::apple::{AccessPolicy, AuthContext, ErrorKind, MAX_MESSAGE_LEN, SeError};
use pqse::key::{KeyType, SeKey};

use super::sign::{SILENT_TIMEOUT, is_refusal};
use super::{
    EXIT_AUTH_EXPIRED, EXIT_ERROR, EXIT_FAIL, EXIT_OK, Global, print_se_error_detail, select_verifiers,
    warn_if_debug_build,
};
use crate::report::{Stats, Tally, format_duration, run_verifiers, verifier_cells, verifier_table};

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum AuthMode {
    /// The first signature shows the dialog; the same context then signs the rest with dialogs
    /// forbidden
    Session,
    /// Authenticate first (evaluateAccessControl for key signing), then sign everything with
    /// dialogs forbidden
    Evaluate,
}

#[derive(clap::Args)]
pub struct Args {
    /// Key label
    label: String,

    /// Number of signatures
    #[arg(short = 'n', long = "count", default_value_t = 100, value_name = "N")]
    count: usize,

    /// Longest random message, in bytes (at most 1048576)
    #[arg(long, default_value_t = 4096, value_name = "BYTES")]
    max_len: usize,

    /// Seed for the random messages and contexts [default: random, printed]
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,

    /// How the single authentication is obtained
    #[arg(long, value_enum, default_value_t = AuthMode::Session)]
    auth_mode: AuthMode,

    /// Dialog text, shown as "pqse is trying to REASON"
    #[arg(long, value_name = "REASON")]
    reason: Option<String>,

    /// Seconds to wait for the dialog to be answered
    #[arg(long, default_value_t = 60, value_name = "SECS")]
    timeout: u64,

    /// Only these verifiers, comma-separated (ids as in `pqse info`)
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    only: Vec<String>,

    /// Also verify with the OpenSSL command line (one process per signature, two for a composite one:
    /// slow)
    #[arg(long)]
    openssl: bool,
}

/// Re-sign every this many messages, to check that signing is randomized.
const RESIGN_EVERY: usize = 50;

/// What one verifier said about all signatures (or one half of them), and how fast.
struct VerifierStats {
    half: Half,
    id: &'static str,
    latency: Stats,
    tally: Tally,
}

struct Run<'a> {
    key: &'a SeKey,
    auth: &'a AuthContext,
    verifiers: &'a Verifiers,
    sign_stats: Stats,
    /// In the order of [`run_verifiers`].
    verify_stats: Vec<VerifierStats>,
    failures: Vec<String>,
    /// Checks that could not run for a reason other than the input (for example, the OpenSSL
    /// command line did not start): the signature was not checked there.
    unchecked: Vec<String>,
    /// Whether an implementation could not judge a signature because its API takes no context
    /// string (aws-lc).
    ctx_unsupported: bool,
    /// Signatures made so far, re-signatures and hedging probes included.
    covered: usize,
    /// When the one authentication was given (for a key that needs one).
    authed_at: Option<Instant>,
}

impl Run<'_> {
    /// Signs without a dialog.
    fn sign(&mut self, msg: &[u8], ctx: Option<&[u8]>) -> Result<(Vec<u8>, Duration), SeError> {
        let start = Instant::now();
        let sig = self.key.sign(msg, ctx, self.auth, Some(SILENT_TIMEOUT))?;
        self.covered += 1;
        Ok((sig, start.elapsed()))
    }

    fn verify_everywhere(&mut self, what: &str, msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) {
        let kind = self.key.key_type();
        let rows = run_verifiers(kind, self.verifiers, self.key.public_key(), msg, ctx, sig);
        for (r, stats) in rows.iter().zip(&mut self.verify_stats) {
            // Only real verifications count for the latency: an input the implementation cannot
            // take (aws-lc and a context) returns at once.
            if !matches!(r.verdict, Verdict::Unsupported(_)) {
                stats.latency.push(r.elapsed);
            }
            stats.tally.add(&r.verdict);
            let who = match kind {
                KeyType::MlDsa87 => r.id.to_owned(),
                KeyType::Composite => format!("{} half: {}", r.half, r.id),
            };
            match &r.verdict {
                Verdict::Accept => {}
                // An input the implementation's API cannot take: not judged.
                Verdict::Unsupported(_) if !r.expressible => self.ctx_unsupported = true,
                Verdict::Unsupported(why) => self.unchecked.push(format!("{what}: {who} could not check it: {why}")),
                verdict => self.failures.push(format!("{what}: {who} {}: {}", verdict.label(), verdict.reason())),
            }
        }
    }

    /// Whether `sigs`, signatures of the same message, all differ, in each half for a composite key.
    /// Signing is randomized, so two that are the same are a failure (`what`).
    fn all_different(&mut self, what: &str, sigs: &[&[u8]]) -> bool {
        let kind = self.key.key_type();
        let mut all_different = true;
        for (n, half) in kind.halves().iter().enumerate() {
            let distinct: BTreeSet<&[u8]> = sigs.iter().map(|sig| kind.split_signature(sig)[n].1).collect();
            if distinct.len() < sigs.len() {
                all_different = false;
                self.failures.push(match kind {
                    KeyType::MlDsa87 => what.to_owned(),
                    KeyType::Composite => format!("{what} in the {half} half"),
                });
            }
        }
        all_different
    }
}

/// The ids of the verifiers that can judge each half of a signature by a key of type `kind`. An
/// error if nobody can judge one of the halves: the run could not show anything.
fn judges(kind: KeyType, verifiers: &Verifiers) -> Result<String> {
    if kind == KeyType::MlDsa87 {
        return Ok(verifiers.mldsa.iter().map(|v| v.info().id).collect::<Vec<_>>().join(", "));
    }
    let takes_label = verifiers.mldsa.iter().filter(|v| v.ctx_support().allows(Some(&LABEL[..])));
    let mldsa: Vec<&str> = takes_label.map(|v| v.info().id).collect();
    let p384: Vec<&str> = verifiers.p384.iter().map(|v| v.info().id).collect();
    for (half, ids) in [(Half::MlDsa87, &mldsa), (Half::P384, &p384)] {
        ensure!(!ids.is_empty(), "none of the chosen verifiers can judge the {half} half of a composite signature");
    }
    Ok(format!("{} ({} half); {} ({} half)", mldsa.join(", "), Half::MlDsa87, p384.join(", "), Half::P384))
}

pub fn run(g: &Global, a: Args) -> Result<u8> {
    ensure!(a.count >= 1, "--count must be at least 1");
    ensure!(
        a.max_len <= MAX_MESSAGE_LEN,
        "--max-len is at most {MAX_MESSAGE_LEN}, the longest message measured with the Secure Enclave"
    );
    let ks = g.keystore()?;
    let rec = ks.load(&a.label)?;
    let key = rec.open()?;
    // What the Secure Enclave enforces, from the key blob; the key file's claims only if the
    // blob's layout is unknown (possible with PQSE_UNCHECKED_BLOBS=1 only).
    let (policy, protection) = match key.layout() {
        Ok(l) => (l.sign.policy(), l.protection),
        Err(_) => (rec.policy_declared, rec.protection),
    };
    let kind = key.key_type();
    let verifiers = select_verifiers(&a.only, a.openssl)?;
    let judges = judges(kind, &verifiers)?;
    let seed = match a.seed {
        Some(s) => s,
        None => {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).context("OS randomness")?;
            u64::from_le_bytes(b)
        }
    };
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    keep_awake();
    warn_if_debug_build();

    println!(
        "stress: key '{}' ({policy}), {} signatures of random messages (0-{} bytes), seed {seed}",
        a.label, a.count, a.max_len
    );
    println!("each signature is verified by: {judges}");

    let reason = a.reason.clone().unwrap_or_else(|| {
        format!("sign {} test messages with {} key '{}' (pqse stress)", a.count, kind.name(), a.label)
    });
    let auth = match policy.requires_auth() {
        true => AuthContext::prompting(&reason),
        false => AuthContext::non_interactive(),
    };
    let dialog_timeout = Duration::from_secs(a.timeout);
    let stats = |half, id| VerifierStats { half, id, latency: Stats::default(), tally: Tally::default() };
    let mut verify_stats: Vec<_> = verifiers.mldsa.iter().map(|v| stats(Half::MlDsa87, v.info().id)).collect();
    if kind == KeyType::Composite {
        verify_stats.extend(verifiers.p384.iter().map(|v| stats(Half::P384, v.info().id)));
    }
    let mut run = Run {
        key: &key,
        auth: &auth,
        verifiers: &verifiers,
        sign_stats: Stats::default(),
        verify_stats,
        failures: Vec::new(),
        unchecked: Vec::new(),
        ctx_unsupported: false,
        covered: 0,
        authed_at: None,
    };

    // The one authentication.
    let mut auth_note = match policy {
        AccessPolicy::None => "no authentication (policy none)".to_owned(),
        _ => String::new(),
    };
    if policy.requires_auth() && a.auth_mode == AuthMode::Evaluate {
        eprintln!("Authenticating first (evaluateAccessControl, operation useKeySign)…");
        let start = Instant::now();
        if let Err(e) = auth.evaluate_access_control(policy.flags(), protection, dialog_timeout) {
            return not_authenticated(&e, policy);
        }
        auth.set_non_interactive(true);
        run.authed_at = Some(Instant::now());
        auth_note = format!("1 authentication up front ({}), dialogs then forbidden", format_duration(start.elapsed()));
    }

    let progress_step = (a.count / 10).max(1);
    let (mut resigned, mut resigned_same) = (0, 0);
    let started = Instant::now();
    for i in 0..a.count {
        let len = rng.random_range(0..=a.max_len);
        let msg = random_bytes(&mut rng, len);
        let ctx = match i % 4 {
            0 => None,
            1 => Some(Vec::new()),
            2 => {
                let n = rng.random_range(1..CTX_MAX);
                Some(random_bytes(&mut rng, n))
            }
            _ => Some(random_bytes(&mut rng, CTX_MAX)),
        };
        let ctx = ctx.as_deref();
        let sig = if i == 0 && policy.requires_auth() && a.auth_mode == AuthMode::Session {
            let start = Instant::now();
            let (sig, dialogs) = match key.sign_prompting(&msg, ctx, &auth, &reason, dialog_timeout) {
                Ok(r) => r,
                Err(e) => return not_authenticated(&e, policy),
            };
            run.covered += 1;
            run.authed_at = Some(Instant::now());
            let given = match dialogs {
                1 => "1 dialog".to_owned(),
                n => format!("{n} dialogs (the P-384 half needed one of its own)"),
            };
            auth_note = format!(
                "{given}, answered with the first signature ({}), dialogs then forbidden",
                format_duration(start.elapsed())
            );
            sig
        } else {
            match run.sign(&msg, ctx) {
                Ok((sig, took)) => {
                    run.sign_stats.push(took);
                    sig
                }
                Err(e) if i == 0 => return not_authenticated(&e, policy),
                Err(e) => {
                    let what = format!("signature {} of {}", i + 1, a.count);
                    return Ok(stopped(&run, &auth_note, &what, i, &e, policy));
                }
            }
        };
        run.verify_everywhere(&format!("signature {}", i + 1), &msg, ctx, &sig);

        if i % RESIGN_EVERY == RESIGN_EVERY - 1 {
            let (again, took) = match run.sign(&msg, ctx) {
                Ok(r) => r,
                Err(e) => {
                    let what = format!("the second signature of message {}", i + 1);
                    return Ok(stopped(&run, &auth_note, &what, i + 1, &e, policy));
                }
            };
            run.sign_stats.push(took);
            resigned += 1;
            let what = format!("message {}: signing it again gave the same bytes", i + 1);
            if !run.all_different(&what, &[&sig, &again]) {
                resigned_same += 1;
            }
            run.verify_everywhere(&format!("re-signature {}", i + 1), &msg, ctx, &again);
        }
        if (i + 1) % progress_step == 0 {
            eprintln!(
                "  {:>6}/{} signed and verified ({:.1} s; Secure Enclave p50 {})",
                i + 1,
                a.count,
                started.elapsed().as_secs_f64(),
                latency(&run.sign_stats, 0.5)
            );
        }
    }

    // Hedging: one fixed message, three signatures, all different, all valid.
    let fixed = b"pqse stress: the same message, signed three times";
    let failures_before = run.failures.len();
    let mut sigs = Vec::new();
    for k in 0..3 {
        let (s, took) = match run.sign(fixed, None) {
            Ok(r) => r,
            Err(e) => {
                return Ok(stopped(&run, &auth_note, &format!("hedging probe {} of 3", k + 1), a.count, &e, policy));
            }
        };
        run.sign_stats.push(took);
        run.verify_everywhere(&format!("hedging probe {}", k + 1), fixed, None, &s);
        sigs.push(s);
    }
    let valid = if run.failures.len() == failures_before { "all valid" } else { "NOT all valid" };
    let distinct = run.all_different(
        "hedging probe: two signatures of the same message are identical",
        &[&sigs[0], &sigs[1], &sigs[2]],
    );

    report(&run, &auth_note, a.count);
    let resign_note = match resigned {
        0 => String::new(),
        n => format!("; {n} message(s) signed twice: {} gave new bytes", n - resigned_same),
    };
    println!(
        "hedging: 3 signatures of one message: {}{resign_note}",
        match (distinct, kind) {
            (false, _) => "NOT all different".to_owned(),
            (true, KeyType::MlDsa87) => format!("all different, {valid}"),
            (true, KeyType::Composite) => format!("all different in both halves, {valid}"),
        }
    );
    invalidation_probe(&key, &auth, policy.requires_auth());

    if print_failures(&run) {
        return Ok(EXIT_FAIL);
    }
    if print_unchecked(&run) {
        return Ok(EXIT_ERROR);
    }
    println!(
        "\nPASS: {} signatures, each accepted by every implementation that could judge it.",
        a.count + resigned + 3
    );
    Ok(EXIT_OK)
}

/// Ends the run at a signature after the first that failed with `e` (`what` names it; `signed` of
/// the N messages were signed): says why, then the report and any problems found so far. Exit 1
/// if there were problems (a rejected signature outranks the stop). Otherwise 3 when the one
/// authentication no longer covered the signatures (`InteractionNotAllowed`: it expired, or the
/// screen was locked) or the Mac is locked; 2 for a key that needs no authentication (nothing
/// could expire) and for any other error.
fn stopped(run: &Run, auth_note: &str, what: &str, signed: usize, e: &SeError, policy: AccessPolicy) -> u8 {
    let half = e.half.map(|half| format!(" ({half} half)")).unwrap_or_default();
    let what = format!("{what}{half}");
    let code = match (e.kind, policy.requires_auth()) {
        (ErrorKind::Locked, true) => {
            println!("\nSTOPPED: {what} was refused [{}]: the Mac is locked.", e.code());
            EXIT_AUTH_EXPIRED
        }
        (ErrorKind::InteractionNotAllowed, true) => {
            println!(
                "\nSTOPPED: {what} needed a new authentication [{}]: the authentication expired, or the screen was \
                 locked.",
                e.code()
            );
            EXIT_AUTH_EXPIRED
        }
        (ErrorKind::Locked, false) => {
            println!("\nINCONCLUSIVE: {what} was refused [{}]: the Mac is locked.", e.code());
            EXIT_ERROR
        }
        (ErrorKind::InteractionNotAllowed, false) => {
            println!(
                "\nINCONCLUSIVE: {what} was refused [{}], although the key needs no authentication. Was the screen \
                 locked?",
                e.code()
            );
            EXIT_ERROR
        }
        _ => {
            println!("\nERROR: {what} failed: {e}");
            match (e.kind, policy.requires_auth()) {
                (ErrorKind::Timeout | ErrorKind::UserCanceled, true) => {
                    println!("No dialog was allowed at this point: one may have appeared anyway.")
                }
                (ErrorKind::Timeout, false) => println!(
                    "The key needs no authentication, so no dialog was involved: the Secure Enclave did not answer in \
                     time."
                ),
                _ => {}
            }
            print_se_error_detail(e);
            EXIT_ERROR
        }
    };
    if policy.requires_auth() {
        let since = run.authed_at.map(|t| format!(", in the {} since it was given", format_duration(t.elapsed())));
        println!("The one authentication covered {} signature(s){}.", run.covered, since.unwrap_or_default());
    }
    report(run, auth_note, signed);
    let failed = print_failures(run);
    print_unchecked(run);
    if failed { EXIT_FAIL } else { code }
}

/// Prints the problems found, if any; true if there were some.
fn print_failures(run: &Run) -> bool {
    if run.failures.is_empty() {
        return false;
    }
    println!("\nFAIL: {} problem(s):", run.failures.len());
    for f in run.failures.iter().take(20) {
        println!("  {f}");
    }
    if run.failures.len() > 20 {
        println!("  … and {} more", run.failures.len() - 20);
    }
    true
}

/// Prints the checks that could not run, if any; true if there were some. The run is then
/// inconclusive: those signatures were not checked by every implementation.
fn print_unchecked(run: &Run) -> bool {
    if run.unchecked.is_empty() {
        return false;
    }
    println!("\nINCONCLUSIVE: {} check(s) could not run:", run.unchecked.len());
    for u in run.unchecked.iter().take(5) {
        println!("  {u}");
    }
    if run.unchecked.len() > 5 {
        println!("  … and {} more", run.unchecked.len() - 5);
    }
    true
}

/// What `LAContext.invalidate()` does to the authentication: a measurement, not a pass
/// condition. The context forbids dialogs at this point (and an invalidated context cannot show
/// one), so the probe either signs, which means the authentication survived, or is refused.
/// Measured on macOS 27.2.1 with an ML-DSA-87 key: the invalidated context signed again in
/// 20–30 ms. With a composite key without authentication, both halves were refused (TK -2). The
/// halves are probed one by one.
fn invalidation_probe(key: &SeKey, auth: &AuthContext, requires_auth: bool) {
    auth.invalidate();
    let (mut notes, mut refused_with_auth) = (Vec::new(), false);
    for &half in key.key_type().halves() {
        let start = Instant::now();
        let result = key.sign_half(half, b"after invalidate", None, auth, Some(SILENT_TIMEOUT));
        let took = start.elapsed();
        let note = match (result, requires_auth) {
            (Ok(_), true) => {
                format!("STILL SIGNED, in {}: invalidate() did not end the authentication", format_duration(took))
            }
            (Err(e), true) => {
                refused_with_auth = true;
                format!("signing refused [{}]", e.code())
            }
            (Ok(_), false) => "still signs (the key needs no authentication)".to_owned(),
            (Err(e), false) => format!("refused [{}] (the key itself needs no authentication)", e.code()),
        };
        notes.push(match key.key_type() {
            KeyType::MlDsa87 => note,
            KeyType::Composite => format!("{half} half {note}"),
        });
    }
    let meaning = match key.key_type() {
        _ if !refused_with_auth => "",
        KeyType::MlDsa87 => ": the authentication ended with the context",
        KeyType::Composite => {
            " (a composite key without authentication is refused too, so this does not show that the authentication \
             ended)"
        }
    };
    println!("after invalidating the context: {}{meaning}", notes.join("; "));
}

fn report(run: &Run, auth_note: &str, signed: usize) {
    println!("\nauthentication: {auth_note}");
    println!("signatures: {signed}, with no further dialog (re-signatures and probes not counted)");
    let kind = run.key.key_type();
    let what = match kind {
        KeyType::MlDsa87 => "Secure Enclave signing",
        KeyType::Composite => "Secure Enclave signing, both halves",
    };
    if run.sign_stats.is_empty() {
        println!("{what}: no timed signatures");
    } else {
        println!("{what}: {}", run.sign_stats.summary());
    }
    let mut t = verifier_table(kind, &["accepted", "rejected", "unsupported", "panicked", "p50", "p95"]);
    for VerifierStats { half, id, latency: times, tally } in &run.verify_stats {
        let mut cells = verifier_cells(kind, *half, id);
        cells.extend([
            Cell::new(tally.accepted),
            Cell::new(tally.rejected),
            Cell::new(tally.unsupported),
            Cell::new(tally.panicked),
            Cell::new(latency(times, 0.5)),
            Cell::new(latency(times, 0.95)),
        ]);
        t.add_row(cells);
    }
    println!("{t}");
    if run.ctx_unsupported {
        let why = match kind {
            KeyType::MlDsa87 => "and the message had one",
            KeyType::Composite => "and the ML-DSA-87 half of a composite signature always has one",
        };
        println!(
            "(unsupported: the implementation's API takes no context string, {why}; p50 and p95 count only the \
             signatures it verified)"
        );
    }
}

/// A verification latency percentile for the table; "–" when the implementation verified
/// nothing.
fn latency(stats: &Stats, p: f64) -> String {
    if stats.is_empty() { "–".to_owned() } else { format_duration(stats.percentile(p)) }
}

/// Prints why the one authentication (or, for a key that needs none, the first signature) did
/// not happen; exit 1 for a refusal, error otherwise.
fn not_authenticated(e: &SeError, policy: AccessPolicy) -> Result<u8> {
    let what = if policy.requires_auth() { "authentication" } else { "first signature" };
    if is_refusal(e.kind) {
        match policy.requires_auth() {
            true => println!("Not authenticated: {e}"),
            false => println!("Not signed: {e}"),
        }
        print_se_error_detail(e);
        return Ok(EXIT_FAIL);
    }
    Err(anyhow::Error::new(e.clone()).context(what))
}

fn random_bytes(rng: &mut ChaCha20Rng, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rng.fill(&mut v[..]);
    v
}

/// Keeps the display (and so the Mac's unlocked state) and the system awake until pqse exits.
fn keep_awake() {
    let _ = Command::new("/usr/bin/caffeinate")
        .args(["-d", "-i", "-w", &std::process::id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
