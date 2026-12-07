//! `pqse stress`: one authentication, then many signatures, each verified by CryptoKit and the
//! five Rust implementations (`--openssl` adds the OpenSSL command line).
//!
//! After the authentication the context is switched to "no dialogs": if the system wanted to
//! ask again, the next signature fails with `InteractionNotAllowed` instead (exit 3), so a run
//! that completes proves "one authentication, N signatures, no further prompts". What a locked
//! screen does to such a run is not measured: no authenticated `stress` run was tried with the
//! screen locked. Of two keys without authentication, the `when-unlocked` one failed with the
//! same error (OSStatus -25308) and the `after-first-unlock` one kept signing.
//!
//! At the end the context is invalidated and used once more, to show whether that ends the
//! authentication (a measurement, reported but not part of PASS/FAIL).

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use comfy_table::Cell;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;

use pq_backends::mldsa87::{Verdict, Verifier, verify_caught};
use pq_backends::{CTX_MAX, SIG_LEN};
use pqse::apple::{AccessPolicy, AuthContext, ErrorKind, MAX_MESSAGE_LEN, SeError, SeMlDsa87Key};

use super::sign::{SILENT_TIMEOUT, is_refusal};
use super::{
    EXIT_AUTH_EXPIRED, EXIT_ERROR, EXIT_FAIL, EXIT_OK, Global, print_se_error_detail, select_verifiers,
    warn_if_debug_build,
};
use crate::report::{Stats, Tally, format_duration, new_table};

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

    /// Also verify with the OpenSSL command line (one process per signature: slow)
    #[arg(long)]
    openssl: bool,
}

/// Re-sign every this many messages, to check that signing is randomized.
const RESIGN_EVERY: usize = 50;

struct Run<'a> {
    key: &'a SeMlDsa87Key,
    auth: &'a AuthContext,
    verifiers: &'a [Box<dyn Verifier>],
    sign_stats: Stats,
    verify_stats: Vec<(Stats, Tally)>,
    failures: Vec<String>,
    /// Checks that could not run for a reason other than the input (for example, the OpenSSL
    /// command line did not start): the signature was not checked there.
    unchecked: Vec<String>,
    /// Whether an implementation could not take a context string (aws-lc).
    ctx_unsupported: bool,
    /// Signatures made so far, re-signatures and hedging probes included.
    covered: usize,
    /// When the one authentication was given (for a key that needs one).
    authed_at: Option<Instant>,
}

impl Run<'_> {
    fn sign(
        &mut self,
        msg: &[u8],
        ctx: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(Box<[u8; SIG_LEN]>, Duration), SeError> {
        let start = Instant::now();
        let sig = self.key.sign(msg, ctx, self.auth, Some(timeout))?;
        self.covered += 1;
        Ok((sig, start.elapsed()))
    }

    fn verify_everywhere(&mut self, what: &str, msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) {
        for (v, (stats, tally)) in self.verifiers.iter().zip(self.verify_stats.iter_mut()) {
            let start = Instant::now();
            let verdict = verify_caught(v.as_ref(), self.key.public_key(), msg, ctx, sig);
            // Only real verifications count for the latency: an input the implementation cannot
            // take (aws-lc and a context) returns at once.
            if !matches!(verdict, Verdict::Unsupported(_)) {
                stats.push(start.elapsed());
            }
            tally.add(&verdict);
            match &verdict {
                Verdict::Accept => {}
                // An input the implementation's API cannot take: not judged.
                Verdict::Unsupported(_) if !v.ctx_support().allows(ctx) => self.ctx_unsupported = true,
                Verdict::Unsupported(why) => {
                    self.unchecked.push(format!("{what}: {} could not check it: {why}", v.info().id))
                }
                _ => self.failures.push(format!("{what}: {} {}: {}", v.info().id, verdict.label(), verdict.reason())),
            }
        }
    }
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
    let verifiers = select_verifiers(&a.only, a.openssl)?;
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
    let ids: Vec<&str> = verifiers.iter().map(|v| v.info().id).collect();
    println!("each signature is verified by: {}", ids.join(", "));

    let reason = a
        .reason
        .clone()
        .unwrap_or_else(|| format!("sign {} test messages with ML-DSA-87 key '{}' (pqse stress)", a.count, a.label));
    let auth = match policy.requires_auth() {
        true => AuthContext::prompting(&reason),
        false => AuthContext::non_interactive(),
    };
    let dialog_timeout = Duration::from_secs(a.timeout);
    let mut run = Run {
        key: &key,
        auth: &auth,
        verifiers: &verifiers,
        sign_stats: Stats::default(),
        verify_stats: verifiers.iter().map(|_| Default::default()).collect(),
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
        let prompts = i == 0 && policy.requires_auth() && a.auth_mode == AuthMode::Session;
        let (sig, took) = match run.sign(&msg, ctx, if prompts { dialog_timeout } else { SILENT_TIMEOUT }) {
            Ok(r) => r,
            Err(e) if i == 0 => return not_authenticated(&e, policy),
            Err(e) => {
                return Ok(stopped(&run, &auth_note, &format!("signature {} of {}", i + 1, a.count), i, &e, policy));
            }
        };
        if prompts {
            auth.set_non_interactive(true);
            run.authed_at = Some(Instant::now());
            auth_note = format!(
                "1 dialog, answered with the first signature ({}), dialogs then forbidden",
                format_duration(took)
            );
        } else {
            run.sign_stats.push(took);
        }
        run.verify_everywhere(&format!("signature {}", i + 1), &msg, ctx, sig.as_slice());

        if i % RESIGN_EVERY == RESIGN_EVERY - 1 {
            let (again, took) = match run.sign(&msg, ctx, SILENT_TIMEOUT) {
                Ok(r) => r,
                Err(e) => {
                    let what = format!("the second signature of message {}", i + 1);
                    return Ok(stopped(&run, &auth_note, &what, i + 1, &e, policy));
                }
            };
            run.sign_stats.push(took);
            resigned += 1;
            if again == sig {
                resigned_same += 1;
                run.failures.push(format!("message {}: signing it again gave the same bytes", i + 1));
            }
            run.verify_everywhere(&format!("re-signature {}", i + 1), &msg, ctx, again.as_slice());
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
    let mut sigs = Vec::new();
    for k in 0..3 {
        let (s, took) = match run.sign(fixed, None, SILENT_TIMEOUT) {
            Ok(r) => r,
            Err(e) => {
                return Ok(stopped(&run, &auth_note, &format!("hedging probe {} of 3", k + 1), a.count, &e, policy));
            }
        };
        run.sign_stats.push(took);
        run.verify_everywhere(&format!("hedging probe {}", k + 1), fixed, None, s.as_slice());
        sigs.push(s);
    }
    let distinct = (sigs[0] != sigs[1]) && (sigs[0] != sigs[2]) && (sigs[1] != sigs[2]);
    if !distinct {
        run.failures.push("hedging probe: two signatures of the same message are identical".to_owned());
    }

    report(&run, &auth_note, a.count);
    let resign_note = match resigned {
        0 => String::new(),
        n => format!("; {n} message(s) signed twice: {} gave new bytes", n - resigned_same),
    };
    println!(
        "hedging: 3 signatures of one message: {}{resign_note}",
        if distinct { "all different, all valid" } else { "NOT all different" }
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
/// Measured on macOS 27.2.1: the invalidated context signed again in 20–30 ms.
fn invalidation_probe(key: &SeMlDsa87Key, auth: &AuthContext, requires_auth: bool) {
    auth.invalidate();
    let start = Instant::now();
    let result = key.sign(b"after invalidate", None, auth, Some(SILENT_TIMEOUT));
    let took = start.elapsed();
    let note = match (result, requires_auth) {
        (Ok(_), true) => {
            format!("STILL SIGNED, in {}: invalidate() did not end the authentication", format_duration(took))
        }
        (Err(e), true) => format!("signing refused [{}]: the authentication ended with the context", e.code()),
        (Ok(_), false) => "still signs (the key needs no authentication)".to_owned(),
        (Err(e), false) => format!("refused [{}] (the key itself needs no authentication)", e.code()),
    };
    println!("after invalidating the context: {note}");
}

fn report(run: &Run, auth_note: &str, signed: usize) {
    println!("\nauthentication: {auth_note}");
    println!("signatures: {signed}, with no further dialog (re-signatures and probes not counted)");
    if run.sign_stats.is_empty() {
        println!("Secure Enclave signing: no timed signatures");
    } else {
        println!("Secure Enclave signing: {}", run.sign_stats.summary());
    }
    let mut t = new_table(&["verifier", "accepted", "rejected", "unsupported", "panicked", "p50", "p95"]);
    for (v, (stats, tally)) in run.verifiers.iter().zip(&run.verify_stats) {
        t.add_row(vec![
            Cell::new(v.info().id),
            Cell::new(tally.accepted),
            Cell::new(tally.rejected),
            Cell::new(tally.unsupported),
            Cell::new(tally.panicked),
            Cell::new(latency(stats, 0.5)),
            Cell::new(latency(stats, 0.95)),
        ]);
    }
    println!("{t}");
    if run.ctx_unsupported {
        println!(
            "(unsupported: the implementation's API takes no context string, and the message had one; \
             p50 and p95 count only the signatures it verified)"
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
