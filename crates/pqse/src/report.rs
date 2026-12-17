//! Terminal output: verification tables and timing statistics.

use std::time::{Duration, Instant};

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Cell, Color, ContentArrangement, Table};
use pq_backends::common::{Info, Verdict};
use pq_backends::composite::{Half, LABEL, Parts};
use pq_backends::mldsa87::verify_caught;
use pqse::adapters::Verifiers;
use pqse::key::KeyType;

/// A table in the house style.
pub fn new_table(header: &[&str]) -> Table {
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED).set_content_arrangement(ContentArrangement::Dynamic).set_header(header.to_vec());
    t
}

/// One verifier's verdict on one signature, or on one half of a composite signature.
pub struct VerifyRow {
    pub half: Half,
    pub id: &'static str,
    pub version: &'static str,
    pub lineage: &'static str,
    /// Whether the implementation's API can take this input at all (aws-lc takes no context
    /// string, so neither the ML-DSA-87 half of a composite signature).
    pub expressible: bool,
    pub verdict: Verdict,
    pub elapsed: Duration,
}

/// Gives the signature to every verifier. Of a composite signature each verifier judges the half it
/// knows; the rows of the ML-DSA-87 half come first.
pub fn run_verifiers(
    kind: KeyType,
    verifiers: &Verifiers,
    pk: &[u8],
    msg: &[u8],
    ctx: Option<&[u8]>,
    sig: &[u8],
) -> Vec<VerifyRow> {
    let row = |half, info: &Info, expressible, judge: &dyn Fn() -> Verdict| {
        let start = Instant::now();
        let verdict = judge();
        let elapsed = start.elapsed();
        VerifyRow { half, id: info.id, version: info.version, lineage: info.lineage, expressible, verdict, elapsed }
    };
    if kind == KeyType::MlDsa87 {
        let judge = |v| verify_caught(v, pk, msg, ctx, sig);
        return (verifiers.mldsa.iter())
            .map(|v| row(Half::MlDsa87, v.info(), v.ctx_support().allows(ctx), &|| judge(v.as_ref())))
            .collect();
    }
    let parts = Parts::new(pk, msg, ctx, sig);
    let mldsa = verifiers.mldsa.iter().map(|v| {
        let expressible = v.ctx_support().allows(Some(&LABEL[..]));
        row(Half::MlDsa87, v.info(), expressible, &|| parts.verify_mldsa(v.as_ref()))
    });
    let p384 = verifiers.p384.iter().map(|v| row(Half::P384, v.info(), true, &|| parts.verify_p384(v.as_ref())));
    mldsa.chain(p384).collect()
}

/// Verdict counts.
#[derive(Debug, Default, Clone, Copy)]
pub struct Tally {
    pub accepted: usize,
    pub rejected: usize,
    pub unsupported: usize,
    pub panicked: usize,
}

impl Tally {
    /// The verdicts on each half of a signature (an ML-DSA-87 signature counts as one half). A half
    /// no verifier looked at is there too, with nothing counted.
    pub fn by_half(kind: KeyType, rows: &[VerifyRow]) -> Vec<(Half, Tally)> {
        let of = |half| {
            let mut t = Tally::default();
            rows.iter().filter(|r| r.half == half).for_each(|r| t.add(&r.verdict));
            (half, t)
        };
        kind.halves().iter().map(|&half| of(half)).collect()
    }

    pub fn add(&mut self, v: &Verdict) {
        match v {
            Verdict::Accept => self.accepted += 1,
            Verdict::Reject(_) => self.rejected += 1,
            Verdict::Unsupported(_) => self.unsupported += 1,
            Verdict::Panic(_) => self.panicked += 1,
        }
    }

    /// The implementations that could judge the signature.
    pub fn judged(&self) -> usize {
        self.accepted + self.rejected + self.panicked
    }

    /// Every implementation that could judge the signature accepted it (and one at least could).
    pub fn all_accept(&self) -> bool {
        self.accepted > 0 && self.accepted == self.judged()
    }
}

pub fn verdict_cell(v: &Verdict) -> Cell {
    let color = match v {
        Verdict::Accept => Color::Green,
        Verdict::Reject(_) | Verdict::Panic(_) => Color::Red,
        Verdict::Unsupported(_) => Color::Yellow,
    };
    Cell::new(v.label()).fg(color)
}

pub fn print_verify_table(kind: KeyType, rows: &[VerifyRow]) {
    let mut t = verifier_table(kind, &["implementation", "lineage", "verdict", "detail", "time"]);
    for r in rows {
        let mut cells = verifier_cells(kind, r.half, r.id);
        cells.extend([
            Cell::new(r.version),
            Cell::new(r.lineage),
            verdict_cell(&r.verdict),
            Cell::new(r.verdict.reason()),
            Cell::new(format_duration(r.elapsed)),
        ]);
        t.add_row(cells);
    }
    println!("{t}");
}

/// A table with a row for each verifier, and for a composite key a column that names the half.
pub fn verifier_table(kind: KeyType, columns: &[&str]) -> Table {
    let first: &[&str] = match kind {
        KeyType::MlDsa87 => &["verifier"],
        KeyType::Composite => &["half", "verifier"],
    };
    new_table(&[first, columns].concat())
}

/// The first cells of a row in a [`verifier_table`].
pub fn verifier_cells(kind: KeyType, half: Half, id: &str) -> Vec<Cell> {
    match kind {
        KeyType::MlDsa87 => vec![Cell::new(id)],
        KeyType::Composite => vec![Cell::new(half), Cell::new(id)],
    }
}

pub fn format_duration(d: Duration) -> String {
    let us = d.as_secs_f64() * 1e6;
    if us < 1_000.0 {
        format!("{us:.0} µs")
    } else if us < 1_000_000.0 {
        format!("{:.1} ms", us / 1e3)
    } else {
        format!("{:.2} s", us / 1e6)
    }
}

/// Latency samples.
#[derive(Default)]
pub struct Stats(Vec<Duration>);

impl Stats {
    pub fn push(&mut self, d: Duration) {
        self.0.push(d);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Nearest-rank percentile, `p` in 0..=1.
    pub fn percentile(&self, p: f64) -> Duration {
        let mut v = self.0.clone();
        v.sort();
        match v.len() {
            0 => Duration::ZERO,
            n => v[((n - 1) as f64 * p).round() as usize],
        }
    }

    pub fn mean(&self) -> Duration {
        match self.0.len() {
            0 => Duration::ZERO,
            n => self.0.iter().sum::<Duration>() / n as u32,
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "p50 {}, p95 {}, max {}, mean {} (n={})",
            format_duration(self.percentile(0.5)),
            format_duration(self.percentile(0.95)),
            format_duration(self.percentile(1.0)),
            format_duration(self.mean()),
            self.len()
        )
    }
}
