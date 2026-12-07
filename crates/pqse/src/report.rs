//! Terminal output: verification tables and timing statistics.

use std::time::{Duration, Instant};

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Cell, Color, ContentArrangement, Table};
use pq_backends::mldsa87::{Verdict, Verifier, verify_caught};

/// A table in the house style.
pub fn new_table(header: &[&str]) -> Table {
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED).set_content_arrangement(ContentArrangement::Dynamic).set_header(header.to_vec());
    t
}

/// One verifier's verdict on one signature.
pub struct VerifyRow {
    pub id: &'static str,
    pub version: &'static str,
    pub lineage: &'static str,
    pub verdict: Verdict,
    pub elapsed: Duration,
}

pub fn run_verifiers(
    verifiers: &[Box<dyn Verifier>],
    pk: &[u8],
    msg: &[u8],
    ctx: Option<&[u8]>,
    sig: &[u8],
) -> Vec<VerifyRow> {
    verifiers
        .iter()
        .map(|v| {
            let start = Instant::now();
            let verdict = verify_caught(v.as_ref(), pk, msg, ctx, sig);
            let elapsed = start.elapsed();
            let info = v.info();
            VerifyRow { id: info.id, version: info.version, lineage: info.lineage, verdict, elapsed }
        })
        .collect()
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
    pub fn of(rows: &[VerifyRow]) -> Self {
        let mut t = Tally::default();
        for r in rows {
            t.add(&r.verdict);
        }
        t
    }

    pub fn add(&mut self, v: &Verdict) {
        match v {
            Verdict::Accept => self.accepted += 1,
            Verdict::Reject(_) => self.rejected += 1,
            Verdict::Unsupported(_) => self.unsupported += 1,
            Verdict::Panic(_) => self.panicked += 1,
        }
    }

    /// Every implementation that could judge the signature accepted it (and one at least could).
    pub fn all_accept(&self) -> bool {
        self.accepted > 0 && self.rejected == 0 && self.panicked == 0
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

pub fn print_verify_table(rows: &[VerifyRow]) {
    let mut t = new_table(&["verifier", "implementation", "lineage", "verdict", "detail", "time"]);
    for r in rows {
        t.add_row(vec![
            Cell::new(r.id),
            Cell::new(r.version),
            Cell::new(r.lineage),
            verdict_cell(&r.verdict),
            Cell::new(r.verdict.reason()),
            Cell::new(format_duration(r.elapsed)),
        ]);
    }
    println!("{t}");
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
