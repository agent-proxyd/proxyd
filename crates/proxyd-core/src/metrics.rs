//! Small Prometheus text format registry.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard};

/// Content type for Prometheus text format responses.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Metric kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricKind {
    /// Monotonic counter.
    Counter,
    /// Gauge value.
    Gauge,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One labeled metric family.
#[derive(Debug)]
pub struct MetricVec {
    name: &'static str,
    help: &'static str,
    kind: MetricKind,
    label_names: &'static [&'static str],
    samples: Mutex<BTreeMap<Vec<String>, f64>>,
}

impl MetricVec {
    /// Build one metric family.
    pub fn new(
        name: &'static str,
        help: &'static str,
        kind: MetricKind,
        label_names: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            help,
            kind,
            label_names,
            samples: Mutex::new(BTreeMap::new()),
        }
    }

    /// Add one to one sample.
    pub fn inc(&self, labels: &[&str]) {
        self.add(labels, 1.0);
    }

    /// Add one amount to one sample.
    pub fn inc_by(&self, labels: &[&str], amount: u64) {
        self.add(labels, amount as f64);
    }

    /// Set one gauge sample.
    pub fn set(&self, labels: &[&str], value: f64) {
        if !value.is_finite() || labels.len() != self.label_names.len() {
            return;
        }
        let key = self.key(labels);
        let mut samples = lock(&self.samples);
        samples.insert(key, value);
    }

    fn add(&self, labels: &[&str], value: f64) {
        if !value.is_finite() || labels.len() != self.label_names.len() {
            return;
        }
        let key = self.key(labels);
        let mut samples = lock(&self.samples);
        let sample = samples.entry(key).or_insert(0.0);
        *sample += value;
    }

    fn key(&self, labels: &[&str]) -> Vec<String> {
        labels.iter().map(|value| (*value).to_string()).collect()
    }

    fn render(&self, out: &mut String) {
        let _ = writeln!(out, "# HELP {} {}", self.name, escape_help(self.help));
        let kind = match self.kind {
            MetricKind::Counter => "counter",
            MetricKind::Gauge => "gauge",
        };
        let _ = writeln!(out, "# TYPE {} {kind}", self.name);
        let samples = lock(&self.samples);
        for (values, value) in samples.iter() {
            let _ = write!(out, "{}", self.name);
            if !self.label_names.is_empty() {
                let _ = write!(out, "{{");
                for (index, (label, label_value)) in
                    self.label_names.iter().zip(values.iter()).enumerate()
                {
                    if index > 0 {
                        let _ = write!(out, ",");
                    }
                    let _ = write!(out, "{}=\"{}\"", label, escape_label_value(label_value));
                }
                let _ = write!(out, "}}");
            }
            let _ = writeln!(out, " {}", render_value(*value));
        }
    }
}

/// Registry of metric families for one service.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    families: Vec<Arc<MetricVec>>,
}

impl MetricsRegistry {
    /// Build an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one counter family and return its handle.
    pub fn counter_vec(
        &mut self,
        name: &'static str,
        help: &'static str,
        label_names: &'static [&'static str],
    ) -> Arc<MetricVec> {
        self.register(MetricVec::new(name, help, MetricKind::Counter, label_names))
    }

    /// Add one gauge family and return its handle.
    pub fn gauge_vec(
        &mut self,
        name: &'static str,
        help: &'static str,
        label_names: &'static [&'static str],
    ) -> Arc<MetricVec> {
        self.register(MetricVec::new(name, help, MetricKind::Gauge, label_names))
    }

    /// Render all families in Prometheus text format.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for family in &self.families {
            family.render(&mut out);
        }
        out
    }

    fn register(&mut self, family: MetricVec) -> Arc<MetricVec> {
        let handle = Arc::new(family);
        self.families.push(Arc::clone(&handle));
        handle
    }
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_help(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\n', "\\n")
}

fn render_value(value: f64) -> String {
    if value == 0.0 {
        "0".to_string()
    } else if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{value:.0}")
    } else {
        format!("{value}")
    }
}
