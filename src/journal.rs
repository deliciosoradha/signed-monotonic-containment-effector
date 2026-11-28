use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Append-only journal event kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JournalKind {
    Apply,
    Revert,
}

/// Single append-only containment journal record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JournalEntry {
    pub kind: JournalKind,
    pub order_id: String,
    pub ts: f64,
    pub primitive: String,
    pub target: String,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub expires_at: f64,
    #[serde(default)]
    pub blast_radius: usize,
    #[serde(default)]
    pub state_hash: String,
}

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Storage backend abstraction for append-only containment journals.
pub trait Journal: Send + Sync {
    fn append(&self, entry: &JournalEntry) -> std::io::Result<()>;
    fn all_entries(&self) -> std::io::Result<Vec<JournalEntry>>;
    fn open_orders(&self) -> std::io::Result<Vec<JournalEntry>>;
    fn flap(
        &self,
        target: &str,
        primitive: &str,
        window_secs: i64,
        threshold: usize,
    ) -> std::io::Result<bool>;
    fn already_applied(&self, order_id: &str, target: &str) -> std::io::Result<bool>;
    fn orders_last_hour(&self) -> std::io::Result<usize>;
    fn open_cumulative_radius(&self) -> std::io::Result<usize>;
}

fn filter_open_orders(entries: Vec<JournalEntry>) -> Vec<JournalEntry> {
    let mut reverted: HashSet<String> = HashSet::new();
    for e in &entries {
        if e.kind == JournalKind::Revert {
            reverted.insert(e.order_id.clone());
        }
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let now = now_secs();
    for e in entries {
        if e.kind == JournalKind::Apply
            && !reverted.contains(&e.order_id)
            && !seen.contains(&e.order_id)
            && e.expires_at > now
        {
            seen.insert(e.order_id.clone());
            out.push(e);
        }
    }
    out
}

fn count_flaps(
    entries: &[JournalEntry],
    target: &str,
    primitive: &str,
    window_secs: i64,
    threshold: usize,
) -> bool {
    let t0 = now_secs() - window_secs as f64;
    let applies = entries
        .iter()
        .filter(|e| {
            e.ts > t0
                && e.target == target
                && e.primitive == primitive
                && e.kind == JournalKind::Apply
        })
        .count();
    applies >= threshold
}

fn count_orders_last_hour(entries: Vec<JournalEntry>) -> usize {
    let t0 = now_secs() - 3600.0;
    let mut seen: HashSet<String> = HashSet::new();
    for e in entries {
        if e.kind == JournalKind::Apply && e.ts > t0 {
            seen.insert(e.order_id);
        }
    }
    seen.len()
}

fn sum_open_radius(open: Vec<JournalEntry>) -> usize {
    let mut seen: HashSet<String> = HashSet::new();
    let mut total = 0usize;
    for e in open {
        if seen.insert(e.order_id.clone()) {
            total += e.blast_radius;
        }
    }
    total
}

/// Durable append-only JSONL journal synchronized via `sync_data`.
#[derive(Debug, Clone)]
pub struct JsonlJournal {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl JsonlJournal {
    pub fn new<P: Into<PathBuf>>(path: P) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_parent(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        Ok(())
    }

    fn read_all_inner(&self) -> std::io::Result<Vec<JournalEntry>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let f = File::open(&self.path)?;
        let reader = BufReader::new(f);
        let mut out = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<JournalEntry>(line) {
                out.push(entry);
            }
        }
        Ok(out)
    }
}

impl Journal for JsonlJournal {
    fn append(&self, entry: &JournalEntry) -> std::io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_parent()?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writeln!(f, "{line}")?;
        f.sync_data()?;
        Ok(())
    }

    fn all_entries(&self) -> std::io::Result<Vec<JournalEntry>> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.read_all_inner()
    }

    fn open_orders(&self) -> std::io::Result<Vec<JournalEntry>> {
        Ok(filter_open_orders(self.all_entries()?))
    }

    fn flap(
        &self,
        target: &str,
        primitive: &str,
        window_secs: i64,
        threshold: usize,
    ) -> std::io::Result<bool> {
        let entries = self.all_entries()?;
        Ok(count_flaps(&entries, target, primitive, window_secs, threshold))
    }

    fn already_applied(&self, order_id: &str, target: &str) -> std::io::Result<bool> {
        let open = self.open_orders()?;
        Ok(open
            .iter()
            .any(|e| e.order_id == order_id && e.target == target))
    }

    fn orders_last_hour(&self) -> std::io::Result<usize> {
        Ok(count_orders_last_hour(self.all_entries()?))
    }

    fn open_cumulative_radius(&self) -> std::io::Result<usize> {
        Ok(sum_open_radius(self.open_orders()?))
    }
}

/// Convenience anti-flap trait over any `Journal`.
pub trait FlapCheck: Send + Sync {
    fn is_flapping(&self, target: &str, primitive: &str) -> std::io::Result<bool>;
}

impl<T: Journal + ?Sized> FlapCheck for T {
    fn is_flapping(&self, target: &str, primitive: &str) -> std::io::Result<bool> {
        self.flap(
            target,
            primitive,
            crate::catalog::FLAP_WINDOW_SECS,
            crate::catalog::FLAP_THRESHOLD,
        )
    }
}

/// In-memory append-only journal for offline tests and simulations.
#[derive(Debug, Default, Clone)]
pub struct MemoryJournal {
    entries: Arc<Mutex<Vec<JournalEntry>>>,
}

impl MemoryJournal {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Journal for MemoryJournal {
    fn append(&self, entry: &JournalEntry) -> std::io::Result<()> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(entry.clone());
        Ok(())
    }

    fn all_entries(&self) -> std::io::Result<Vec<JournalEntry>> {
        Ok(self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone())
    }

    fn open_orders(&self) -> std::io::Result<Vec<JournalEntry>> {
        Ok(filter_open_orders(self.all_entries()?))
    }

    fn flap(
        &self,
        target: &str,
        primitive: &str,
        window_secs: i64,
        threshold: usize,
    ) -> std::io::Result<bool> {
        let entries = self.all_entries()?;
        Ok(count_flaps(&entries, target, primitive, window_secs, threshold))
    }

    fn already_applied(&self, order_id: &str, target: &str) -> std::io::Result<bool> {
        Ok(self
            .open_orders()?
            .iter()
            .any(|e| e.order_id == order_id && e.target == target))
    }

    fn orders_last_hour(&self) -> std::io::Result<usize> {
        Ok(count_orders_last_hour(self.all_entries()?))
    }

    fn open_cumulative_radius(&self) -> std::io::Result<usize> {
        Ok(sum_open_radius(self.open_orders()?))
    }
}
