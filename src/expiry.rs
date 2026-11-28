use crate::adapter::Adapter;
use crate::catalog::primitive;
use crate::journal::{now_secs, Journal, JournalEntry, JournalKind};
use std::collections::{HashMap, HashSet};

/// Sweeps expired containment orders: reverts reversible primitives via their adapter
/// and appends corresponding `Revert` entries to the journal.
pub fn sweep(journal: &dyn Journal, adapters: &HashMap<String, Box<dyn Adapter>>) -> usize {
    let Ok(entries) = journal.all_entries() else {
        return 0;
    };
    let now = now_secs();
    let mut reverted: HashSet<(String, String)> = HashSet::new();
    for e in &entries {
        if e.kind == JournalKind::Revert {
            reverted.insert((e.order_id.clone(), e.target.clone()));
        }
    }
    let mut to_close: Vec<JournalEntry> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for e in entries {
        if e.kind == JournalKind::Apply
            && e.expires_at <= now
            && !reverted.contains(&(e.order_id.clone(), e.target.clone()))
            && seen.insert((e.order_id.clone(), e.target.clone()))
        {
            to_close.push(e);
        }
    }
    let mut count = 0usize;
    for entry in to_close {
        let Some(prim) = primitive(&entry.primitive) else {
            continue;
        };
        if prim.reversible {
            if let Some(adapter) = adapters.get(&entry.primitive) {
                let _ = adapter.revert(&entry.target, &entry.data);
            }
        }
        let revert_entry = JournalEntry {
            kind: JournalKind::Revert,
            order_id: entry.order_id.clone(),
            ts: now_secs(),
            primitive: entry.primitive.clone(),
            target: entry.target.clone(),
            data: serde_json::Value::Null,
            expires_at: 0.0,
            blast_radius: 0,
            state_hash: entry.state_hash.clone(),
        };
        let _ = journal.append(&revert_entry);
        count += 1;
    }
    count
}
