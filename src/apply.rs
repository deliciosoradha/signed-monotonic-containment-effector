use crate::adapter::Adapter;
use crate::catalog::{
    primitive, FLAP_THRESHOLD, FLAP_WINDOW_SECS, MAX_CUMULATIVE_RADIUS, MAX_ORDERS_PER_HOUR,
    MONOTONIC,
};
use crate::journal::{now_secs, Journal, JournalEntry, JournalKind};
use crate::order::Order;
use crate::sign::{verify_order_signature, PublicKey, SignatureError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    Signature(SignatureError),
    Stale,
    UnknownPrimitive(String),
    NotMonotonic(String),
    Radius { got: usize, max: usize },
    RateLimited,
    CumulativeRadius { got: usize, max: usize },
    Flap(String),
    TtlOutOfRange { ttl: i64, min: i64, max: i64 },
    Journal(String),
    Adapter(String),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(e) => write!(f, "signature: {e}"),
            Self::Stale => write!(f, "stale order"),
            Self::UnknownPrimitive(p) => write!(f, "unknown primitive: {p}"),
            Self::NotMonotonic(p) => write!(f, "primitive not monotonic: {p}"),
            Self::Radius { got, max } => write!(f, "radius {got} exceeds max {max}"),
            Self::RateLimited => write!(f, "rate limit exceeded (30/h)"),
            Self::CumulativeRadius { got, max } => {
                write!(f, "cumulative radius {got} exceeds max {max}")
            }
            Self::Flap(t) => write!(f, "flap detected for target {t}; hold for human review"),
            Self::TtlOutOfRange { ttl, min, max } => {
                write!(f, "ttl {ttl} outside [{min}, {max}]")
            }
            Self::Journal(s) => write!(f, "journal error: {s}"),
            Self::Adapter(s) => write!(f, "adapter error: {s}"),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<SignatureError> for ApplyError {
    fn from(e: SignatureError) -> Self {
        Self::Signature(e)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum TargetOutcome {
    Ok { target: String, ok: bool },
    Skip { target: String, skip: String },
    Fail { target: String, fail: String },
    Would { target: String, would: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApplyResult {
    pub ok: bool,
    pub results: Vec<TargetOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// Applies a signed monotonic containment order in strict fail-closed validation order:
/// signature -> staleness -> catalog membership -> monotonicity -> per-primitive radius ->
/// TTL range -> hourly rate limit -> cumulative blast radius -> per-target anti-flap ->
/// idempotency & precheck -> adapter apply (or dry-run) -> append-only journal entry.
pub fn apply_order(
    order: &Order,
    pubkey: &PublicKey,
    adapters: &HashMap<String, Box<dyn Adapter>>,
    journal: &dyn Journal,
    dry: bool,
) -> Result<ApplyResult, ApplyError> {
    verify_order_signature(order, pubkey)?;

    let now = now_secs() as i64;
    if order.issued_at_epoch > 0 && now - order.issued_at_epoch > order.stale_after_s {
        return Err(ApplyError::Stale);
    }

    let prim = primitive(&order.primitive)
        .ok_or_else(|| ApplyError::UnknownPrimitive(order.primitive.clone()))?;

    if !MONOTONIC().contains(order.primitive.as_str()) {
        return Err(ApplyError::NotMonotonic(order.primitive.clone()));
    }

    if order.targets.len() > prim.max_radius {
        return Err(ApplyError::Radius {
            got: order.targets.len(),
            max: prim.max_radius,
        });
    }

    if order.ttl_s < prim.ttl_min_s || order.ttl_s > prim.ttl_max_s {
        return Err(ApplyError::TtlOutOfRange {
            ttl: order.ttl_s,
            min: prim.ttl_min_s,
            max: prim.ttl_max_s,
        });
    }

    let last_hour = journal
        .orders_last_hour()
        .map_err(|e| ApplyError::Journal(e.to_string()))?;
    if last_hour >= MAX_ORDERS_PER_HOUR {
        return Err(ApplyError::RateLimited);
    }

    let cumulative = journal
        .open_cumulative_radius()
        .map_err(|e| ApplyError::Journal(e.to_string()))?;
    if cumulative + order.targets.len() > MAX_CUMULATIVE_RADIUS {
        return Err(ApplyError::CumulativeRadius {
            got: cumulative + order.targets.len(),
            max: MAX_CUMULATIVE_RADIUS,
        });
    }

    for t in &order.targets {
        let flapping = journal
            .flap(t, &order.primitive, FLAP_WINDOW_SECS, FLAP_THRESHOLD)
            .map_err(|e| ApplyError::Journal(e.to_string()))?;
        if flapping {
            return Err(ApplyError::Flap(t.clone()));
        }
    }

    let adapter = adapters
        .get(&order.primitive)
        .ok_or_else(|| ApplyError::Adapter(format!("no adapter for {}", order.primitive)))?;

    let mut results = Vec::new();
    for t in &order.targets {
        let already = journal
            .already_applied(&order.order_id, t)
            .map_err(|e| ApplyError::Journal(e.to_string()))?;
        if already {
            results.push(TargetOutcome::Skip {
                target: t.clone(),
                skip: "already applied".into(),
            });
            continue;
        }

        let (ok, why) = adapter.precheck(t);
        if !ok {
            results.push(TargetOutcome::Skip {
                target: t.clone(),
                skip: why,
            });
            continue;
        }

        if dry {
            results.push(TargetOutcome::Would {
                target: t.clone(),
                would: order.primitive.clone(),
            });
            continue;
        }

        match adapter.apply(t, order.params.as_ref()) {
            Ok(data) => {
                let entry = JournalEntry {
                    kind: JournalKind::Apply,
                    order_id: order.order_id.clone(),
                    ts: now_secs(),
                    primitive: order.primitive.clone(),
                    target: t.clone(),
                    data,
                    expires_at: now_secs() + order.ttl_s as f64,
                    blast_radius: order.targets.len(),
                    state_hash: order.state_hash.clone(),
                };
                journal
                    .append(&entry)
                    .map_err(|e| ApplyError::Journal(e.to_string()))?;
                results.push(TargetOutcome::Ok {
                    target: t.clone(),
                    ok: true,
                });
            }
            Err(e) => {
                results.push(TargetOutcome::Fail {
                    target: t.clone(),
                    fail: e.to_string(),
                });
            }
        }
    }

    let all_ok = results.iter().all(|r| match r {
        TargetOutcome::Ok { ok, .. } => *ok,
        TargetOutcome::Skip { .. } | TargetOutcome::Would { .. } => true,
        TargetOutcome::Fail { .. } => false,
    });

    Ok(ApplyResult {
        ok: all_ok,
        results,
        why: None,
    })
}
