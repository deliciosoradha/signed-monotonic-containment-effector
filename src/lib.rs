//! Ed25519-signed, monotonic capability-attenuating containment effector.
//!
//! Core invariants:
//! - Monotonic finite-lattice primitives only: no primitive adds capability.
//! - Hardware perception provenance is Ed25519-signed but excluded from `state_hash`
//!   to guarantee cross-backend replay equivalence.
//! - Every order is signature-verified, staleness-checked, blast-radius-bounded,
//!   rate-limited, anti-flap guarded, idempotent, TTL-bounded, and journaled.
//! - Safe reference adapters only (`DryAdapter`, `RecordingAdapter`); host-mutating
//!   adapters are intentionally excluded.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod apply;
pub mod catalog;
pub mod expiry;
pub mod journal;
pub mod order;
pub mod sign;
pub mod validate;

pub use adapter::{Adapter, AdapterError, DryAdapter, PrecheckResult, RecordingAdapter};
pub use apply::{apply_order, ApplyError, ApplyResult, TargetOutcome};
pub use catalog::{monotonic_set, primitive, Primitive, CATALOG, MONOTONIC};
pub use expiry::sweep;
pub use journal::{FlapCheck, Journal, JournalEntry, JournalKind, JsonlJournal, MemoryJournal};
pub use order::{
    canonical_json_string, Order, Perception, Provenance, Quantization, Runtime, Vendor, HASH_SCOPE,
};
pub use sign::{
    sign_order, verify_order_signature, verify_order_signature_bytes, KeyPair, PublicKey,
    SignatureError,
};
pub use validate::{
    provenance_inert, reason_contains_backend_id, validate_order, validate_provenance,
    ValidationError,
};
