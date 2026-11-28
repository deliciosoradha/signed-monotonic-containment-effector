use serde_json::Value;
use std::fmt;
use std::sync::{Arc, Mutex};

/// Errors produced by containment adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    PrecheckFailed(String),
    ApplyFailed(String),
    RevertFailed(String),
    TargetInvalid(String),
    Io(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrecheckFailed(s) => write!(f, "precheck failed: {s}"),
            Self::ApplyFailed(s) => write!(f, "apply failed: {s}"),
            Self::RevertFailed(s) => write!(f, "revert failed: {s}"),
            Self::TargetInvalid(s) => write!(f, "invalid target: {s}"),
            Self::Io(s) => write!(f, "io error: {s}"),
        }
    }
}

impl std::error::Error for AdapterError {}

/// Result of an adapter precheck: `(ok, reason_if_not_ok)`.
pub type PrecheckResult = (bool, String);

/// Contract for a monotonic containment effector backend.
///
/// - `apply` must be idempotent and return journal data required for reversal.
/// - `revert` restores the prior baseline using the recorded journal payload.
/// - Adapters must never grant capability (monotonicity is enforced at catalog/apply layer).
pub trait Adapter: Send + Sync {
    fn name(&self) -> &'static str;
    fn precheck(&self, target: &str) -> PrecheckResult;
    fn apply(&self, target: &str, params: Option<&Value>) -> Result<Value, AdapterError>;
    fn revert(&self, target: &str, journal_data: &Value) -> Result<(), AdapterError>;
}

/// Non-mutating dry-run reference adapter for offline testing and shadow evaluation.
#[derive(Debug, Clone)]
pub struct DryAdapter {
    pub primitive_name: &'static str,
}

impl Adapter for DryAdapter {
    fn name(&self) -> &'static str {
        self.primitive_name
    }

    fn precheck(&self, _target: &str) -> PrecheckResult {
        (true, String::new())
    }

    fn apply(&self, target: &str, _params: Option<&Value>) -> Result<Value, AdapterError> {
        Ok(serde_json::json!({"target": target, "dry": true}))
    }

    fn revert(&self, _target: &str, _journal_data: &Value) -> Result<(), AdapterError> {
        Ok(())
    }
}

/// Safe in-memory reference adapter that tracks active contained targets without
/// mutating host networking, credentials, or storage.
#[derive(Debug, Clone)]
pub struct RecordingAdapter {
    pub primitive_name: &'static str,
    active_targets: Arc<Mutex<Vec<String>>>,
}

impl RecordingAdapter {
    pub fn new(primitive_name: &'static str) -> Self {
        Self {
            primitive_name,
            active_targets: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn active_targets(&self) -> Vec<String> {
        self.active_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Adapter for RecordingAdapter {
    fn name(&self) -> &'static str {
        self.primitive_name
    }

    fn precheck(&self, target: &str) -> PrecheckResult {
        if target.trim().is_empty() {
            return (false, "empty target".to_string());
        }
        (true, String::new())
    }

    fn apply(&self, target: &str, _params: Option<&Value>) -> Result<Value, AdapterError> {
        let mut guard = self
            .active_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.iter().any(|t| t == target) {
            guard.push(target.to_string());
        }
        Ok(serde_json::json!({"target": target, "state": "contained"}))
    }

    fn revert(&self, target: &str, _journal_data: &Value) -> Result<(), AdapterError> {
        let mut guard = self
            .active_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|t| t != target);
        Ok(())
    }
}
