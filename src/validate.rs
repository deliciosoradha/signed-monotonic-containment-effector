use crate::order::{canonical_json_string, Order, Quantization, Runtime, Vendor, HASH_SCOPE};
use crate::sign::{verify_order_signature, PublicKey, SignatureError};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    SchemaVersion(String),
    HashScopeAltered,
    DegradedWithoutFallback,
    GpuMissingKernelSha,
    GpuQuantizationNone,
    CpuRuntimeMismatch,
    CpuArchInvalid,
    NvidiaArchInvalid,
    AmdArchInvalid,
    ReasonContainsBackend,
    Stale,
    TtlOutOfRange,
    Signature(SignatureError),
    StateHashMismatch,
    InvalidStateHashFormat,
    InvalidKernelShaFormat,
    ProvenanceRequired,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaVersion(v) => write!(f, "unsupported schema_version: {v}"),
            Self::HashScopeAltered => write!(f, "hash_scope altered"),
            Self::DegradedWithoutFallback => write!(f, "degraded must declare fallback_from"),
            Self::GpuMissingKernelSha => write!(f, "GPU vendor requires kernel_sha256"),
            Self::GpuQuantizationNone => write!(f, "GPU vendor requires non-none quantization"),
            Self::CpuRuntimeMismatch => {
                write!(f, "cpu vendor requires cpu runtime and null kernel_sha256")
            }
            Self::CpuArchInvalid => write!(f, "cpu vendor requires x86_64 or aarch64 arch"),
            Self::NvidiaArchInvalid => {
                write!(f, "nvidia vendor requires sm_XX arch and cuda runtime")
            }
            Self::AmdArchInvalid => write!(f, "amd vendor requires gfx arch and rocm runtime"),
            Self::ReasonContainsBackend => write!(f, "reason must not contain backend identifiers"),
            Self::Stale => write!(f, "stale order"),
            Self::TtlOutOfRange => write!(f, "ttl_s outside allowed range"),
            Self::Signature(e) => write!(f, "signature: {e}"),
            Self::StateHashMismatch => {
                write!(f, "state_hash does not correspond to computed scope hash")
            }
            Self::InvalidStateHashFormat => write!(f, "invalid state_hash format"),
            Self::InvalidKernelShaFormat => write!(f, "invalid kernel_sha256 format"),
            Self::ProvenanceRequired => write!(f, "provenance required"),
        }
    }
}

impl std::error::Error for ValidationError {}

impl From<SignatureError> for ValidationError {
    fn from(e: SignatureError) -> Self {
        Self::Signature(e)
    }
}

fn is_sha256_prefixed(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix("sha256:") {
        hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
    } else {
        false
    }
}

/// Returns `true` if `reason` leaks hardware/backend identifiers (`cuda`, `rocm`, `nvidia`,
/// `amd`, `gfx<hex>`, `sm_<digits>`), which would break cross-backend decision invariance.
pub fn reason_contains_backend_id(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect();
    for t in &tokens {
        if matches!(*t, "cuda" | "rocm" | "nvidia" | "amd") {
            return true;
        }
        if let Some(rest) = t.strip_prefix("gfx") {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()) {
                return true;
            }
        }
        if let Some(rest) = t.strip_prefix("sm_") {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    for kw in ["cuda", "rocm", "nvidia"] {
        if lower.contains(kw) {
            return true;
        }
    }
    let bytes = lower.as_bytes();
    for i in 0..bytes.len() {
        let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if !before_ok {
            continue;
        }
        if let Some(rest) = lower[i..].strip_prefix("gfx") {
            if rest.chars().next().is_some_and(|c| c.is_ascii_hexdigit()) {
                return true;
            }
        }
        if let Some(rest) = lower[i..].strip_prefix("sm_") {
            if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Validates provenance constraints per schema v1.1.
pub fn validate_provenance(order: &Order, require_provenance: bool) -> Result<(), ValidationError> {
    match &order.provenance {
        None => {
            if require_provenance {
                return Err(ValidationError::ProvenanceRequired);
            }
            Ok(())
        }
        Some(prov) => {
            let expected: Vec<String> = HASH_SCOPE.iter().map(|s| (*s).to_string()).collect();
            if prov.hash_scope != expected {
                return Err(ValidationError::HashScopeAltered);
            }
            let p = &prov.perception;
            if p.degraded
                && p.vendor != Vendor::Cpu
                && p.fallback_from.as_deref().unwrap_or("").is_empty()
            {
                return Err(ValidationError::DegradedWithoutFallback);
            }
            match p.vendor {
                Vendor::Cpu => {
                    if p.runtime != Runtime::Cpu || p.kernel_sha256.is_some() {
                        return Err(ValidationError::CpuRuntimeMismatch);
                    }
                    if !matches!(p.arch.as_str(), "x86_64" | "aarch64") {
                        return Err(ValidationError::CpuArchInvalid);
                    }
                }
                Vendor::Nvidia => {
                    validate_gpu_common(p)?;
                    if !p.arch.starts_with("sm_") || p.runtime != Runtime::Cuda {
                        return Err(ValidationError::NvidiaArchInvalid);
                    }
                }
                Vendor::Amd => {
                    validate_gpu_common(p)?;
                    if !p.arch.starts_with("gfx") || p.runtime != Runtime::Rocm {
                        return Err(ValidationError::AmdArchInvalid);
                    }
                }
                Vendor::Intel => {
                    validate_gpu_common(p)?;
                }
            }
            Ok(())
        }
    }
}

fn validate_gpu_common(p: &crate::order::Perception) -> Result<(), ValidationError> {
    let Some(ref k) = p.kernel_sha256 else {
        return Err(ValidationError::GpuMissingKernelSha);
    };
    if !is_sha256_prefixed(k) {
        return Err(ValidationError::InvalidKernelShaFormat);
    }
    match p.quantization {
        Some(Quantization::None) | None => Err(ValidationError::GpuQuantizationNone),
        _ => Ok(()),
    }
}

/// Validates order schema, provenance semantics, backend-ID leak guard, freshness, TTL, and Ed25519 signature.
pub fn validate_order(
    order: &Order,
    pubkey: Option<&PublicKey>,
    now_epoch: i64,
    require_provenance: bool,
) -> Result<(), ValidationError> {
    if order.schema_version != "1.0" && order.schema_version != "1.1" {
        return Err(ValidationError::SchemaVersion(order.schema_version.clone()));
    }
    if !is_sha256_prefixed(&order.state_hash) {
        return Err(ValidationError::InvalidStateHashFormat);
    }
    if reason_contains_backend_id(&order.reason) {
        return Err(ValidationError::ReasonContainsBackend);
    }
    validate_provenance(order, require_provenance && order.schema_version != "1.0")?;
    if order.issued_at_epoch > 0 && now_epoch - order.issued_at_epoch > order.stale_after_s {
        return Err(ValidationError::Stale);
    }
    if order.ttl_s < 30 {
        return Err(ValidationError::TtlOutOfRange);
    }
    if let Some(pk) = pubkey {
        verify_order_signature(order, pk)?;
    }
    Ok(())
}

/// Provenance inertness invariant: decision hash-scope and reason match identically across backends.
pub fn provenance_inert(a: &Order, b: &Order) -> bool {
    canonical_json_string(&a.hash_scope_object()) == canonical_json_string(&b.hash_scope_object())
        && a.reason == b.reason
}
