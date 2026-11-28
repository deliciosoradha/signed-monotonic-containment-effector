use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Immutable decision hash scope for `state_hash` computation (provenance excluded).
pub const HASH_SCOPE: &[&str] = &[
    "decision",
    "targets",
    "primitive",
    "ttl_s",
    "rule_ids",
    "state_hash",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Vendor {
    Cpu,
    Nvidia,
    Amd,
    Intel,
}

impl Vendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
            Self::Intel => "intel",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Cpu,
    Cuda,
    Rocm,
    Oneapi,
}

impl Runtime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
            Self::Oneapi => "oneapi",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Quantization {
    None,
    Int,
    #[serde(rename = "fixed_1e-3")]
    Fixed1e3,
    #[serde(rename = "fixed_1e-6")]
    Fixed1e6,
}

impl Quantization {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Int => "int",
            Self::Fixed1e3 => "fixed_1e-3",
            Self::Fixed1e6 => "fixed_1e-6",
        }
    }
}

/// Hardware/runtime perception metadata captured at decision time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Perception {
    pub vendor: Vendor,
    pub arch: String,
    pub runtime: Runtime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantization: Option<Quantization>,
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_from: Option<String>,
}

/// Signed provenance envelope attached to an order without perturbing `state_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Provenance {
    pub perception: Perception,
    pub hash_scope: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perception_digest: Option<String>,
}

/// Signed containment order schema v1.1.
///
/// `state_hash` covers decision-relevant fields only; `provenance` is covered by the
/// Ed25519 signature but excluded from `state_hash` for replay safety across backends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Order {
    pub schema_version: String,
    pub order_id: String,
    pub state_hash: String,
    pub issued_at: String,
    /// Unix epoch seconds used for deterministic offline staleness checks.
    #[serde(default)]
    pub issued_at_epoch: i64,
    pub stale_after_s: i64,
    pub rule_ids: Vec<String>,
    pub primitive: String,
    pub targets: Vec<String>,
    pub ttl_s: i64,
    #[serde(default)]
    pub reversal: Option<String>,
    pub blast_radius: i64,
    pub reason: String,
    #[serde(default)]
    pub provenance: Option<Provenance>,
    /// Optional extension parameters forwarded to the adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    /// `"ed25519:<128 hex chars>"` or empty for an unsigned draft.
    #[serde(default)]
    pub signature: String,
}

impl Order {
    /// Computes SHA-256 of canonical JSON over decision-relevant fields, excluding `provenance`.
    pub fn compute_state_hash_value(&self) -> String {
        use sha2::{Digest, Sha256};
        let obj = self.hash_scope_object();
        let canonical = canonical_json_string(&obj);
        let digest = Sha256::digest(canonical.as_bytes());
        format!("sha256:{digest:x}")
    }

    /// Builds the canonical decision-scope JSON object (excluding provenance and signature).
    pub fn hash_scope_object(&self) -> Value {
        let mut m = Map::new();
        m.insert("primitive".into(), Value::String(self.primitive.clone()));
        m.insert(
            "targets".into(),
            Value::Array(self.targets.iter().cloned().map(Value::String).collect()),
        );
        m.insert("ttl_s".into(), Value::Number(self.ttl_s.into()));
        m.insert(
            "rule_ids".into(),
            Value::Array(self.rule_ids.iter().cloned().map(Value::String).collect()),
        );
        m.insert(
            "blast_radius".into(),
            Value::Number(self.blast_radius.into()),
        );
        m.insert("reason".into(), Value::String(self.reason.clone()));
        m.insert("state_hash".into(), Value::String(self.state_hash.clone()));
        Value::Object(m)
    }

    /// Returns JSON value of the full order for Ed25519 signing (including provenance).
    pub fn signing_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Returns canonical UTF-8 bytes of the full order for cryptographic signing.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        canonical_json_string(&self.signing_value()).into_bytes()
    }
}

/// Deterministic canonical JSON serialization with lexicographically sorted object keys.
pub fn canonical_json_string(v: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => out.push_str(&n.to_string()),
            Value::String(s) => {
                out.push('"');
                for c in s.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c if (c as u32) < 0x20 => {
                            out.push_str(&format!("\\u{:04x}", c as u32));
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            Value::Object(m) => {
                out.push('{');
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(&Value::String((*k).clone()), out);
                    out.push(':');
                    if let Some(val) = m.get(*k) {
                        write(val, out);
                    } else {
                        out.push_str("null");
                    }
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out
}
