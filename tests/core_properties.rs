#![forbid(unsafe_code)]

use monotonic_containment_effector::adapter::{Adapter, DryAdapter, RecordingAdapter};
use monotonic_containment_effector::apply::{apply_order, ApplyError, TargetOutcome};
use monotonic_containment_effector::catalog::{
    primitive, CATALOG, MAX_ORDERS_PER_HOUR, MONOTONIC,
};
use monotonic_containment_effector::expiry::sweep;
use monotonic_containment_effector::journal::{
    now_secs, Journal, JournalEntry, JournalKind, JsonlJournal, MemoryJournal,
};
use monotonic_containment_effector::order::{
    canonical_json_string, Order, Perception, Provenance, Quantization, Runtime, Vendor, HASH_SCOPE,
};
use monotonic_containment_effector::sign::{sign_order, verify_order_signature, KeyPair};
use monotonic_containment_effector::validate::{
    provenance_inert, reason_contains_backend_id, validate_order, validate_provenance,
    ValidationError,
};
use serde_json::json;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn base_order(prim_name: &str, targets: Vec<&str>, ttl_s: i64) -> Order {
    let prim = primitive(prim_name).expect("known primitive");
    Order {
        schema_version: "1.1".into(),
        order_id: "01JCVAAAAAAAAAAAAAAAAAAA1".into(),
        state_hash: format!("sha256:{}", "9f2c".repeat(16)),
        issued_at: "2026-11-19T09:14:02Z".into(),
        issued_at_epoch: now_epoch(),
        stale_after_s: 45,
        rule_ids: vec!["R-0041".into()],
        primitive: prim_name.into(),
        targets: targets.into_iter().map(|s| s.to_string()).collect(),
        ttl_s,
        reversal: prim.reversal.map(|s| s.to_string()),
        blast_radius: 1,
        reason: "sustained anomalous egress exceeding baseline".into(),
        provenance: Some(Provenance {
            perception: Perception {
                vendor: Vendor::Cpu,
                arch: "x86_64".into(),
                runtime: Runtime::Cpu,
                kernel_sha256: None,
                quantization: None,
                degraded: false,
                fallback_from: None,
            },
            hash_scope: HASH_SCOPE.iter().map(|s| (*s).to_string()).collect(),
            perception_digest: None,
        }),
        params: None,
        signature: String::new(),
    }
}

fn signed_order(kp: &KeyPair, prim: &str, targets: Vec<&str>, ttl_s: i64) -> Order {
    let mut o = base_order(prim, targets, ttl_s);
    sign_order(&mut o, kp).expect("sign");
    o
}

fn dry_adapters() -> HashMap<String, Box<dyn Adapter>> {
    let mut m: HashMap<String, Box<dyn Adapter>> = HashMap::new();
    for p in &CATALOG {
        m.insert(
            p.name.to_string(),
            Box::new(DryAdapter {
                primitive_name: p.name,
            }),
        );
    }
    m
}

#[test]
fn static_monotonicity_covers_closed_8_primitive_catalog() {
    let mono = MONOTONIC();
    assert_eq!(CATALOG.len(), 8);
    assert_eq!(mono.len(), 8);
    for p in &CATALOG {
        assert!(mono.contains(p.name), "missing {}", p.name);
    }
}

#[test]
fn rejects_ttl_out_of_range_and_excess_blast_radius() {
    let kp = KeyPair::generate().unwrap();
    let journal = MemoryJournal::new();
    let adapters = dry_adapters();

    // quarantine_vlan min TTL is 300s
    let o_ttl = signed_order(&kp, "quarantine_vlan", vec!["srv-1"], 30);
    let err = apply_order(&o_ttl, &kp.public_key(), &adapters, &journal, false).unwrap_err();
    assert!(matches!(err, ApplyError::TtlOutOfRange { .. }), "{err:?}");

    // rotate_key max_radius is 1
    let mut o_rad = base_order("rotate_key", vec!["a", "b"], 3600);
    o_rad.blast_radius = 2;
    sign_order(&mut o_rad, &kp).unwrap();
    let err = apply_order(&o_rad, &kp.public_key(), &adapters, &journal, false).unwrap_err();
    assert!(matches!(err, ApplyError::Radius { .. }), "{err:?}");
}

#[test]
fn rejects_stale_and_tampered_orders() {
    let kp = KeyPair::generate().unwrap();
    let journal = MemoryJournal::new();
    let adapters = dry_adapters();

    let mut o_stale = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    o_stale.issued_at_epoch = now_epoch() - 120;
    sign_order(&mut o_stale, &kp).unwrap();
    assert!(matches!(
        apply_order(&o_stale, &kp.public_key(), &adapters, &journal, false),
        Err(ApplyError::Stale)
    ));

    let mut o_tampered = signed_order(&kp, "quarantine_vlan", vec!["srv-1"], 1800);
    o_tampered.targets = vec!["srv-other".into()];
    assert!(matches!(
        apply_order(&o_tampered, &kp.public_key(), &adapters, &journal, false),
        Err(ApplyError::Signature(_))
    ));
}

#[test]
fn idempotency_skips_duplicate_open_order_target() {
    let kp = KeyPair::generate().unwrap();
    let journal = MemoryJournal::new();
    let adapters = dry_adapters();
    let o = signed_order(&kp, "quarantine_vlan", vec!["srv-1"], 1800);

    let r1 = apply_order(&o, &kp.public_key(), &adapters, &journal, false).unwrap();
    assert!(r1.ok);
    let r2 = apply_order(&o, &kp.public_key(), &adapters, &journal, false).unwrap();
    assert!(r2.ok);
    assert!(matches!(r2.results[0], TargetOutcome::Skip { .. }));

    let applies = journal
        .all_entries()
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == JournalKind::Apply && e.order_id == o.order_id)
        .count();
    assert_eq!(applies, 1);
}

#[test]
fn anti_flap_blocks_fourth_cycle_within_window() {
    let kp = KeyPair::generate().unwrap();
    let journal = MemoryJournal::new();
    let adapters = dry_adapters();

    for i in 0..3 {
        let mut o = base_order("throttle_pps", vec!["if0"], 600);
        o.order_id = format!("01JCVAAAAAAAAAAAAAAAAAAF{i}");
        sign_order(&mut o, &kp).unwrap();
        apply_order(&o, &kp.public_key(), &adapters, &journal, false).unwrap();
        journal
            .append(&JournalEntry {
                kind: JournalKind::Revert,
                order_id: o.order_id,
                ts: now_secs(),
                primitive: "throttle_pps".into(),
                target: "if0".into(),
                data: json!(null),
                expires_at: 0.0,
                blast_radius: 0,
                state_hash: o.state_hash,
            })
            .unwrap();
    }

    let mut o4 = base_order("throttle_pps", vec!["if0"], 600);
    o4.order_id = "01JCVAAAAAAAAAAAAAAAAAAF9".into();
    sign_order(&mut o4, &kp).unwrap();
    let err = apply_order(&o4, &kp.public_key(), &adapters, &journal, false).unwrap_err();
    assert!(matches!(err, ApplyError::Flap(_)), "{err:?}");
}

#[test]
fn ttl_expiry_sweep_reverts_adapter_and_closes_jsonl_journal() {
    let dir = tempfile::tempdir().unwrap();
    let journal = JsonlJournal::new(dir.path().join("effector.jsonl"));
    let rec = RecordingAdapter::new("blackhole_route");
    rec.apply("198.51.100.0/24", None).unwrap();
    assert_eq!(rec.active_targets(), vec!["198.51.100.0/24".to_string()]);

    let mut adapters = dry_adapters();
    adapters.insert("blackhole_route".into(), Box::new(rec.clone()));

    journal
        .append(&JournalEntry {
            kind: JournalKind::Apply,
            order_id: "01JCVAAAAAAAAAAAAAAAAAAB2".into(),
            ts: now_secs() - 1000.0,
            primitive: "blackhole_route".into(),
            target: "198.51.100.0/24".into(),
            data: json!({"target": "198.51.100.0/24"}),
            expires_at: now_secs() - 10.0,
            blast_radius: 1,
            state_hash: format!("sha256:{}", "ab".repeat(32)),
        })
        .unwrap();

    let reverted = sweep(&journal, &adapters);
    assert_eq!(reverted, 1);
    assert!(journal.open_orders().unwrap().is_empty());
    assert!(rec.active_targets().is_empty());
}

#[test]
fn provenance_is_inert_for_state_hash_but_bound_by_signature() {
    let kp = KeyPair::generate().unwrap();
    let mut a = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    let mut b = a.clone();
    b.provenance = Some(Provenance {
        perception: Perception {
            vendor: Vendor::Amd,
            arch: "gfx942".into(),
            runtime: Runtime::Rocm,
            kernel_sha256: Some(format!("sha256:{}", "11".repeat(32))),
            quantization: Some(Quantization::Int),
            degraded: false,
            fallback_from: None,
        },
        hash_scope: HASH_SCOPE.iter().map(|s| (*s).to_string()).collect(),
        perception_digest: Some(format!("sha256:{}", "22".repeat(32))),
    });

    assert!(provenance_inert(&a, &b));
    assert_eq!(a.compute_state_hash_value(), b.compute_state_hash_value());

    sign_order(&mut a, &kp).unwrap();
    sign_order(&mut b, &kp).unwrap();
    assert_ne!(a.signature, b.signature);

    // Tampering provenance after signing breaks Ed25519 verification.
    if let Some(ref mut prov) = a.provenance {
        prov.perception.arch = "aarch64".into();
    }
    assert!(verify_order_signature(&a, &kp.public_key()).is_err());
}

#[test]
fn provenance_validation_enforces_hash_scope_quantization_fallback_and_cpu_rules() {
    let mut o_scope = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    o_scope.provenance.as_mut().unwrap().hash_scope = vec!["primitive".into()];
    assert_eq!(
        validate_provenance(&o_scope, true),
        Err(ValidationError::HashScopeAltered)
    );

    let mut o_unquant = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    o_unquant.provenance = Some(Provenance {
        perception: Perception {
            vendor: Vendor::Nvidia,
            arch: "sm_90".into(),
            runtime: Runtime::Cuda,
            kernel_sha256: Some(format!("sha256:{}", "aa".repeat(32))),
            quantization: Some(Quantization::None),
            degraded: false,
            fallback_from: None,
        },
        hash_scope: HASH_SCOPE.iter().map(|s| (*s).to_string()).collect(),
        perception_digest: None,
    });
    assert_eq!(
        validate_provenance(&o_unquant, true),
        Err(ValidationError::GpuQuantizationNone)
    );

    let mut o_degraded = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    o_degraded.provenance = Some(Provenance {
        perception: Perception {
            vendor: Vendor::Amd,
            arch: "gfx942".into(),
            runtime: Runtime::Rocm,
            kernel_sha256: Some(format!("sha256:{}", "bb".repeat(32))),
            quantization: Some(Quantization::Int),
            degraded: true,
            fallback_from: None,
        },
        hash_scope: HASH_SCOPE.iter().map(|s| (*s).to_string()).collect(),
        perception_digest: None,
    });
    assert_eq!(
        validate_provenance(&o_degraded, true),
        Err(ValidationError::DegradedWithoutFallback)
    );

    let mut o_cpu_sha = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    o_cpu_sha.provenance.as_mut().unwrap().perception.kernel_sha256 =
        Some(format!("sha256:{}", "cc".repeat(32)));
    assert_eq!(
        validate_provenance(&o_cpu_sha, true),
        Err(ValidationError::CpuRuntimeMismatch)
    );
}

#[test]
fn backend_id_leak_guard_and_canonical_determinism() {
    assert!(reason_contains_backend_id("egress via cuda path"));
    assert!(reason_contains_backend_id("latency on gfx942"));
    assert!(reason_contains_backend_id("fallback sm_90"));
    assert!(reason_contains_backend_id("nvidia device seen"));
    assert!(!reason_contains_backend_id(
        "sustained anomalous egress exceeding baseline"
    ));

    let kp = KeyPair::generate().unwrap();
    let mut o = base_order("quarantine_vlan", vec!["srv-1"], 1800);
    o.reason = "spike detected on gfx942".into();
    sign_order(&mut o, &kp).unwrap();
    assert_eq!(
        validate_order(&o, Some(&kp.public_key()), now_epoch(), true),
        Err(ValidationError::ReasonContainsBackend)
    );

    let mut o1 = base_order("quarantine_vlan", vec!["srv-1", "srv-2"], 1800);
    let mut o2 = base_order("quarantine_vlan", vec!["srv-1", "srv-2"], 1800);
    o1.signature.clear();
    o2.signature.clear();
    assert_eq!(
        canonical_json_string(&o1.signing_value()),
        canonical_json_string(&o2.signing_value())
    );
}

#[test]
fn enforces_hourly_rate_limit() {
    let kp = KeyPair::generate().unwrap();
    let journal = MemoryJournal::new();
    let adapters = dry_adapters();

    for i in 0..MAX_ORDERS_PER_HOUR {
        journal
            .append(&JournalEntry {
                kind: JournalKind::Apply,
                order_id: format!("ORD-{i:03}"),
                ts: now_secs(),
                primitive: "reset_session".into(),
                target: format!("sess-{i}"),
                data: json!({}),
                expires_at: now_secs() - 1.0, // expired so radius stays 0
                blast_radius: 1,
                state_hash: format!("sha256:{}", "12".repeat(32)),
            })
            .unwrap();
    }

    let o = signed_order(&kp, "quarantine_vlan", vec!["srv-99"], 600);
    assert_eq!(
        apply_order(&o, &kp.public_key(), &adapters, &journal, false),
        Err(ApplyError::RateLimited)
    );
}
