use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Static specification of a capability-attenuating containment primitive (closed catalog of 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Primitive {
    pub name: &'static str,
    pub reversal: Option<&'static str>,
    pub ttl_min_s: i64,
    pub ttl_max_s: i64,
    pub ttl_default_s: i64,
    pub max_radius: usize,
    pub reversible: bool,
    pub needs_journal: bool,
}

pub const QUARANTINE_VLAN: Primitive = Primitive {
    name: "quarantine_vlan",
    reversal: Some("unquarantine_vlan"),
    ttl_min_s: 300,
    ttl_max_s: 3600,
    ttl_default_s: 1800,
    max_radius: 5,
    reversible: true,
    needs_journal: true,
};
pub const REVOKE_CREDENTIAL: Primitive = Primitive {
    name: "revoke_credential",
    reversal: Some("restore_credential"),
    ttl_min_s: 600,
    ttl_max_s: 7200,
    ttl_default_s: 3600,
    max_radius: 20,
    reversible: true,
    needs_journal: true,
};
pub const BLACKHOLE_ROUTE: Primitive = Primitive {
    name: "blackhole_route",
    reversal: Some("unblackhole_route"),
    ttl_min_s: 300,
    ttl_max_s: 1800,
    ttl_default_s: 900,
    max_radius: 10,
    reversible: true,
    needs_journal: true,
};
pub const RESET_SESSION: Primitive = Primitive {
    name: "reset_session",
    reversal: None,
    ttl_min_s: 30,
    ttl_max_s: 300,
    ttl_default_s: 60,
    max_radius: 50,
    reversible: false,
    needs_journal: false,
};
pub const THROTTLE_PPS: Primitive = Primitive {
    name: "throttle_pps",
    reversal: Some("unthrottle_pps"),
    ttl_min_s: 120,
    ttl_max_s: 3600,
    ttl_default_s: 600,
    max_radius: 10,
    reversible: true,
    needs_journal: true,
};
pub const FREEZE_PIPELINE: Primitive = Primitive {
    name: "freeze_pipeline",
    reversal: Some("unfreeze_pipeline"),
    ttl_min_s: 1800,
    ttl_max_s: 14400,
    ttl_default_s: 7200,
    max_radius: 3,
    reversible: true,
    needs_journal: true,
};
pub const ROTATE_KEY: Primitive = Primitive {
    name: "rotate_key",
    reversal: Some("rollback_key"),
    ttl_min_s: 3600,
    ttl_max_s: 172800,
    ttl_default_s: 86400,
    max_radius: 1,
    reversible: true,
    needs_journal: true,
};
pub const DETACH_STORAGE: Primitive = Primitive {
    name: "detach_storage",
    reversal: Some("reattach_storage"),
    ttl_min_s: 600,
    ttl_max_s: 7200,
    ttl_default_s: 3600,
    max_radius: 2,
    reversible: true,
    needs_journal: true,
};

/// Closed finite monotone catalog of exactly 8 containment primitives.
pub static CATALOG: [Primitive; 8] = [
    QUARANTINE_VLAN,
    REVOKE_CREDENTIAL,
    BLACKHOLE_ROUTE,
    RESET_SESSION,
    THROTTLE_PPS,
    FREEZE_PIPELINE,
    ROTATE_KEY,
    DETACH_STORAGE,
];

/// Returns the static monotone primitive set (no action expands capability).
pub fn monotonic_set() -> &'static BTreeSet<&'static str> {
    static SET: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        CATALOG
            .iter()
            .map(|p| p.name)
            .collect::<BTreeSet<&'static str>>()
    })
}

/// Convenience alias for `monotonic_set`.
#[allow(non_snake_case)]
pub fn MONOTONIC() -> &'static BTreeSet<&'static str> {
    monotonic_set()
}

/// Looks up a containment primitive by name.
pub fn primitive(name: &str) -> Option<&'static Primitive> {
    CATALOG.iter().find(|p| p.name == name)
}

/// Global effector rate and cumulative blast-radius ceilings.
pub const MAX_ORDERS_PER_HOUR: usize = 30;
pub const MAX_CUMULATIVE_RADIUS: usize = 40;

/// Anti-flap sliding window (seconds) and apply threshold.
pub const FLAP_WINDOW_SECS: i64 = 600;
pub const FLAP_THRESHOLD: usize = 3;
