# Signed Monotonic Containment Effector

A `#![forbid(unsafe_code)]` Rust crate implementing a cryptographically signed, capability-attenuating containment effector governed by a closed finite monotone primitive lattice, canonical JSON provenance separation, TTL expiry reversal, and anti-flap journaling.

## Formal Properties

1. **Monotone Finite-Lattice Primitives (`catalog`)**
   - Closed catalog of exactly 8 containment primitives (`quarantine_vlan`, `revoke_credential`, `blackhole_route`, `reset_session`, `throttle_pps`, `freeze_pipeline`, `rotate_key`, `detach_storage`).
   - Every primitive strictly attenuates capability (monotonicity invariant); no primitive grants or expands privilege.
   - Each primitive specifies hard bounds on blast radius (`max_radius`), time-to-live (`[ttl_min_s, ttl_max_s]`), and whether automatic TTL reversal is supported.

2. **Ed25519 Signatures & Replay-Safe Provenance Separation (`order`, `sign`, `validate`)**
   - Orders are signed over canonical JSON (`ring::signature::ED25519`), covering full order contents including hardware perception provenance (`Vendor`, `Runtime`, `arch`, `kernel_sha256`, `Quantization`, `degraded`, `fallback_from`).
   - `state_hash` is computed over the immutable decision-relevant `HASH_SCOPE` (`primitive`, `targets`, `ttl_s`, `rule_ids`, `blast_radius`, `reason`, anchor `state_hash`) and **strictly excludes** `provenance`, guaranteeing replay-safe decision equivalence (`provenance_inert`) across heterogeneous CPU/GPU perception backends.
   - `reason_contains_backend_id` enforces a backend-identifier leak guard rejecting hardware strings (`cuda`, `rocm`, `nvidia`, `amd`, `sm_*`, `gfx*`) in human-readable decision reasons.
   - GPU provenance records fail closed unless quantized (`Quantization != None`) and bound to a `sha256:` kernel digest; degraded GPU states must declare `fallback_from`.

3. **Fail-Closed Execution Pipeline (`apply`, `expiry`, `journal`)**
   - `apply_order` validates in strict fail-closed order: Ed25519 signature, staleness window, catalog membership, monotonicity membership, per-primitive blast radius, TTL bounds, hourly rate cap (`30/h`), cumulative open blast radius (`40`), and per-target anti-flap threshold (`3` applies within `600 s`).
   - Enforces per-`(order_id, target)` idempotency and append-only journaling (`MemoryJournal` and `JsonlJournal` with `sync_data`).
   - `sweep` automatically reverts expired reversible journal entries and records `Revert` events.

4. **Safe Reference Adapters Only (`adapter`)**
   - Ships trait-only `Adapter` abstraction plus non-mutating `DryAdapter` and in-memory `RecordingAdapter`.
   - Host-mutating system adapters (routing tables, VLAN bridges, packet filters, storage detach) and external database drivers are intentionally excluded so reviewers can run the complete cryptographic and state-machine verification suite safely offline.

## Quickstart & Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
