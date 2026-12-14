# OORT Phase 2-D Security Closure & Exit Gate Assessment

- **Product:** OORT (`AdityaDevXYZ/Oort`, `branch: main`)
- **Protocol:** Nectrra Sealed Execution Protocol (`nsep/v0.1` + `nsep/v0.2`)
- **Scope:** Phase 2-D (Offline Policy-as-Code, OSV Vulnerability Intelligence, Signed Assurance Evidence, `RR-009` Re-Import Merge & `RR-010` CBOR/Vendoring)
- **Independent Gates Preserved:**
  - Phase 1 Unix Prototype: `PHASE 1 EXIT CONDITIONALLY APPROVED` (`COND-005` resolved)
  - Phase 2-A Rootless OCI Runtime: `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M5`/`M7` remain awaiting dedicated rootless Linux VM; not altered here)
  - Phase 2-B & 2-C Sealed Distribution & Supply-Chain: `PHASE 2-B & 2-C IMPLEMENTED AND VERIFIED ON UNIT / INTEGRATION / ADVERSARIAL / CLI SUITES`
  - **Phase 2-D Engineering Gate:** **`PHASE 2-D IMPLEMENTED & VERIFIED (LOCAL TIER 1/2 + CONNECTED CI RUN 49252556244)`**

---

## 1. Exit Criteria Matrix

| Gate ID | Requirement | Implementing Evidence | Verification Evidence | Status |
|---|---|---|---|---|
| **P2D-01** | Single deterministic offline policy engine (`regorus = "=0.11.0"`, OPA/Rego v1), `#![forbid(unsafe_code)]`, MSRV `<= 1.88`, zero network/IO/OS-clock side effects, bounded deterministic tick budget | [`policy.rs`](../../crates/nsep-core/src/policy.rs), [ADR 0006](../ADR/0006-phase2d-policy-engine-and-vulnerability-intel.md), [`POLICY_AND_VULNERABILITY.md`](../PHASE_2/POLICY_AND_VULNERABILITY.md) | `policy::tests` (`rego_policy_sandbox_bounds_runaway_eval_and_forbids_network_builtins`, `policy_expiration_and_required_inputs_fail_closed_honestly`) | **PASS** |
| **P2D-02** | Signed `PolicyBundleV1` (`oort-policy-bundle/v1`), strict `KeyRole::EnterprisePolicy` under `TrustDomain::Enterprise` (rejecting Vendor/NECTRRA/other roles), monotonic `policy_floor.json` + WAL recovery | [`policy.rs`](../../crates/nsep-core/src/policy.rs) | `policy_install_crash_recovery_all_four_fault_points_and_identity_rotation`, `policy_bundle_signer_roles_trust_boundaries_and_schema_fail_closed` | **PASS** |
| **P2D-03** | Non-bypassable four-state decision gate (`Permit`/`PermitWithObligations`/`Deny`/`Indeterminate`) + obligation resolution enforced under `L1` BEFORE DEK unwrapping & OCI launch; cannot be disabled via CLI once floor exists | [`control_plane.rs`](../../crates/nsep-core/src/control_plane.rs), [`oort-cp/src/main.rs`](../../crates/oort-cp/src/main.rs) | `policy_enforces_before_dek_unwrap_prevents_cli_bypass_and_enforces_obligations` | **PASS** |
| **P2D-04** | Signed offline OSV vulnerability feed (`oort-vuln-feed/v1`), `KeyRole::EnterpriseVulnerabilityFeed`, source origin vs enterprise import separation, per-feed rollback floor, honest matching across `crates.io`/`npm`/`Go`/`PyPI` (`Unknown`/`Unmatched`/`"unverified"` freshness preserved) | [`vulnerability.rs`](../../crates/nsep-core/src/vulnerability.rs), [`supply_chain.rs`](../../crates/nsep-core/src/supply_chain.rs) | `vulnerability::tests`, `vuln_feed_role_isolation_rollback_spdx_scan_and_policy_blocking` | **PASS** |
| **P2D-05** | Signed Enterprise Assurance Evidence Bundles (`oort-assurance-evidence/v1`), `KeyRole::EnterpriseAssurance`, strict internal non-contradiction validation, WAL recovery (`evidence_seq.json`), non-clobbering no-symlink export | [`assurance.rs`](../../crates/nsep-core/src/assurance.rs), [`control_plane.rs`](../../crates/nsep-core/src/control_plane.rs), [`ASSURANCE_EVIDENCE_SPEC.md`](../PHASE_2/ASSURANCE_EVIDENCE_SPEC.md) | `assurance::tests`, `vuln_feed_role_isolation_rollback_spdx_scan_and_policy_blocking` | **PASS** |
| **P2D-06** | `RR-009` crash-consistent, enclave-identity-bound, conflict-rejecting enterprise approval merge on idempotent capsule re-import | [`control_plane.rs`](../../crates/nsep-core/src/control_plane.rs) (`merge_reimport_approvals_locked`) | `rr009_reimport_merges_valid_new_approvals_atomically_and_rejects_foreign_or_conflicting`, `cli_e2e` | **PASS** |
| **P2D-07** | `RR-010` empirical `cbor4ii` vs `serde_ipld_dagcbor` retention decision & multi-target offline `cargo vendor` workflow | [ADR 0007](../ADR/0007-phase2d-rr009-merge-and-rr010-cbor-vendor.md), [`scripts/prepare-offline-vendor.sh`](../../scripts/prepare-offline-vendor.sh) | Empirical `cbor4ii` comparison, `cargo vendor --locked` (`115` crates), offline metadata across 4 `deny.toml` targets, offline `cargo check` pass | **PASS** |
| **SEC-02** | `#![forbid(unsafe_code)]`, MSRV `1.88`, `deny.toml` (`yanked`/`wildcards`/`advisories`/`licenses`/`sources`), `fmt`/`clippy -D warnings`/full tests/connected CI | Workspace manifests, `.github/workflows/security-ci.yml` | Local `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `176/176` non-ignored workspace tests (`1` Tier 3 `#[ignore]`), unfiltered offline `cargo metadata`; connected CI [Run `49252556244`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49252556244) on `8acc3eae9a648e6cc26e196dbd11f435594566b3` passed all 4 jobs (`Format, Clippy, and Test Suite`, `cargo-deny`, `cargo-audit`, `Host Readiness Diagnostic`) | **PASS (Run 49252556244)** |

---

## 2. Preserved Security Boundaries & Explicit Non-Claims

1. **Software Signing & Rollback Custody Only (`SIMULATED - NOT FOR PRODUCTION`):** `EnterprisePolicy`, `EnterpriseVulnerabilityFeed`, and `EnterpriseAssurance` signing keys as well as `policy_floor.json`, `feeds_floor.json`, and `evidence_seq.json` counters use software keys/files under OS `flock`. A privileged host administrator (`TA-1`) or offline VM/disk snapshot restore remains capable of forging local keys or resetting software sequence files until TPM/TEE/HSM hardware custody lands in Phase 3.
2. **Evidence Bundles Support Human Assessors Only:** Signed `EnterpriseAssuranceEvidenceV1` bundles do **not** claim regulatory compliance certification, `reproducibility_verified` remains `false`, and `host_capabilities.tier3_linux_oci_qualified` remains `false`.
3. **Trusted Clock Discipline:** OORT never trusts raw OS wall clocks for policy expiration or feed freshness. Omitting `--trusted-epoch-s` keeps `freshness_status == "unverified"` and yields `Indeterminate` for time-bounded policy expiration rules.
4. **Tier 3 Real Linux OCI Qualification Remains Separate & Blocked:** Phase 2-D does not alter or falsify `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED`.
