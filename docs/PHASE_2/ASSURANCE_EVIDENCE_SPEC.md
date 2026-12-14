# OORT Phase 2-D: Signed Enterprise Assurance Evidence Bundles, `RR-009` & `RR-010`

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.2`)  
**Formats Covered:** `oort-assurance-evidence/v1`, `RR-009` Approval Merge, `RR-010` Vendor & CBOR Rationale (`ADR 0007`)

---

## 1. Signed Enterprise Assurance Evidence Bundle (`oort-assurance-evidence/v1`)

Assurance evidence bundles record tamper-evident snapshots of verified capsule metadata, offline vulnerability assessments, deterministic policy inputs/decisions, host prerequisite posture, and enclave-bound enterprise approvals using canonical CBOR + DSSE (`payloadType = "application/vnd.nectrra.oort.assurance-evidence.v1+cbor"`).

### Non-Certification & Honesty Invariants

1. **Software Signing Custody (`SIMULATED - NOT FOR PRODUCTION`):** Requires `TrustDomain::Enterprise` + `KeyRole::EnterpriseAssurance`. Vendor and NECTRRA keys and other Enterprise sub-roles (`EnterpriseApproval`, `EnterprisePolicy`, `EnterpriseVulnerabilityFeed`) fail closed. Hardware TPM/TEE/HSM signing remains deferred to Phase 3 (`TA-1` host admin remains trusted root in Phase 2).
2. **Not Automated Regulatory Compliance:** Bundles assist human auditors with reproducible cryptographic digests (`capsule_digest`, `manifest_sha256`, `policy_digest`, `evaluation_input_digest`, `vulnerabilities.feed_digest`); they never assert FedRAMP/CMMC/ISO compliance certification.
3. **Strict Internal Non-Contradiction (`EnterpriseAssuranceEvidenceV1::validate`):**
   - `Permit` with unsatisfied mandatory obligations -> **REJECTED (`AssuranceError`)**
   - `PermitWithObligations` with `obligations == []` -> **REJECTED**
   - Permitting decision (`allows_execution == true`) when `vendor_authenticity_verified == false` -> **REJECTED**
   - `host_capabilities.tier3_linux_oci_qualified == true` in software Phase 2 -> **REJECTED**
   - `verification.reproducibility_verified == true` without external rebuild oracle -> **REJECTED**
   - Mismatched `capsule_digest != sha256:<manifest_sha256>` -> **REJECTED**
4. **Crash-Consistent Monotonic Persistence (`<enclave_dir>/assurance/`):**
   - Protected by `L1` exclusive enclave lock (`enclave.lock`), owner-only `0o700` directory and `0o600` `.dsse.json` artifacts.
   - Uses WAL `.pending_assurance.json` (`oort-pending-assurance/v1`) and sequence counter `evidence_seq.json` (`oort-assurance-seq/v1`, identity/generation bound) so interrupted writes abort pre-bundle or roll forward deterministically post-bundle without duplicate or skipped sequence numbers.
5. **Safe Offline Export (`oort-cp assurance export`):** Validates evidence against `TrustStore` and optional `--enclave-dir` enterprise identity, then writes cleanly via `write_public_export_nofollow` (rejects symlinks/FIFOs/directories and refuses to clobber existing targets unless `--overwrite`).

---

## 2. `RR-009` Remediation — Crash-Consistent Approval Merging on Re-Import

Previously, re-importing an already-present `capsule_digest` returned idempotently without merging newly attached approvals in `<transfer_bundle>/approvals/`. `copy_verified_capsule_internal` now runs `merge_reimport_approvals_locked`:

1. Authenticates **every** candidate `.json` file in `<src>/approvals/` completely in memory BEFORE writing anything to `<dest>/approvals/`:
   - Enforces non-symlink regular JSON files with safe non-dot filenames and bounded read (`max_enterprise_approval_bytes`).
   - Enforces `nsep-enterprise-approval/v2` (`ENTERPRISE_APPROVAL_PAYLOAD_TYPE`) signed by active `TrustStore` `EnterpriseApproval` matching `(enterprise_id, approved_by_key_id)` and verifying against manifest & digest.
   - Rejects new unbound legacy `v1` approvals, approvals bound to foreign enclaves or stale `enclave_identity_generation` (against initialized local enclave identity), and exceeding `max_approval_files_per_capsule`.
2. Detects identical existing approvals (byte-for-byte SHA-256 match) idempotently without churn (`merged_approvals_count` counts newly merged files only).
3. Rejects any filename collision or same-`(enterprise_id, approved_by_key_id, enclave_identity_key_id, generation)` digest conflict fail-closed without modifying `<dest>/approvals/`.
4. Writes validated new approval files individually via `write_atomic_noclobber_nofollow(..., public = false)` (`0o600` temp + `fsync` + atomic link/rename) followed by `sync_dir_nofollow` and post-merge whole-capsule verification.

---

## 3. `RR-010` Resolution — `cbor4ii` Evaluation & Air-Gapped Multi-Target Vendoring

- **Canonical CBOR (`ADR 0007` Decision 1):** Empirical inspection confirmed `serde_ipld_dagcbor 0.7.0` guarantees deterministic RFC 8949 / DAG-CBOR encoding (sorted keys, shortest integers/lengths, duplicate-key rejection, indefinite-length rejection), whereas `cbor4ii::serde 1.2.5` omits canonical key sorting, duplicate detection, and canonical length rejection. OORT retains `serde_ipld_dagcbor 0.7.0` and keeps canonical CBOR conformance locked via unit tests.
- **Reproducible Multi-Target Offline Vendoring (`scripts/prepare-offline-vendor.sh`, `ADR 0007` Decision 2):** Generates a complete `vendor/` cache via `cargo vendor --locked`, emits `.cargo/config.toml` snippet + `vendor-checksums.sha256` + `vendor-manifest.json`, and verifies `cargo metadata --locked --offline --filter-platform <target>` across supported Linux/Android/macOS hosts (explicitly warning on any target missing platform-specific cache crates rather than faking universal offline coverage).
