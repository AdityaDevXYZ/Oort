# OORT Phase 2-B + Phase 2-C Security Closure & Exit Gate Assessment

- **Product:** OORT (`AdityaDevXYZ/Oort`, `branch: main`)
- **Protocol:** Nectrra Sealed Execution Protocol (`nsep/v0.1` + `nsep/v0.2`)
- **Scope:** Phase 2-B (Sealed Capsule Distribution) & Phase 2-C (Software Supply-Chain Assurance)
- **Independent Gates:**
  - Phase 1 Unix Prototype: `PHASE 1 EXIT CONDITIONALLY APPROVED` (`COND-005` resolved)
  - Phase 2-A Rootless OCI Runtime: `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M5`/`M7` remain awaiting dedicated rootless Linux VM; not altered here)
  - **Phase 2-B + Phase 2-C Engineering Gate:** **`PHASE 2-B & 2-C IMPLEMENTED AND VERIFIED ON UNIT / INTEGRATION / ADVERSARIAL / CLI SUITES`**

---

## 1. Exit Criteria Matrix

| Gate ID | Requirement | Implementing Evidence | Verification Evidence | Status |
|---|---|---|---|---|
| **P2B-01** | Standard RFC 9180 HPKE (`X25519`/`HKDF-SHA256`/`ChaCha20Poly1305`) + `XChaCha20Poly1305` OAE2 `StreamBE32` with explicit algorithm suite tags & zero custom crypto | [`sealing.rs`](../../crates/nsep-core/src/sealing.rs), [ADR 0004](../ADR/0004-phase2b-sealed-capsule-cryptography.md) | `sealing::tests` (incl. RFC 9180 official Base Mode KAT & X25519 low-order subgroup rejection), `sealed_capsule_phase_2b` | **PASS** |
| **P2B-02** | Non-circular `SealContext` canonical CBOR binding capsule/vendor/app/seq/execution reqs/salt/SBOM across digest table, HPKE envelopes, and every payload chunk | `SealContext`, `SealingHeader`, `WrappedDekRecipient` | Tamper/truncation/reordering/Aad mismatch & context swap unit + integration tests | **PASS** |
| **P2B-03** | Multi-recipient DEK wrapping (`MAX_SEALED_RECIPIENTS=128`), `TrustStore` global uniqueness across signing + recipient tables, fail-closed rotation & revocation | [`trust.rs`](../../crates/nsep-core/src/trust.rs) (`v0.2`), [`providers.rs`](../../crates/nsep-core/src/providers.rs) (`RecipientKeyProvider`), `oort-cp recipient` | `trust::tests`, `recipient_revocation_and_rotation_fail_closed`, `cli_phase2b_phase2c_sealed_supply_chain_recipient_and_revoke_e2e` | **PASS** |
| **P2B-04** | Decryption deferred strictly until verify, approval, anti-rollback, execution reqs & capability gates pass; transient plaintext confined to `0o700` staging/`rootfs/` & cleaned up | [`control_plane.rs`](../../crates/nsep-core/src/control_plane.rs), [`bundle.rs`](../../crates/nsep-core/src/oci_runtime/bundle.rs) | `sealed_capsule_multi_recipient_confidentiality_deploy_update_and_rollback_e2e`, `phase2b_sealed_capsule_executes_under_oci_runtime_adapter_and_cleans_staging` | **PASS** |
| **P2B-05** | `require_sealed` rejects `v0.1` & unsealed `v0.2`; strict `payload/` vs `sealed/` mutual exclusion; zero leaked key material in errors/`Debug` | [`capsule.rs`](../../crates/nsep-core/src/capsule.rs), [`providers.rs`](../../crates/nsep-core/src/providers.rs) | `policy_require_sealed_rejects_v1_and_unsealed_v2_and_detects_tampering`, `trust_store_v2_and_recipient_custody_security_invariants` | **PASS** |
| **P2C-01** | Bounded pure-Rust CycloneDX `1.5`/`1.6` & SPDX `2.3` JSON validation (size, depth, component count, canonical SHA-256 hex) | [`supply_chain.rs`](../../crates/nsep-core/src/supply_chain.rs), [ADR 0005](../ADR/0005-phase2c-supply-chain-assurance.md) | `supply_chain::tests`, `supply_chain_enforces_sbom_size_and_nesting_depth_limits` | **PASS** |
| **P2C-02** | Honest `SbomCompleteness` enforcement preventing `LocalFileInventory` promotion to `VendorAttested` | `generate_local_file_inventory_sbom`, `validate_sbom_json_bytes_with_declared` | `supply_chain_cyclonedx_spdx_local_inventory_honesty_and_provenance_policy`, CLI policy failure cases | **PASS** |
| **P2C-03** | DSSE `application/vnd.in-toto+json` + SLSA Provenance v1 verifying `KeyRole::VendorProvenance` (opt-in `VendorRelease`), full artifact subject coverage, anti-transplantation, `reproducibility_verified: false` | `sign_provenance_dsse`, `verify_provenance_dsse`, `OfflineVerificationReport` | `provenance_signing_and_binding_rejects_transplantation_and_wrong_role`, `supply_chain_phase_2c` | **PASS** |
| **SEC-01** | `#![forbid(unsafe_code)]`, MSRV `1.88`, `deny.toml` (`advisories`, `yanked`, `wildcards`, `licenses`, `sources`), zero Phase 1/2-A regressions | Workspace `Cargo.toml`/`Cargo.lock`/`deny.toml` | `cargo fmt --check`, `cargo clippy -D warnings`, `154` non-ignored offline tests (`1` Tier 3 Linux OCI `#[ignore]` preserved) | **PASS** |

---

## 2. Preserved Security Boundaries & Explicit Non-Claims

1. **Software Custody Simulation Only:** `LocalSoftwareRecipientKeyProvider` stores `0o600` X25519 keys on disk and is marked `SIMULATED - NOT FOR PRODUCTION`. It does not defend against a privileged host administrator (`TA-1`), physical storage snapshots, or cold-boot memory capture. Real hardware TPM 2.0 / HSM / TEE key custody belongs to Phase 3.
2. **Best-Effort `Zeroizing` Boundary:** Clearing buffers on Rust drop reduces memory exposure lifetime in normal execution, not OS page caches/swap or vendor prior retention during packaging.
3. **Plaintext Staging During Authorized Execution:** Authorized deployments decrypt chunks into `0o700` host staging or container `rootfs/` directories (cleaned on completion/crash). Memory-encrypted confidential execution (AMD SEV-SNP / Intel TDX / NVIDIA CC) is deferred to Phase 3.
4. **Tier 3 Real Linux OCI Qualification Remains Separate:** `phase2b_sealed_capsule_executes_under_oci_runtime_adapter_and_cleans_staging` validates sealed `OciRuntimeAdapter` `rootfs/` assembly & execution under mocked `crun` subreaper tests (Tier 1/2). Real Linux cgroup/userns kernel enforcement (`T-OCI-01`..`T-OCI-16`) remains `BLOCKED` pending a dedicated rootless Linux VM (`P2A-M5`/`M7`).
5. **Phase 2-D Policy Engine Scope:** Generalized OPA/Rego policy enforcement, offline OSV vulnerability intelligence, signed `EnterpriseAssuranceEvidenceV1` bundles, `RR-009` re-import approval merge, and `RR-010` vendoring are documented and verified separately in [`PHASE_2_D_EXIT_CRITERIA.md`](PHASE_2_D_EXIT_CRITERIA.md).
