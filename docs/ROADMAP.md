# OORT Engineering Roadmap

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1` + `NSEP v0.2`)  
**Current Phase:** Phase 1 Unix Prototype Conditionally Approved (`COND-005` Resolved) | **Phase 2-A:** `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M1`..`M4`, `M6` Complete; `P2A-M5`/`M7` Awaiting Dedicated Rootless Linux VM) | **Phase 2-B, 2-C & 2-D:** Implemented & Tier 1/2 Verified (`nsep/v0.2` HPKE + `StreamBE32` Sealing, SBOM & SLSA Provenance, Sandboxed Rego Policy, OSV Intelligence & Signed Assurance Evidence; [`PHASE_2_B_C_EXIT_CRITERIA.md`](SECURITY_ASSURANCE/PHASE_2_B_C_EXIT_CRITERIA.md), [`PHASE_2_D_EXIT_CRITERIA.md`](SECURITY_ASSURANCE/PHASE_2_D_EXIT_CRITERIA.md)) | **Phase 3-A:** Offline TUF v1.0.37 Software Infrastructure Implemented & Offline Verified (`ADR 0008`, [`PHASE_3_A_EXIT_CRITERIA.md`](SECURITY_ASSURANCE/PHASE_3_A_EXIT_CRITERIA.md); Hardware Roots Deferred in [`PHASE_3_DEFERRED_WORK.md`](SECURITY_ASSURANCE/PHASE_3_DEFERRED_WORK.md))

---

## Milestone Overview

```mermaid
flowchart LR
    P0["Phase 0: Architecture & Spec<br/>(Completed)"] --> P1["Phase 1: Unix MVP Prototype<br/>(Completed — Phase 1.3-B Closed)"]
    P1 --> P2["Phase 2: OCI Runtime, AEAD,<br/>SBOM/in-toto & Policy Engine"]
    P2 --> P3["Phase 3: Hardware Roots<br/>(TPM / TEE / HSM / Full TUF)"]
    P3 --> P4["Phase 4: Vendor Portal,<br/>Diagnostics & Pilot"]
```

---

## Phase 0: Architecture & Specification *(Completed)*
- **Objective:** Establish foundational architecture, trust model, protocol boundaries, MVP scope, and ADRs before writing application code.
- **Deliverables:** `README.md`, `PRODUCT_BRIEF.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `MVP_SCOPE.md`, `ROADMAP.md`, `ADR/0001-foundational-decisions.md`.

---

## Phase 1: MVP — Local End-to-End Unix Prototype (`v0.1`) *(Completed)*
- **Objective:** Build the core Rust workspace and verify the end-to-end NSEP lifecycle locally on POSIX/Unix using honest simulated hardware boundaries.
- **Delivered Workstreams (`v0.1.0` + Phase 1.1–1.3-B Hardening):**
  - `nsep-core` library: canonical CBOR (`serde_ipld_dagcbor`), DSSE v1 PAE (`dsse 0.1.7`), `TrustStore` v0.1 (`Vendor`/`Enterprise`/`Nectrra`), persistent software enclave instance identity + authenticated generation rotation, enclave-bound `EnterpriseApproval` v2, `ExecutionRequirements` v2, bounded 64 KiB streaming pack/verify/stage, scoped CBOR-v2 hash-chained `UsageLedger` + outbox receipts, atomic import/activation floor separation (`FileAntiRollbackStore`), cooperative `flock` + per-inode acyclic locks (`lock.rs`), and WAL crash recovery. (Note: AEAD layer encryption, SBOM/in-toto verification, OCI containers, and full offline TUF remain explicitly deferred to Phase 2/3 per `ADR/0002` Decision 4.)
  - `oort-pkg` CLI: `keygen`, atomic `pack`, strict `inspect`, `verify` (enforcing `--target-identity` when `--require-approval`), and `receipt verify`.
  - `oort-cp` CLI: `keygen`, `identity {init, show, rotate, recover}`, `inspect`, `verify`, `import`, `approve`, `deploy`, `usage {export, recover}`, `receipt verify`, and monotonic `update`.
  - Assurance & CI gates: `#![forbid(unsafe_code)]`, `cargo clippy -D warnings`, offline unit/integration/`SIGKILL`/concurrency suite, `deny.toml`, and `.github/workflows/security-ci.yml` (`cargo-audit` / `cargo-deny` connected CI gate).
- **Phase 1 Exit Status:** `PHASE 1 EXIT CONDITIONALLY APPROVED` (approved for local/Linux Unix protocol prototype; non-production boundary `COND-001` and Unix/POSIX `flock` constraint `COND-003` permanently apply; connected CI gate `COND-005` resolved on `2461d50` via Run `48267407659`; see `docs/SECURITY_ASSURANCE/PHASE_1_3_B_CONSOLIDATED_CLOSURE.md`).

---

## Phase 2: Real Container Runtime, AEAD Sealing & Compliance Engine (`v0.2`) *(Phase 2-B/C/D Complete & Tier 1/2 Verified; Phase 2-A Tier 3 Linux Qual Blocked)*
- **Objective:** Replace the local demo runner with rootless OCI workload isolation (`Phase 2-A`), add AEAD payload layer encryption/DEK wrapping (`Phase 2-B`), integrate SBOM/provenance (`Phase 2-C`), and enforce Policy-as-Code (`Phase 2-D`).
- **Key Workstreams:**
  - **Phase 2-A (OCI Runtime Adapter — `P2A-M1`..`M4`, `M6` Complete; `P2A-M5`/`M7` Blocked on Linux Host):** Direct rootless OCI execution via `crun` (primary) / `runc` (compatible) per [ADR 0003](ADR/0003-oci-runtime-integration.md) and [`docs/PHASE_2/OCI_RUNTIME_ARCHITECTURE.md`](PHASE_2/OCI_RUNTIME_ARCHITECTURE.md). Implemented `HostCapabilityProbe`, `RuntimeBinaryVerifier`, `nsep-exec-req/v3`, `RootfsAssembler`, `OciBundleBuilder`, `OciEngineDriver`, `PreStartVerifier`, `PendingExecutionTx` orphan reaper, `OciRuntimeAdapter`, and `oort-cp deploy/update --runtime oci` + `runtime cleanup [--reconcile]`. Tier 1/2 unit, mocked subreaper, and CLI tests pass; normal CI emits `STATIC CI PASSED — OCI TIER 3 QUALIFICATION NOT YET ESTABLISHED`, and Tier 3 (`T-OCI-01`..`T-OCI-16` via [`.github/workflows/oci-linux-qualification.yml`](../.github/workflows/oci-linux-qualification.yml)) awaits a dedicated rootless Linux VM per [`ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md).
  - **Phase 2-B (Sealed Capsule Distribution — *Implemented & Tier 1/2 Verified*):** [`ADR 0004`](ADR/0004-phase2b-sealed-capsule-cryptography.md), [`SEALED_CAPSULE_SPEC.md`](PHASE_2/SEALED_CAPSULE_SPEC.md), [`KEY_LIFECYCLE.md`](PHASE_2/KEY_LIFECYCLE.md). Added `nsep/v0.2` sealed bundles (`sealed/sha256/<ct_hex>` via `XChaCha20Poly1305` `StreamBE32` + `HKDF-SHA256`), RFC 9180 HPKE multi-recipient DEK wrapping (`X25519`), `TrustStore v0.2` recipient registry + fail-closed revocation (`oort-cp keygen --role recipient`, `recipient list|revoke`), `LocalSoftwareRecipientKeyProvider` (`SIMULATED - NOT FOR PRODUCTION`), deferred unwrap into `0o700` staging/`rootfs/`, and full `OciRuntimeAdapter` sealed rootfs support.
  - **Phase 2-C (Offline Software Supply-Chain Assurance — *Implemented & Tier 1/2 Verified*):** [`ADR 0005`](ADR/0005-phase2c-supply-chain-assurance.md), [`SBOM_AND_PROVENANCE.md`](PHASE_2/SBOM_AND_PROVENANCE.md), [`OFFLINE_DEPLOYMENT_AND_VERIFICATION.md`](PHASE_2/OFFLINE_DEPLOYMENT_AND_VERIFICATION.md). Added strictly bounded pure-Rust CycloneDX `1.5`/`1.6` & SPDX `2.3` JSON validation, honest `SbomCompleteness` tracking (`LocalFileInventory` never promoted to `VendorAttested`), DSSE-signed in-toto v1 / SLSA Provenance v1 verification (`VendorProvenance` role separation, complete subject coverage, `reproducibility_verified: false`), and structured `OfflineVerificationReport`.
  - **Phase 2-D (Policy-as-Code Compliance Engine, OSV Intelligence, Signed Assurance Evidence & Deferred Hardening — *Implemented & Tier 1/2 Verified*):** [`ADR 0006`](ADR/0006-phase2d-policy-engine-and-vulnerability-intel.md), [`ADR 0007`](ADR/0007-phase2d-rr009-merge-and-rr010-cbor-vendor.md), [`POLICY_AND_VULNERABILITY.md`](PHASE_2/POLICY_AND_VULNERABILITY.md), [`ASSURANCE_EVIDENCE_SPEC.md`](PHASE_2/ASSURANCE_EVIDENCE_SPEC.md). Added sandboxed `regorus 0.11.0` Rego policy bundles (`oort-cp policy`, `KeyRole::EnterprisePolicy`, monotonic `policy_floor.json` + WAL), offline OSV feed import & `crates.io`/`npm`/`Go`/`PyPI` SBOM scanning (`oort-cp vulnerability`, `KeyRole::EnterpriseVulnerabilityFeed`, honest `Unknown`/`unverified` freshness), signed `EnterpriseAssuranceEvidenceV1` generation/verification/export (`oort-cp assurance`, `KeyRole::EnterpriseAssurance`), crash-consistent re-import approval merging (`RR-009`), empirical `cbor4ii` vs `serde_ipld_dagcbor` retention + multi-target [`scripts/prepare-offline-vendor.sh`](../scripts/prepare-offline-vendor.sh) (`RR-010`).
- **Exit Gate:** Unmodified containerized AI inference demo runs in network-isolated OCI runtime under NSEP dual-authority and produces signed assurance bundles.

---

## Phase 3: Offline TUF Updates & Hardware-Backed Roots (`v0.3`) *(Phase 3-A Software TUF Complete; Hardware Roots Deferred)*
- **Objective:** Implement standards-based offline TUF distribution (`Phase 3-A`) and replace software-simulated hardware boundaries with real TPM/TEE/HSM hardware providers (`Phase 3-B`+).
- **Key Workstreams:**
  - **Phase 3-A — Full Offline TUF v1.0.37 Repository Infrastructure *(Software-Only Implemented — [`ADR 0008`](ADR/0008-phase3a-offline-tuf-repository-architecture.md), [`TUF_OFFLINE_REPOSITORY_SPEC.md`](PHASE_3/TUF_OFFLINE_REPOSITORY_SPEC.md))*:** Complete TUF v1.0.37 `Root`/`Targets`/`Snapshot`/`Timestamp` + prioritized delegation roles, `olpc-cjson`, `Ed25519` + `ECDSA P-256`, offline detached multi-party ceremonies, sequential Root rotation + §5.3.11 purge, §6.2 consistent snapshots, enclave WAL recovery, mandatory `--trusted-epoch-s`, `oort-pkg repository` & `oort-cp repository` CLIs, and `TUF -> NSEP` import handoff (`SIMULATED - NOT FOR PRODUCTION` software key custody & floors).
  - **Remaining Hardware Phase 3 Work *(Explicitly Deferred — [`PHASE_3_DEFERRED_WORK.md`](SECURITY_ASSURANCE/PHASE_3_DEFERRED_WORK.md))*:**
    - **Attestation Providers:** TPM 2.0 quote verification + TEE attestation (Intel TDX / AMD SEV-SNP; NVIDIA Confidential Computing GPU attestation).
    - **Hardware Anti-Rollback & Clocks:** TPM 2.0 NV monotonic counters, HSM counters, and hardware-attested trusted clocks replacing file-based simulation & manual `--trusted-epoch-s`.
    - **Key Custody:** PKCS#11 / HSM vendor signing, TUF hardware custody, and enterprise recipient key unwrapping.
- **Exit Gate:** Phase 3-A passes software-only TUF v1.0.37 + NSEP CI verification cleanly; overall Phase 3 exit awaits physical/CI-accessible TPM/TEE/HSM hardware qualification plus independent security review.

---

## Phase 4: Vendor Distribution Portal, Support Layer & Pilot Hardening (`v1.0-rc`)
- **Objective:** Deliver vendor-side operational tooling, privacy-preserving diagnostics, and pilot readiness.
- **Key Workstreams:**
  - **Vendor Distribution Portal:** Release catalog, customer entitlement issuance, offline bundle export, and receipt reconciliation/auditing API + UI.
  - **Support & Diagnostics Layer:** Redacted, schema-validated diagnostic bundle export and offline troubleshooting tooling.
  - **Hardening & Audits:** Fuzzing of capsule/receipt parsers, reproducible builds for OORT binaries, third-party cryptography/architecture audit.
- **Exit Gate:** Successful multi-week simulated air-gapped pilot between separate Vendor and Enterprise environments with external audit findings remediated.
