# OORT Engineering Roadmap

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1`)  
**Current Phase:** Phase 1 Unix Prototype Conditionally Approved (`COND-005` Resolved) — **Phase 2-A Decision:** `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M1`..`M4`, `M6` Complete; `P2A-M5`/`M7` Awaiting Dedicated Rootless Linux VM)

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

## Phase 2: Real Container Runtime, AEAD Sealing & Compliance Engine (`v0.2`) *(In Architecture Design / Next Implementation)*
- **Objective:** Replace the local demo runner with rootless OCI workload isolation (`Phase 2-A`), add AEAD payload layer encryption/DEK wrapping (`Phase 2-B`), integrate SBOM/provenance (`Phase 2-C`), and enforce Policy-as-Code (`Phase 2-D`).
- **Key Workstreams:**
  - **Phase 2-A (OCI Runtime Adapter — `P2A-M1`..`M4`, `M6` Complete; `P2A-M5`/`M7` Blocked on Linux Host):** Direct rootless OCI execution via `crun` (primary) / `runc` (compatible) per [ADR 0003](ADR/0003-oci-runtime-integration.md) and [`docs/PHASE_2/OCI_RUNTIME_ARCHITECTURE.md`](PHASE_2/OCI_RUNTIME_ARCHITECTURE.md). Implemented `HostCapabilityProbe`, `RuntimeBinaryVerifier`, `nsep-exec-req/v3`, `RootfsAssembler`, `OciBundleBuilder`, `OciEngineDriver`, `PreStartVerifier`, `PendingExecutionTx` orphan reaper, `OciRuntimeAdapter`, and `oort-cp deploy/update --runtime oci` + `runtime cleanup [--reconcile]`. Tier 1/2 unit, mocked subreaper, and CLI tests pass; normal CI emits `STATIC CI PASSED — OCI TIER 3 QUALIFICATION NOT YET ESTABLISHED`, and Tier 3 (`T-OCI-01`..`T-OCI-16` via [`.github/workflows/oci-linux-qualification.yml`](../.github/workflows/oci-linux-qualification.yml)) awaits a dedicated rootless Linux VM per [`ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md).
  - **Phase 2-B (AEAD Sealing):** Streaming AEAD layer encryption (`AES-256-GCM` / `ChaCha20-Poly1305`) and policy-gated DEK wrapping (`RR-011`).
  - **Phase 2-C / 2-D (Supply Chain & Compliance Engine):** SPDX 2.3/3.0 / CycloneDX SBOM & in-toto SLSA provenance verification, Policy-as-Code Compliance Engine (OPA/Cedar), re-import approval merging (`RR-009`), multi-target `cargo vendor`, and direct `cbor4ii` evaluation (`RR-010`).
- **Exit Gate:** Unmodified containerized AI inference demo runs in network-isolated OCI runtime under NSEP dual-authority and produces signed assurance bundles.

---

## Phase 3: Hardware-Backed Attestation, Key Custody & Full TUF Updates (`v0.3`)
- **Objective:** Implement production security providers behind the Phase 1 trait boundaries.
- **Key Workstreams:**
  - **Attestation Providers:** TPM 2.0 quote verification + TEE attestation (Intel TDX / AMD SEV-SNP; NVIDIA Confidential Computing GPU attestation investigation/adapter).
  - **Hardware Anti-Rollback:** TPM 2.0 NV monotonic counters / PKCS#11 HSM counter integration replacing file-based simulation.
  - **Key Custody:** PKCS#11 / HSM vendor signing and enterprise key unwrapping.
  - **Full TUF Offline Repository:** Complete TUF role separation (`root`, `targets`, `snapshot`, epoch `timestamp`), threshold signing, and key rotation workflows offline.
- **Exit Gate:** Hardware-backed attestation and anti-rollback verified on physical/CI-accessible TPM/TEE test targets; independent security design review of key release & rollback flows.

---

## Phase 4: Vendor Distribution Portal, Support Layer & Pilot Hardening (`v1.0-rc`)
- **Objective:** Deliver vendor-side operational tooling, privacy-preserving diagnostics, and pilot readiness.
- **Key Workstreams:**
  - **Vendor Distribution Portal:** Release catalog, customer entitlement issuance, offline bundle export, and receipt reconciliation/auditing API + UI.
  - **Support & Diagnostics Layer:** Redacted, schema-validated diagnostic bundle export and offline troubleshooting tooling.
  - **Hardening & Audits:** Fuzzing of capsule/receipt parsers, reproducible builds for OORT binaries, third-party cryptography/architecture audit.
- **Exit Gate:** Successful multi-week simulated air-gapped pilot between separate Vendor and Enterprise environments with external audit findings remediated.
