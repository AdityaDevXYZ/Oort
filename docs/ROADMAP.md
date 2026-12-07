# OORT Engineering Roadmap

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP`)  
**Current Phase:** Phase 0 — Architecture & Specification

---

## Milestone Overview

```mermaid
flowchart LR
    P0["Phase 0: Architecture & Spec<br/>(Current)"] --> P1["Phase 1: MVP Local Lifecycle<br/>(NSEP Core + Simulated Providers)"]
    P1 --> P2["Phase 2: OCI Runtime &<br/>Compliance Engine"]
    P2 --> P3["Phase 3: Hardware Roots<br/>(TPM / TEE / HSM / TUF)"]
    P3 --> P4["Phase 4: Vendor Portal,<br/>Diagnostics & Pilot"]
```

---

## Phase 0: Architecture & Specification *(Current)*
- **Objective:** Establish foundational architecture, trust model, protocol boundaries, MVP scope, and ADRs before writing application code.
- **Deliverables:**
  - `README.md`, `PRODUCT_BRIEF.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `MVP_SCOPE.md`, `ROADMAP.md`, `ADR/0001-foundational-decisions.md`.
- **Exit Gate:** Stakeholder review and explicit approval of architecture and MVP scope.

---

## Phase 1: MVP — Local End-to-End Lifecycle (`v0.1`)
- **Objective:** Build the core Rust workspace and verify the full 9-step NSEP lifecycle locally using simulated hardware boundaries.
- **Key Workstreams:**
  - `nsep-core` library: canonical capsule format, AEAD layer sealing/unsealing, DSSE envelopes, Trust Registry loader, hash-chained ledger, strict receipt schema validator, trait boundaries (`AttestationProvider`, `AntiRollbackStore`, `KeyCustodyProvider`).
  - `oort-pkg` CLI: deterministic packaging, SBOM/provenance attachment, capsule signing, receipt verification, update bundle generation.
  - `oort-cp` CLI/daemon: offline verification, import, enterprise co-signing, simulated attestation check, demo workload execution, metering, receipt export, update processing.
  - End-to-end automated test suite including negative/tamper cases.
- **Exit Gate:** All 9 MVP lifecycle steps and tamper-detection tests pass reproducibly offline; zero custom crypto primitives; clear simulation labeling.

---

## Phase 2: Real Container Runtime & Compliance/Assurance Engine (`v0.2`)
- **Objective:** Replace the local demo runner with real OCI workload execution and deepen policy-as-code & model provenance verification.
- **Key Workstreams:**
  - OCI Runtime Adapter (`containerd` / `crun` / rootless container execution without outbound network namespaces).
  - Full SBOM (SPDX 2.3/3.0 & CycloneDX) and in-toto SLSA provenance verification.
  - Policy-as-Code Compliance & Assurance Engine (OPA/Rego or Cedar integration) generating signed Assurance Evidence Bundles.
  - AI Model Lifecycle Registry (`Imported` -> `Approved` -> `Active` -> `Deprecated` -> `Revoked`) and weight-shard verification.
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
