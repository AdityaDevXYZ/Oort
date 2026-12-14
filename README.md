# OORT — Air-Gapped AI Distribution and Control Plane

**Organization:** NECTRRA  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1` + `NSEP v0.2`)  
**Phase:** Phase 1 Unix Prototype Conditionally Approved (`v0.1.0`) | Phase 2-A Decision: `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M1`..`M4`, `M6` Implemented + Tier 1/2 Verified; `P2A-M5` Real Linux Qualification Blocked) | **Phase 2-B, 2-C & 2-D:** Implemented & Tier 1/2 Verified (`nsep/v0.2` HPKE + `StreamBE32` Sealing, CycloneDX/SPDX SBOM, in-toto/SLSA Provenance, Sandboxed Rego Policy, OSV Intelligence & Signed Assurance Evidence) | **Phase 3-A:** Software-Only Offline TUF v1.0.37 Repository & Update Verification Implemented (`ADR 0008`; Software Custody & Manual Trusted Epoch)

> [!IMPORTANT]
> **Current Status — Not Yet Certified for Production (`SIMULATED HARDWARE ROOTS / LINUX OCI QUALIFICATION PENDING`):**  
> This repository implements the **Phase 1 NSEP v0.1 Unix prototype**, the **Phase 2-A Direct Rootless OCI Runtime Adapter (`crun`/`runc`, `ADR 0003`)**, **Phase 2-B/2-C Sealed Distribution & Offline Supply-Chain Assurance (`nsep/v0.2`, `ADR 0004`, `ADR 0005`)**, **Phase 2-D Offline Policy-as-Code, OSV Vulnerability Intelligence & Signed Assurance Evidence (`ADR 0006`, `ADR 0007`)**, and **Phase 3-A Offline TUF v1.0.37 Repository Infrastructure (`ADR 0008`)** across `crates/nsep-core`, `crates/oort-pkg`, `crates/oort-cp`, and `examples/demo-workload` (`#![forbid(unsafe_code)]` across workspace crates).  
> Enclave identity custody, Enterprise HPKE recipient custody (`LocalSoftwareRecipientKeyProvider`), Enterprise policy/feed/assurance signing keys, local TUF role keys (`LocalSoftwareTufKey`), file-backed rollback/version counters (`repo_state.json`, `FileAntiRollbackStore`), operator `--trusted-epoch-s`, and attestation quotes remain software-simulated until Phase 3 TPM/TEE/HSM providers (`SIMULATED - NOT FOR PRODUCTION`). Authorized payloads decrypt only into transient `0o700` staging/`rootfs/` during execution. Tier 3 real Linux kernel behavioral qualification of `OciRuntimeAdapter` (`P2A-M5`) remains blocked pending a rootless Linux host with delegated cgroup v2 controllers (`cpu`/`memory`/`pids`) and unrestricted user namespaces (`docs/SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md`).

---

## Overview

**OORT** is infrastructure developed by **NECTRRA** that enables software and AI vendors to package, deterministically seal, distribute, verify, execute, update, meter, and license proprietary applications and AI models inside disconnected (air-gapped), high-security enterprise environments.

OORT separates **Vendor**, **Enterprise**, and **NECTRRA** trust domains so that:
- **Vendors** retain control over release integrity, model provenance, and licensing entitlements.
- **Enterprises** retain sovereign control over what enters their air-gapped enclave, what executes on their infrastructure, and what usage/diagnostic data leaves the boundary.
- **NECTRRA** defines the open/verifiable protocol (**NSEP**), reference tooling, and schema specifications without acting as a centralized master key escrow or runtime kill-switch authority.

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [Product Brief](docs/PRODUCT_BRIEF.md) | Problem statement, mission, personas, capabilities across the 7 subsystems, and non-goals |
| [System Architecture](docs/ARCHITECTURE.md) | Detailed design of the 7 subsystems, NSEP protocol components, trust domains, and data flows |
| [Threat Model](docs/THREAT_MODEL.md) | Trust boundaries, threat actors, attack surfaces, security assumptions, and explicit non-guarantees |
| [MVP Scope](docs/MVP_SCOPE.md) | Local end-to-end lifecycle target, implemented vs. deferred controls, and acceptance criteria |
| [Roadmap](docs/ROADMAP.md) | Phased delivery milestones from Phase 1 Unix prototype through hardware-backed production readiness |
| [ADR 0001: Foundational Decisions](docs/ADR/0001-foundational-decisions.md) | Core technical choices, trade-offs, standards alignment, and abstraction boundaries |
| [ADR 0002: Phase 1 Protocol Decisions](docs/ADR/0002-phase1-protocol-decisions.md) | Phase 1 crate selections, canonical CBOR/DSSE schemas, and security addenda |
| [ADR 0003: OCI Runtime Integration](docs/ADR/0003-oci-runtime-integration.md) | Phase 2-A direct rootless OCI engine selection (`crun` primary / `runc` compat) |
| [ADR 0004: Phase 2-B Sealed Capsule Cryptography](docs/ADR/0004-phase2b-sealed-capsule-cryptography.md) | `nsep/v0.2` RFC 9180 HPKE + `XChaCha20Poly1305` `StreamBE32` & `TrustStore v0.2` recipient custody |
| [ADR 0005: Phase 2-C Supply-Chain Assurance](docs/ADR/0005-phase2c-supply-chain-assurance.md) | Bounded CycloneDX/SPDX validation, `SbomCompleteness` honesty & in-toto/SLSA v1 DSSE binding |
| [ADR 0006: Phase 2-D Policy Engine & OSV Intelligence](docs/ADR/0006-phase2d-policy-engine-and-vulnerability-intel.md) | `regorus 0.11.0` sandboxed Rego engine & offline OSV SBOM intelligence architecture |
| [ADR 0007: Phase 2-D RR-009 Merge & RR-010 CBOR/Vendor](docs/ADR/0007-phase2d-rr009-merge-and-rr010-cbor-vendor.md) | Re-import approval merge (`RR-009`), `serde_ipld_dagcbor` retention & offline vendor script (`RR-010`) |
| [ADR 0008: Phase 3-A Offline TUF Architecture](docs/ADR/0008-phase3a-offline-tuf-repository-architecture.md) | Pure-Rust TUF v1.0.37 adapter selection, OLPC canonical JSON, `Ed25519`/`P-256` & `--trusted-epoch-s` |
| [Security Assurance Closure (Phase 1)](docs/SECURITY_ASSURANCE/PHASE_1_3_B_CONSOLIDATED_CLOSURE.md) | Phase 1.3-B consolidated security remediation, exit criteria, and residual risk status |
| [Phase 2-A Exit & Linux Qual Gate](docs/SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md) | Phase 2-A milestone verification ledger and Tier 3 Linux qualification status |
| [Phase 2-B & 2-C Exit Closure](docs/SECURITY_ASSURANCE/PHASE_2_B_C_EXIT_CRITERIA.md) | Phase 2-B/2-C sealed distribution & supply-chain assurance matrix + honest simulation bounds |
| [Phase 2-D Exit Closure](docs/SECURITY_ASSURANCE/PHASE_2_D_EXIT_CRITERIA.md) | Phase 2-D Policy-as-Code, OSV matching, Assurance Evidence & `RR-009`/`RR-010` exit gate |
| [Phase 3-A Exit Criteria](docs/SECURITY_ASSURANCE/PHASE_3_A_EXIT_CRITERIA.md) | Phase 3-A software-only offline TUF v1.0.37 gate, interoperability evidence & deferred boundary |
| [Phase 3 Deferred Hardware Work](docs/SECURITY_ASSURANCE/PHASE_3_DEFERRED_WORK.md) | Remaining TPM/TEE/HSM, hardware clock, counter & Tier 3 Linux VM deferred workstreams |
| [TUF Offline Repository Spec](docs/PHASE_3/TUF_OFFLINE_REPOSITORY_SPEC.md) | TUF v1.0.37 transfer/enclave layout, detached ceremonies, WAL commit & TUF-to-NSEP handoff |
| [Sealed Capsule Spec (`nsep/v0.2`)](docs/PHASE_2/SEALED_CAPSULE_SPEC.md) | Envelope encryption architecture, `SealContext`, OAE2 `StreamBE32`, and layout rules |
| [Recipient Key Lifecycle](docs/PHASE_2/KEY_LIFECYCLE.md) | `TrustStore v0.2` X25519 recipient enrollment, rotation, fail-closed revocation & software limits |
| [SBOM & SLSA Provenance Spec](docs/PHASE_2/SBOM_AND_PROVENANCE.md) | CycloneDX `1.5`/`1.6`, SPDX `2.3`, `SbomCompleteness` honesty & in-toto/SLSA v1 verification |
| [Policy & OSV Intelligence Spec](docs/PHASE_2/POLICY_AND_VULNERABILITY.md) | Signed `PolicyBundleV1`, Rego sandboxing, enforcement modes, and offline OSV feed rules |
| [Assurance Evidence Spec & RR-009/010](docs/PHASE_2/ASSURANCE_EVIDENCE_SPEC.md) | Signed `EnterpriseAssuranceEvidenceV1`, non-contradiction invariants & vendoring workflow |
| [Offline Verify & Deploy Lifecycle](docs/PHASE_2/OFFLINE_DEPLOYMENT_AND_VERIFICATION.md) | Dual-authority verification order, `OfflineVerificationReport` & `oort-pkg`/`oort-cp` CLI walkthrough |
| [Rootless Linux Qual Host Spec](docs/PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md) | Reproducible Linux VM setup & self-hosted runner spec for Tier 3 `T-OCI-01`..`16` |

---

## High-Level System Topology

```mermaid
flowchart LR
    subgraph VendorDomain["Vendor Trust Domain (Connected / Build Enclave)"]
        V_SDK["1. Capsule SDK / Packager"]
        V_PORTAL["6. Vendor Distribution Portal"]
        V_SDK --> V_PORTAL
    end

    subgraph NectrraDomain["NECTRRA Trust Domain (Protocol & Reference Specs)"]
        N_SPEC["NSEP Schemas & Reference Tooling"]
        N_TRUST["5. Trust Registry (Root Metadata)"]
    end

    subgraph Transfer["Offline / Air-Gap Boundary"]
        MEDIA["Physical Media / Unidirectional Transfer<br/>(Capsule Bundles & Signed Receipts)"]
    end

    subgraph EnterpriseDomain["Enterprise Trust Domain (Air-Gapped Enclave)"]
        E_CP["2. Air-Gapped Control Plane"]
        E_COMP["3. Compliance & Assurance Engine"]
        E_METER["4. Offline Metering & Licensing"]
        E_SUP["7. Support & Diagnostics Layer"]
        E_CP --> E_COMP
        E_CP --> E_METER
        E_CP --> E_SUP
    end

    V_PORTAL -->|Sealed Capsule + TUF Repo| MEDIA
    MEDIA -->|Verified Import| E_CP
    E_METER -->|Schema-Constrained Signed Receipt| MEDIA
    MEDIA -->|Reconciliation| V_PORTAL
    N_SPEC -.->|Protocol & Schema Definitions| V_SDK
    N_SPEC -.->|Protocol & Schema Definitions| E_CP
    N_TRUST -.->|Domain Root Metadata| V_SDK
    N_TRUST -.->|Domain Root Metadata| E_CP
```

---

## Core Protocol Components (NSEP)

1. **Deterministic Sealed Capsule Format (`nsep/v0.1` Integrity & `nsep/v0.2` AEAD Sealing)** — Supports reproducible `nsep/v0.1` content-addressed bundles (`manifest.cbor`, `payload/sha256/<hex>`, `signatures/vendor.dsse.json`, `approvals/`) alongside `nsep/v0.2` confidentiality-sealed capsules (`sealed/sha256/<ct_hex>` via `XChaCha20Poly1305` `StreamBE32`, multi-recipient RFC 9180 HPKE DEK wraps for Enterprise `TrustStore v0.2` recipients, encrypted plaintext digest table, `supply_chain/sbom.json`, and `signatures/provenance.dsse.json`). Hardware HSM/TPM DEK unwrapping remains deferred to Phase 3.
2. **Enclave Identity & Policy-Based Execution Gate (`Simulated` in Phase 1)** — Persists software enclave identity (`LocalSoftwareEnclaveIdentityProvider`), validates live challenge PoP + `ExecutionRequirements` (`nsep-exec-req/v2`), and rejects non-simulated/hardware claims fail-closed until TPM/TEE providers land in Phase 3.
3. **Vendor & Enterprise Dual-Authority Execution Approval (`Implemented`)** — Requires active trusted `VendorRelease` signatures on `manifest.cbor` and `EnterpriseApproval` v2 (`nsep-enterprise-approval/v2`) cryptographically bound to the target enclave instance key fingerprint and generation.
4. **Cryptographically Verifiable Usage Ledger (`Implemented`)** — Per-application scoped append-only JSONL ledgers chained with RFC 8949 canonical CBOR v2 SHA-256 event hashes (`USAGE_EVENT_HASH_DOMAIN`, `simulated_metering: true`).
5. **Anti-Rollback Accounting State & Locks (`Simulated` in Phase 1)** — Monotonic `release_sequence` activation floors separated from `import_capsule`, WAL recovery (`PendingActivationTx`, `PendingUsageRecord`, `PendingExportTx`, `PendingEnclaveRotationTx`), and cooperative Unix `flock` + in-process per-inode acyclic locking (`TsLock(0) -> Enclave(1) -> Capsule(2)/Metering(2) -> AntiRollback(3)`). Hardware monotonic counters are deferred to Phase 3.
6. **Schema-Constrained Signed Usage Receipts (`Implemented`)** — Strictly allowlisted CBOR/DSSE receipts exported via `oort-cp usage export` and verified via `oort-cp receipt verify` / `oort-pkg receipt verify`.
7. **Verifiable Disconnected Software Updates (`Phase 1 Floor` + `Phase 3-A Full Offline TUF v1.0.37`)** — Enforces strictly increasing authenticated `release_sequence` updates (`oort-cp update`) alongside full offline TUF v1.0.37 repository distribution and verification (`oort-pkg repository`, `oort-cp repository`, `ADR 0008`): independent `Root`/`Targets`/`Snapshot`/`Timestamp` role separation, prioritized delegated targets, OLPC Canonical JSON (`olpc-cjson`) `Ed25519` + `ECDSA P-256`, offline detached multi-party ceremonies, sequential `N -> N+1` Root rotation with §5.3.11 purge, §6.2 consistent snapshots, WAL crash recovery (`.pending_tuf_tx.json`), mandatory explicit `--trusted-epoch-s` (fail-closed `Indeterminate` without wall-clock fallback), and fail-closed `TUF -> NSEP + Phase 2-B/C/D` handoff (`oort-cp repository import`). Software TUF keys, file-backed TUF/anti-rollback floors, and manual trusted clocks remain honest software boundaries until Phase 3 hardware HSM/TPM/TEE modules land.
8. **Supply-Chain Assurance, Policy-as-Code & OCI Containment (`Phase 2-B/C/D Implemented & Tier 1/2 Verified`; `Phase 2-A Qual Blocked`)** — Offline verification validates CycloneDX `1.5`/`1.6` and SPDX `2.3` JSON SBOMs (`SbomCompleteness` rejecting `LocalFileInventory` promotion to `VendorAttested`), DSSE in-toto v1 / SLSA Provenance v1 (`VendorProvenance` role separation, complete artifact subject digests, `reproducibility_verified: false`), sandboxed offline OPA/Rego policy enforcement (`regorus 0.11.0`, `oort-cp policy`, `KeyRole::EnterprisePolicy`, monotonic `policy_floor.json` + WAL before DEK unwrapping), offline OSV vulnerability intelligence (`oort-cp vulnerability`, `KeyRole::EnterpriseVulnerabilityFeed`), signed `EnterpriseAssuranceEvidenceV1` audit bundles (`oort-cp assurance`, `KeyRole::EnterpriseAssurance`), crash-consistent re-import approval merge (`RR-009`), multi-target vendor bundling (`RR-010`), and rootless OCI execution (`OciRuntimeAdapter`, read-only `rootfs`, `PendingExecutionTx` orphan reaper, `oort-cp deploy/update --runtime oci`). Tier 3 real Linux behavioral qualification (`P2A-M5`) awaits a qualified rootless Linux VM/runner.

---

## Engineering Principles

- **Security-first & offline-first:** No runtime dependency on external internet connectivity, cloud KMS, or external SaaS license servers.
- **Established standards & vetted cryptography:** Integrates OCI, SBOM (SPDX/CycloneDX), Sigstore/DSSE, TUF, and in-toto. Never implements custom cryptographic primitives.
- **Rust for security-critical paths:** Planned implementation uses Rust for core NSEP parsing, verification, metering, and CLI/control-plane binaries.
- **Explicit honesty:** Clear separation between *implemented*, *simulated*, and *proposed* functionality; no automated compliance certification claims; no claim that confidential computing makes IP extraction impossible.
