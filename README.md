# OORT — Air-Gapped AI Distribution and Control Plane

**Organization:** NECTRRA  
**Protocol:** Nectrra Sealed Execution Protocol (NSEP v0.1)  
**Phase:** Phase 1 Unix Prototype Conditionally Approved (`v0.1.0`) | Phase 2-A Decision: `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M1`..`M4`, `M6` Implemented + Tier 1/2 Verified; `P2A-M5` Real Linux Qualification Blocked)

> [!IMPORTANT]
> **Current Status — Not Yet Certified for Production (`SIMULATED HARDWARE ROOTS / LINUX OCI QUALIFICATION PENDING`):**  
> This repository implements the **Phase 1 NSEP v0.1 Unix prototype** plus the **Phase 2-A Direct Rootless OCI Runtime Adapter (`crun`/`runc`, `ADR 0003`)** across `crates/nsep-core`, `crates/oort-pkg`, `crates/oort-cp`, and `examples/demo-workload` (`#![forbid(unsafe_code)]` across workspace crates).  
> Enclave identity custody, attestation quotes, and anti-rollback counters remain software-simulated until Phase 3 TPM/TEE/HSM providers, and capsules remain plaintext until Phase 2-B AEAD encryption. Tier 3 real Linux kernel behavioral qualification of `OciRuntimeAdapter` (`P2A-M5`) remains blocked pending a rootless Linux host with delegated cgroup v2 controllers (`cpu`/`memory`/`pids`) and unrestricted user namespaces (`docs/SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md`).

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
| [Security Assurance Closure (Phase 1)](docs/SECURITY_ASSURANCE/PHASE_1_3_B_CONSOLIDATED_CLOSURE.md) | Phase 1.3-B consolidated security remediation, exit criteria, and residual risk status |
| [Phase 2-A Exit & Linux Qual Gate](docs/SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md) | Phase 2-A milestone verification ledger and Tier 3 Linux qualification status |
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

1. **Deterministic Sealed Capsule Format (`Phase 1 Integrity` / `Phase 2+ AEAD`)** — Phase 1 builds reproducible content-addressed directory bundles (`manifest.cbor`, `payload/sha256/<hex>`, `signatures/vendor.dsse.json`, `approvals/`). AEAD layer encryption and wrapped DEKs are deferred to Phase 2/3.
2. **Enclave Identity & Policy-Based Execution Gate (`Simulated` in Phase 1)** — Persists software enclave identity (`LocalSoftwareEnclaveIdentityProvider`), validates live challenge PoP + `ExecutionRequirements` (`nsep-exec-req/v2`), and rejects non-simulated/hardware claims fail-closed until TPM/TEE providers land in Phase 3.
3. **Vendor & Enterprise Dual-Authority Execution Approval (`Implemented`)** — Requires active trusted `VendorRelease` signatures on `manifest.cbor` and `EnterpriseApproval` v2 (`nsep-enterprise-approval/v2`) cryptographically bound to the target enclave instance key fingerprint and generation.
4. **Cryptographically Verifiable Usage Ledger (`Implemented`)** — Per-application scoped append-only JSONL ledgers chained with RFC 8949 canonical CBOR v2 SHA-256 event hashes (`USAGE_EVENT_HASH_DOMAIN`, `simulated_metering: true`).
5. **Anti-Rollback Accounting State & Locks (`Simulated` in Phase 1)** — Monotonic `release_sequence` activation floors separated from `import_capsule`, WAL recovery (`PendingActivationTx`, `PendingUsageRecord`, `PendingExportTx`, `PendingEnclaveRotationTx`), and cooperative Unix `flock` + in-process per-inode acyclic locking (`TsLock(0) -> Enclave(1) -> Capsule(2)/Metering(2) -> AntiRollback(3)`). Hardware monotonic counters are deferred to Phase 3.
6. **Schema-Constrained Signed Usage Receipts (`Implemented`)** — Strictly allowlisted CBOR/DSSE receipts exported via `oort-cp usage export` and verified via `oort-cp receipt verify` / `oort-pkg receipt verify`.
7. **Verifiable Disconnected Software Updates (`Phase 1 Floor` / `Phase 3 Full TUF`)** — Phase 1 enforces strictly increasing authenticated `release_sequence` updates (`oort-cp update`) without downgrade; full multi-role offline TUF (`root/targets/snapshot/timestamp`) is deferred to Phase 3.
8. **AI Model Provenance, SBOMs & OCI Containment (`Phase 2-A Implemented / Qual Blocked`; `Phase 2-B/C Deferred`)** — Rootless OCI execution (`OciRuntimeAdapter`, read-only `rootfs`, zero caps, `noNewPrivileges`, default-deny `netns`, strict `seccomp`, cgroups v2, `PendingExecutionTx` orphan reaper, and `oort-cp deploy/update --runtime oci`) is implemented and verified under Tier 1/2 mocked/CLI tests; Tier 3 real Linux behavioral qualification (`P2A-M5`) awaits a qualified rootless Linux VM/runner, while SPDX/CycloneDX SBOMs and in-toto provenance predicates remain deferred to Phase 2-C.

---

## Engineering Principles

- **Security-first & offline-first:** No runtime dependency on external internet connectivity, cloud KMS, or external SaaS license servers.
- **Established standards & vetted cryptography:** Integrates OCI, SBOM (SPDX/CycloneDX), Sigstore/DSSE, TUF, and in-toto. Never implements custom cryptographic primitives.
- **Rust for security-critical paths:** Planned implementation uses Rust for core NSEP parsing, verification, metering, and CLI/control-plane binaries.
- **Explicit honesty:** Clear separation between *implemented*, *simulated*, and *proposed* functionality; no automated compliance certification claims; no claim that confidential computing makes IP extraction impossible.
