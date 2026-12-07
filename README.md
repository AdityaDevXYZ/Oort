# OORT — Air-Gapped AI Distribution and Control Plane

**Organization:** NECTRRA  
**Protocol:** Nectrra Sealed Execution Protocol (NSEP v0.1)  
**Phase:** Phase 1 Unix Prototype Implemented (`v0.1.0` — Phase 1.3-B Security-Assurance Closed)

> [!IMPORTANT]
> **Current Status — Local Unix Prototype Only (`SIMULATED - NOT FOR PRODUCTION`):**  
> This repository implements the **Phase 1 NSEP v0.1 Unix prototype** across `crates/nsep-core`, `crates/oort-pkg`, `crates/oort-cp`, and `examples/demo-workload` (`#![forbid(unsafe_code)]` across workspace crates).  
> Phase 1 security boundaries use **software-simulated** enclave identity custody, attestation quotes, file-backed anti-rollback state, unencrypted `payload/sha256/<hex>` capsules, and a local subprocess demo runner on POSIX/Unix hosts supporting `openat(O_NOFOLLOW)`, `fchmod`, `fsync`, `flock`, and `RENAME_NOREPLACE`. **Do not** deploy Phase 1 on untrusted hosts, non-Unix systems, or with sensitive model IP / production secrets. AEAD payload sealing, SBOM/in-toto/OCI container isolation, TPM/TEE/HSM hardware roots, and full offline TUF are explicitly deferred to **Phase 2 / Phase 3** (`docs/ROADMAP.md`, `docs/ADR/0002-phase1-protocol-decisions.md`).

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
| [Security Assurance Closure](docs/SECURITY_ASSURANCE/PHASE_1_3_B_CONSOLIDATED_CLOSURE.md) | Phase 1.3-B consolidated security remediation, exit criteria, and residual risk status |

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
8. **AI Model Provenance, SBOMs & OCI Containment (`Deferred to Phase 2`)** — SPDX/CycloneDX SBOM verification, in-toto provenance predicates, and rootless OCI/containerd isolation are Phase 2 workstreams; Phase 1 runs local demo payloads via `SimulatedWorkloadRuntime`.

---

## Engineering Principles

- **Security-first & offline-first:** No runtime dependency on external internet connectivity, cloud KMS, or external SaaS license servers.
- **Established standards & vetted cryptography:** Integrates OCI, SBOM (SPDX/CycloneDX), Sigstore/DSSE, TUF, and in-toto. Never implements custom cryptographic primitives.
- **Rust for security-critical paths:** Planned implementation uses Rust for core NSEP parsing, verification, metering, and CLI/control-plane binaries.
- **Explicit honesty:** Clear separation between *implemented*, *simulated*, and *proposed* functionality; no automated compliance certification claims; no claim that confidential computing makes IP extraction impossible.
