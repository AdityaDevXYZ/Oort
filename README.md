# OORT — Air-Gapped AI Distribution and Control Plane

**Organization:** NECTRRA  
**Protocol:** Nectrra Sealed Execution Protocol (NSEP)  
**Phase:** Architecture and Specification Only (No application code implemented yet)

> [!IMPORTANT]
> **Current Status:** This repository currently contains **only** the foundational architecture and specification documents for OORT. No Rust crates, CLIs, runtime services, or cryptographic integrations have been implemented yet. Any local MVP mechanisms described in these documents distinguish clearly between **simulated** local verification behaviors and **proposed** hardware-backed production controls.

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
| [MVP Scope](docs/MVP_SCOPE.md) | Local end-to-end lifecycle target, simulated vs. hardware-backed controls, and acceptance criteria |
| [Roadmap](docs/ROADMAP.md) | Phased delivery milestones from specification through hardware-backed production readiness |
| [ADR 0001: Foundational Decisions](docs/ADR/0001-foundational-decisions.md) | Core technical choices, trade-offs, standards alignment, and abstraction boundaries |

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

1. **Deterministic Sealed Capsule Format** — Reproducible, content-addressed, OCI-aligned bundle with AEAD-encrypted payload layers and canonical metadata.
2. **Offline Hardware Attestation & Policy-Based Key Authorization** — Enclave identity and posture verification prior to key unwrapping (simulated in MVP; TPM/TEE-backed in production).
3. **Vendor & Enterprise Dual-Authority Execution Approval** — Requires both vendor release/entitlement signatures and enterprise local approval signatures before workload execution.
4. **Cryptographically Verifiable Usage Ledger** — Append-only, hash-chained metering log inside the enclave.
5. **Anti-Rollback Accounting State** — Monotonic epoch/sequence state preventing replay or ledger truncation (file-backed simulation in MVP; hardware monotonic counters in production).
6. **Schema-Constrained Signed Usage Receipts** — Strictly minimal, schema-validated export payloads that allow billing/compliance reconciliation without IP or classified payload leakage.
7. **Verifiable Disconnected Software Updates** — TUF-aligned offline update bundles with rollback and freeze protection.
8. **AI Model Provenance & Lifecycle Verification** — Content-addressed model weights, SBOMs, and in-toto provenance predicates tracked across deployment states.

---

## Engineering Principles

- **Security-first & offline-first:** No runtime dependency on external internet connectivity, cloud KMS, or external SaaS license servers.
- **Established standards & vetted cryptography:** Integrates OCI, SBOM (SPDX/CycloneDX), Sigstore/DSSE, TUF, and in-toto. Never implements custom cryptographic primitives.
- **Rust for security-critical paths:** Planned implementation uses Rust for core NSEP parsing, verification, metering, and CLI/control-plane binaries.
- **Explicit honesty:** Clear separation between *implemented*, *simulated*, and *proposed* functionality; no automated compliance certification claims; no claim that confidential computing makes IP extraction impossible.
