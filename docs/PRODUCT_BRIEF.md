# OORT Product Brief

**Product:** OORT  
**Organization:** NECTRRA  
**Protocol:** Nectrra Sealed Execution Protocol (NSEP v0.1)  
**Document Status:** Phase 1 Unix Prototype Implemented (`v0.1.0` — Non-Production Local Prototype)

---

## 1. Executive Summary

Organizations operating in defense, intelligence, critical infrastructure, sovereign cloud, financial, and regulated healthcare environments increasingly require proprietary AI models and specialized enterprise software inside **disconnected (air-gapped) enclaves**.

Today, distributing proprietary AI and commercial software into air-gapped environments forces an untenable trade-off:
- **Vendors** risk intellectual property (IP) exposure, unmonitored duplication, version drift, and loss of usage-based licensing visibility once binaries and model weights cross the air gap.
- **Enterprises** face manual, error-prone sneaker-net deployments, incomplete software supply chain provenance, difficulty proving license compliance without exposing classified data, and fragile offline upgrade workflows.

**OORT** resolves this operational gap via the **Nectrra Sealed Execution Protocol (NSEP)**—a modular, offline-first distribution, verification, execution control, and cryptographic metering system built with strict separation between Vendor, Enterprise, and NECTRRA trust domains.

---

## 2. Mission

Enable software and AI vendors to package, securely distribute, execute, update, meter, and license proprietary applications and AI models inside disconnected, high-security enterprise environments—while preserving enterprise sovereignty, offline determinism, and verifiable software supply chain assurance.

---

## 3. Target Personas

### 3.1 Software / AI Vendor ("Producer")
- **Goals:** Distribute commercial applications and proprietary model weights into air-gapped customer environments; verify authorized usage for billing/entitlement enforcement; deliver verifiable security patches without on-site engineering teams.
- **Pain Points:** Fear of unencrypted weight/binary redistribution, inability to meter usage offline without trusting unverified spreadsheets, high support burden when deployments fail silently behind an air gap.

### 3.2 Enterprise Enclave Operator ("Operator")
- **Goals:** Import, inspect, verify, and run third-party AI/software workloads inside disconnected clusters with zero outbound network calls; enforce organizational security policies before execution; export minimal usage proofs without leaking sensitive prompts, datasets, or topology.
- **Pain Points:** Opaque vendor tarballs lacking SBOMs or provenance; risky custom license daemons demanding internet callbacks; painful manual update verification.

### 3.3 Security & Compliance Assessor ("Assessor")
- **Goals:** Audit software provenance, signature chains, SBOM completeness, dual-authority approvals, and anti-rollback accounting records.
- **Pain Points:** Fragmented logs and informal attestations. OORT provides structured, verifiable **evidence bundles** to support human audit workflows (without claiming automated regulatory certification).

---

## 4. Product Capabilities Across the 7 Foundational Subsystems

| # | Subsystem | Core Capability | Phase Status |
| :--- | :--- | :--- | :--- |
| 1 | **Capsule SDK / Vendor Packager (`oort-pkg`)** | Deterministic packaging (`manifest.cbor`, `payload/sha256/<hex>`, DSSE signing); AEAD layer sealing and SBOM/in-toto provenance deferred to Phase 2/3 | **Phase 1 Implemented (Integrity/Signing Only)** |
| 2 | **Air-Gapped Enterprise Control Plane (`oort-cp`)** | Offline verification, atomic import, enclave-bound v2 approval, simulated attestation/challenge gate, demo workload staging/execution, and offline `release_sequence` updates | **Phase 1 Implemented (Simulated Execution)** |
| 3 | **Automated Compliance & Assurance Engine** | Phase 1 enforces `ExecutionRequirements` (`nsep-exec-req/v2`) fail-closed; OPA/Cedar policy-as-code & SBOM rules deferred to Phase 2 | **Basic Gate in Phase 1; Full Engine in Phase 2** |
| 4 | **Offline Metering & Licensing Engine** | Scoped CBOR-v2 hash-chained usage ledger + WAL + idempotent schema-constrained signed receipts (`oort-cp usage export/recover`) + file-backed simulated anti-rollback | **Phase 1 Implemented (Simulated Counters)** |
| 5 | **Trust Registry (`TrustStore`)** | Three-domain (`Vendor`/`Enterprise`/`Nectrra`), four-role Ed25519 JSON store with global key/ID uniqueness and `TsLock` serialization; full TUF/CRL revocation in Phase 3 | **Phase 1 Implemented (`TrustStore` v0.1)** |
| 6 | **Vendor Distribution Portal** | Web/API portal for release management, disconnected entitlement issuance, and receipt reconciliation | Proposed (**Phase 4**) |
| 7 | **Support & Diagnostics Layer** | Redacted, schema-constrained offline diagnostic bundle export (`oort-pkg inspect`, `oort-cp inspect` & receipt verify implemented in Phase 1) | Basic Inspect in Phase 1; Full Diagnostics (**Phase 4**) |

---

## 5. Key Value Propositions

1. **Deterministic & Reproducible Distribution:** Every capsule is content-addressed and reproducible, allowing independent integrity verification across air-gap transfers.
2. **Dual-Authority Control:** Neither the vendor nor the enterprise can unilaterally bypass the other's governance boundary—execution requires valid vendor release/entitlement authorization *and* explicit enterprise enclave approval.
3. **Sovereign Air-Gapped Metering:** Usage receipts adhere to strict, inspectable schemas containing only authorized counters and cryptographic proofs—never raw prompts, model outputs, or internal network details.
4. **Standards-First Interoperability:** Built atop OCI artifacts, SPDX/CycloneDX SBOMs, Sigstore/DSSE signing, TUF update metadata, and in-toto provenance predicates.
5. **Honest Security Posture:** Explicitly models confidential computing boundaries as defense-in-depth rather than magical IP immunity, and clearly separates simulated local dev flows from hardware-backed production controls.

---

## 6. Explicit Non-Goals

- **No Cloud Dependency:** OORT will never require continuous or periodic internet connectivity from an enterprise enclave to function.
- **No Unilateral Remote Kill-Switch:** NECTRRA and vendors have zero remote network control over air-gapped enterprise workloads.
- **No Automated Regulatory Certification:** OORT produces verifiable technical evidence; it does not certify deployments for FedRAMP, CMMC, HIPAA, ISO 27001, or similar frameworks.
- **No Proprietary Cryptographic Primitives:** OORT will not invent ciphers, hash functions, or signature schemes.
- **No Absolute Anti-Exfiltration Guarantee:** OORT reduces IP and data exposure risk via encryption, attestation, and schema-constrained exports, but cannot prevent physical screen capture, authorized admin misuse, or model-extraction via legitimate inference outputs.

---

## 7. Success Criteria (Specification & MVP Horizon)

- **Specification & Phase 1 Prototype (Current):** Core NSEP v0.1 protocol, crates, CLIs (`oort-pkg`, `oort-cp`), documentation (`ADR 0002`, `THREAT_MODEL.md`), and Phase 1.3-B security closure demonstrating the offline lifecycle on POSIX/Unix with transparent non-production simulation labeling.
- **Phase 2/3 Evolution (Next):** Replace host subprocess runner with rootless OCI/containerd isolation and AEAD capsule sealing (Phase 2), and integrate TPM 2.0 / TEE attestation, HSM key custody, hardware monotonic counters, and full offline TUF governance (Phase 3).
