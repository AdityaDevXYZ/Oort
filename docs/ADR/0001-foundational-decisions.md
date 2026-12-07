# ADR 0001: Foundational Architectural Decisions for OORT & NSEP

**Status:** Historical Foundational Baseline (Extended & Amended for Phase 1 by [ADR 0002](0002-phase1-protocol-decisions.md))  
**Date:** 2026-12-06  
**Authors:** OORT Founding Engineering / NECTRRA  
**Scope:** Core language, trust boundaries, protocol format, standards integration, and simulated hardware abstractions

> [!NOTE]
> **Implementation Reconciliation Note:** Concrete crate selections (`serde_ipld_dagcbor`, `dsse`, `ed25519-dalek`, `sha2`, `rustix`), the Phase 1 integrity-only plaintext capsule decision (deferring AEAD/DEK sealing and SBOM/in-toto/OCI to Phase 2/3), and acyclic locking architecture are defined in [ADR 0002](0002-phase1-protocol-decisions.md).

---

## Context

OORT requires distributing, verifying, executing, updating, and metering proprietary software and AI models inside air-gapped, high-security enterprise environments. The architecture must balance:
- Strong cryptographic integrity and memory safety on untrusted inputs (capsules, receipts, TUF metadata).
- Complete offline operation with zero runtime external service dependencies.
- Strict sovereignty separation between **Vendor**, **Enterprise**, and **NECTRRA**.
- Practical local developer testability in MVP before integrating specialized TPM/TEE/HSM hardware.

---

## Decisions

### Decision 1: Rust for Core NSEP Protocol, Security-Critical Logic, and CLIs
- **Choice:** Implement `nsep-core`, `oort-pkg`, and `oort-cp` in **Rust**.
- **Rationale:** Memory safety without garbage collection pauses, strong type system for enforcing trust-domain and state-machine invariants (e.g., dual-authority validation before key unwrapping), deterministic single-binary offline deployment with minimal runtime dependencies, and mature ecosystem support for OCI, CBOR/JSON, and audited cryptography.
- **Consequences:** Slightly slower initial prototyping than Python/Go for non-security scripts; mitigated by keeping future Vendor Portal UI/API separable behind typed NSEP interfaces.

### Decision 2: Vetted Cryptographic Libraries and Open Supply-Chain Standards Only
- **Choice:** Never invent proprietary cryptographic primitives or custom container/signature formats from scratch. Adopt:
  - **Cryptographic Primitives:** Established Rust implementations (`ring` or audited RustCrypto crates such as `sha2`, `ed25519-dalek`, `aes-gcm` / `chacha20poly1305`)—exact crate selection finalized before Phase 1 kickoff based on audit/FIPS needs.
  - **Packaging & Signing:** OCI Artifact layout, DSSE (Dead Simple Signing Envelope) / Sigstore-compatible offline bundles, in-toto provenance predicates, SPDX/CycloneDX SBOMs, and TUF (The Update Framework) offline update semantics.
- **Consequences:** Inherits well-studied security properties and ecosystem interoperability; requires careful offline handling (e.g., replacing Sigstore online Fulcio/Rekor lookups with offline Trust Registry roots and pre-bundled inclusion proofs/DSSE signatures).

### Decision 3: Three-Domain Trust Separation (Vendor, Enterprise, NECTRRA)
- **Choice:** Partition the Trust Registry and cryptographic authorities into three strictly isolated domains (`vendor`, `enterprise`, `nectrra`). NECTRRA **never** holds master decryption keys, enterprise approval keys, or remote kill-switch authority.
- **Rationale:** High-security enterprises will reject an air-gapped control plane if NECTRRA or a vendor can unilaterally decrypt customer data or remotely disable workloads; vendors require assurance that enterprises cannot forge vendor entitlements.
- **Consequences:** Key distribution and rotation require explicit out-of-band/TUF ceremonies per domain rather than a centralized SaaS PKI.

### Decision 4: Deterministic Sealed Capsule Format (Canonical Metadata + Content-Addressed AEAD Layers)
- **Choice:** Represent Sealed Capsules as deterministic, content-addressed OCI-compatible bundles containing canonicalized metadata (deterministic CBOR or RFC 8785 JCS JSON), SHA-256 layer digests, AEAD-encrypted sensitive payload blobs, and wrapped DEKs.
- **Rationale:** Deterministic serialization guarantees reproducible digests across builds and air-gap transfers, enabling verifiable supply-chain inspection alongside payload confidentiality.
- **Consequences:** Packaging tools must normalize archive metadata (timestamps, file ordering, permissions) during build.

### Decision 5: Hardware Security Abstraction via Explicit Rust Traits (`Simulated` vs. `Hardware-Backed`)
- **Choice:** Define explicit interfaces (`AttestationProvider`, `KeyCustodyProvider`, `AntiRollbackStore`, `WorkloadRuntime`) separating NSEP protocol logic from platform backends.
  - **MVP (`v0.1`):** Implements `SimulatedAttestationProvider`, `LocalSoftwareKeyProvider`, and `FileAntiRollbackStore`, explicitly tagged and logged as non-production simulations.
  - **Production (`v0.3+`):** Plugs in TPM 2.0, Intel TDX / AMD SEV-SNP / NVIDIA CC, and HSM/PKCS#11 implementations without rewriting NSEP protocol verification logic.
- **Rationale:** Enables immediate, deterministic local testing of the full 9-step lifecycle without fabricating false security guarantees or prematurely coupling to one hardware vendor.
- **Consequences:** Must maintain strict visual/logging and schema markers so simulated artifacts can never be mistaken for or accepted by production hardware policies.

### Decision 6: Dual-Authority Execution Gate
- **Choice:** Require valid cryptographic signatures from **both** the Vendor (release + entitlement) and the Enterprise (local deployment approval) before key release and workload start.
- **Rationale:** Prevents unauthorized execution of unlicensed vendor software and prevents unreviewed vendor updates from auto-executing inside sensitive enterprise enclaves.
- **Consequences:** Adds a mandatory Enterprise approval step during import and every software update.

### Decision 7: Schema-Constrained Signed Usage Receipts
- **Choice:** Enforce a strict allow-list JSON Schema / CDDL specification for exported usage receipts (fixed typed counters, digests, IDs, epoch/sequence bounds—no free-form strings or raw logs).
- **Rationale:** Air-gap security officers require verifiable confidence that billing receipts cannot carry arbitrary payload exfiltration out of disconnected enclaves.
- **Consequences:** Limits expressive debugging info inside receipts; troubleshooting is routed to the separate, enterprise-redacted Support & Diagnostics Layer.

### Decision 8: Evidence Generation Without Automated Compliance Claims
- **Choice:** The Compliance & Assurance Engine outputs signed, inspectable **Assurance Evidence Bundles** (policy inputs, SBOM/provenance verification results, rule decisions) rather than claiming automated regulatory compliance certification.
- **Rationale:** Compliance certification (e.g., FedRAMP, CMMC, HIPAA) is an organizational/legal assessment process, not a purely technical assertion.

---

## Alternatives Considered

- **Single-Authority Vendor-Controlled DRM:** Rejected because high-security air-gapped enterprises will not cede execution sovereignty or accept opaque uninspected binaries.
- **Using Confidential Computing Alone Without Metering/Anti-Rollback:** Rejected because hardware encryption of memory does not solve offline usage accounting, rollback prevention across VM snapshots, or supply-chain provenance.
- **Deferring All Testing Until Hardware TEE/TPM Lab Availability:** Rejected because protocol serialization, dual-authority workflows, TUF state transitions, and schema validation can and should be rigorously tested locally first via honest trait-based simulation.

---

## Open Engineering Questions (To Resolve Before Phase 1 Implementation)

1. **Exact Cryptography Crate Suite:** Should MVP standardize on `ring` + `aes-gcm`/`ed25519-dalek`, or pure RustCrypto crates (`aes-gcm`, `chacha20poly1305`, `ed25519-dalek`, `sha2`) with a path toward FIPS-validated modules (e.g., `aws-lc-rs`)?
2. **Canonical Serialization Format:** Prefer deterministic CBOR (`ciborium` / RFC 8949 deterministic encoding) vs. RFC 8785 JCS canonical JSON for NSEP manifests and receipts? (JCS JSON improves human auditability across air gaps; CBOR is stricter for binary structures—hybrid DSSE + JCS JSON is a strong candidate).
3. **Policy Engine Selection (Phase 2):** Evaluate `cedar-policy` (pure Rust, strong formal authorization model) vs. OPA/Rego (`regorus` in Rust) for the Compliance & Assurance Engine.
4. **Offline Time Boundedness:** Define how time-limited licenses behave in air-gapped enclaves without trusted NTP (e.g., relative monotonic execution hours vs. enterprise-signed local epoch attestations).
5. **Large AI Model Weight Streaming:** For multi-100GB model weights in Phase 2+, determine whether capsules decrypt chunked AEAD streams directly to tmpfs/GPU memory rather than full disk extraction.
