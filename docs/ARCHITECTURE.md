# OORT System Architecture

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP`)  
**Status:** Architecture & Specification Only (`Implemented`: None | `Simulated`: MVP Target | `Proposed`: Production Target)

---

## 1. Architectural Overview

OORT is designed as a modular, offline-first control plane and packaging ecosystem governed by the **Nectrra Sealed Execution Protocol (NSEP)**. The architecture strictly decouples three independent trust domains—**Vendor**, **Enterprise**, and **NECTRRA**—and encapsulates security-sensitive hardware interactions behind explicit traits/interfaces so local simulated verification can evolve cleanly into hardware-backed TPM/TEE/HSM execution.

```mermaid
flowchart TB
    subgraph Sub1["1. Capsule SDK / Vendor Packager"]
        Build["OCI + Model Weights + SBOM + in-toto"]
        Seal["Deterministic Canonicalizer + AEAD Envelope"]
        VSign["Vendor Release & Entitlement Signer"]
        Build --> Seal --> VSign
    end

    subgraph Sub6["6. Vendor Distribution Portal (Proposed)"]
        RelStore["Release & TUF Repository"]
        LicMgr["Offline Entitlement Issuer"]
        RecVerify["Receipt Ingestion & Verification"]
    end

    subgraph Sub5["5. Trust Registry (Cross-Domain Metadata)"]
        VR["Vendor Trust Root"]
        ER["Enterprise Trust Root"]
        NR["NECTRRA Schema/Protocol Root"]
    end

    subgraph AirGap["Disconnected Transfer Medium"]
        Bundle["Sealed Capsule / TUF Update Bundle"]
        Receipt["Schema-Constrained Signed Receipt"]
    end

    subgraph Sub2["2. Air-Gapped Enterprise Control Plane"]
        Verify["Offline Signature, TUF & Provenance Verifier"]
        Policy["3. Compliance & Assurance Engine"]
        Auth["Dual-Authority Gate & Attestation Evaluator"]
        KeyRel["Key Unwrap / Custody Adapter"]
        Runner["Workload Runtime Adapter (OCI / Demo)"]
        Verify --> Policy --> Auth --> KeyRel --> Runner
    end

    subgraph Sub4["4. Offline Metering & Licensing Engine"]
        Ent["Entitlement Evaluator"]
        Ledger["Hash-Chained Usage Ledger"]
        AntiRB["Anti-Rollback State Store"]
        RecExp["Schema-Constrained Receipt Exporter"]
        Ent --> Ledger --> RecExp
        AntiRB <--> Ledger
    end

    subgraph Sub7["7. Support & Diagnostics Layer (Proposed)"]
        Diag["Redacted Diagnostic Bundle Exporter"]
    end

    VSign --> RelStore
    RelStore --> Bundle --> Verify
    Runner <--> Ent
    RecExp --> Receipt --> RecVerify
    Sub5 -.-> VSign
    Sub5 -.-> Verify
    Sub2 --> Diag
```

---

## 2. Trust Domain Separation

OORT enforces structural separation across three trust domains so no single party can silently compromise another's sovereignty:

| Trust Domain | Owns & Controls | Explicitly Does NOT Control |
| :--- | :--- | :--- |
| **Vendor Trust Domain** | Application binaries, AI model weights, SBOM/provenance generation, Vendor signing keys, software release bundles, entitlement terms, receipt verification keys | Enterprise enclave keys, enterprise approval signatures, enterprise runtime hardware, raw workload inputs/outputs |
| **Enterprise Trust Domain** | Air-gapped infrastructure, hardware roots of trust (TPM/TEE/HSM), Enterprise co-signing approval keys, local policy rules, inspection/redaction of outbound receipts and diagnostics | Vendor master signing keys, ability to forge vendor entitlements or bypass cryptographic sealing without authorized keys |
| **NECTRRA Trust Domain** | NSEP protocol specifications, canonical schemas (receipts, capsules, manifests), open/verifiable reference CLI and verifier binaries | Any vendor payload decryption keys, any enterprise enclave keys, any runtime telemetry or kill-switch authority |

> [!NOTE]
> NECTRRA **never** holds a master escrow key capable of decrypting vendor capsules or overriding enterprise execution approvals.

---

## 3. Foundational Architecture Subsystems

### 3.1 Capsule SDK / Vendor Packager
- **Role:** Authoring and deterministic sealing of proprietary software and AI models.
- **Inputs:** OCI container image layout, AI model weight blobs + config/tokenizer files, SPDX/CycloneDX SBOM, in-toto provenance predicates, licensing policy manifest.
- **Mechanics:**
  - Normalizes archive timestamps, ordering, permissions, and canonical JSON/CBOR metadata for deterministic content digests.
  - Encrypts sensitive payload layers using authenticated encryption (AEAD, e.g., AES-256-GCM or ChaCha20-Poly1305 via vetted Rust crypto crates) under per-capsule Data Encryption Keys (DEKs).
  - Wraps DEKs according to target authorization policy (MVP: local wrapped key envelope; Production: sealed to attested hardware/enterprise public keys + policy conditions).
  - Produces DSSE/Sigstore-compatible offline signature bundles.

### 3.2 Air-Gapped Enterprise Control Plane
- **Role:** Primary orchestrator inside the disconnected enterprise boundary.
- **Responsibilities:**
  - **Offline Import & Verification:** Validates capsule digests, TUF update metadata, vendor signatures, SBOM presence, and provenance predicates with zero network calls.
  - **Dual-Authority Gate:** Checks both Vendor release/entitlement signature and Enterprise local deployment co-signature.
  - **Attestation & Key Release:** Evaluates platform attestation evidence against policy before unwrapping DEKs into the runtime boundary.
  - **Workload Lifecycle:** Stages, starts, monitors, updates, and tears down workloads (MVP: local sandboxed demo process/container stub; Production: OCI runtime / confidential VM / GPU CC orchestrator).

### 3.3 Automated Compliance and Assurance Engine
- **Role:** Policy-as-code enforcement and audit evidence generation.
- **Capabilities:**
  - Evaluates enterprise-configured rules (e.g., required SBOM format, allowed signers, maximum vulnerability age thresholds from offline feeds, approved hardware posture).
  - Emits immutable, signed **Assurance Evidence Bundles** containing policy inputs, evaluation decisions, and signature verification transcripts.
- **Constraint:** Never claims automatic regulatory certification (e.g., FedRAMP/CMMC/HIPAA). Evidence bundles support human assessors.

### 3.4 Offline Metering and Licensing Engine
- **Role:** Tamper-evident entitlement enforcement and usage accounting without external license servers.
- **Components:**
  - **Entitlement Evaluator:** Enforces seat, concurrency, compute-unit, token/inference, or time-window bounds using monotonic/signed clock constraints and local state.
  - **Cryptographically Verifiable Usage Ledger:** Append-only hash chain (`entry_n = H(entry_{n-1} || payload_n || monotonic_seq)`) signed by the enclave metering key.
  - **Anti-Rollback Accounting State:** Tracks the highest committed sequence number and ledger tail digest across restarts (MVP: local file state with explicit simulation caveats; Production: TPM NV monotonic counter / RPMB / TEE sealed state).
  - **Schema-Constrained Receipt Exporter:** Serializes summarized epoch metrics into a strict schema, verified against a deny-by-default validator before export across the air gap.

### 3.5 Trust Registry
- **Role:** Offline-capable store of trusted public keys, certificate chains, revocation lists (CRLs / TUF root metadata), and hardware vendor endorsement certificates (e.g., TPM EK roots, TEE platform roots).
- **Design:** Partitioned by trust domain (`vendor/`, `enterprise/`, `nectrra/`). Key updates occur strictly through signed TUF root/targets rotation bundles imported offline.

### 3.6 Vendor Distribution Portal *(Proposed — Post-MVP)*
- **Role:** Connected vendor-side control plane for managing capsule releases, generating offline TUF update bundles, issuing disconnected license/entitlement renewals, and ingesting/auditing exported customer usage receipts.

### 3.7 Support and Diagnostics Layer *(Proposed — Post-MVP; basic receipt/capsule inspect in MVP)*
- **Role:** Generates schema-constrained, enterprise-approved diagnostic bundles (e.g., verification error codes, control-plane health metrics, redacted policy failure reasons) so enterprises can get vendor support without exporting sensitive logs, environment variables, or model data.

---

## 4. Core NSEP Protocol Components

### 4.1 Deterministic Sealed Capsule Format
A Sealed Capsule is a content-addressed directory/archive layout compatible with OCI Artifact conventions:
- `manifest.cbor` / `manifest.json` (canonicalized via RFC 8785 JCS or deterministic CBOR): Capsule ID, NSEP version, layer descriptors, model provenance references, entitlement constraints.
- `blobs/sha256/<digest>`: Encrypted payload layers (application OCI layers, AI model weights) and unencrypted/verifiable metadata layers (SBOM, in-toto provenance, license policy).
- `signatures/`: DSSE envelopes signed by Vendor release authority and (once imported/approved) Enterprise co-signing authority.
- `keys/`: Wrapped DEK envelopes bound to attestation policy predicates.

### 4.2 Offline Hardware Attestation & Policy-Based Key Authorization
- **Production:** Enclave node generates hardware attestation evidence (TPM 2.0 quote over PCRs + nonce, or TEE report from Intel TDX / AMD SEV-SNP / NVIDIA CC) verified offline against cached hardware vendor endorsement roots in the Trust Registry.
- **MVP Simulation:** A `SimulatedAttestationProvider` generates a locally signed JSON/CBOR quote asserting software-defined measurement claims; explicitly flagged as non-secure simulation.

### 4.3 Dual-Authority Execution Approval
Execution of capsule $C$ at version $V$ requires:
1. **Vendor Authority:** Valid DSSE signature over $C$'s manifest digest and entitlement terms from an active key in `trust_registry/vendor/`.
2. **Enterprise Authority:** Valid local approval signature over $(C\text{-digest}, \text{target-enclave-policy})$ from an authorized enterprise operator key in `trust_registry/enterprise/`.

### 4.4 Cryptographically Verifiable Usage Ledger & Anti-Rollback State
- Each metered interval appends a structured record: `{ capsule_digest, entitlement_id, epoch, seq, delta_units, prev_hash, timestamp_source, enclave_sig }`.
- Every ledger commit atomically advances the monotonic counter (`last_seq`, `tail_hash`) in the `AntiRollbackStore`.
- On startup or receipt export, the Control Plane verifies continuity from genesis/checkpoint to `last_seq` and compares against the monotonic store to detect file truncation or snapshot rollback.

### 4.5 Schema-Constrained Signed Usage Receipts
- Receipts follow a strict allow-list schema (JSON Schema / CDDL) permitting **only** fixed fields:
  - `schema_version`, `receipt_id`, `capsule_digest`, `entitlement_id`, `enclave_id_hash`
  - `epoch_start`, `epoch_end`, `seq_start`, `seq_end`, `usage_counters` (typed numeric map)
  - `ledger_tail_hash`, `anti_rollback_counter`, `enclave_signature`
- Arbitrary free-text fields, filenames, hostnames, IP addresses, or workload payloads are **rejected by schema validation** prior to export and again upon vendor ingestion.

### 4.6 Verifiable Disconnected Software Updates
- Follows **TUF (The Update Framework)** offline bundle semantics:
  - Signed `root.json`, `timestamp.json` (epoch-based for offline), `snapshot.json`, and `targets.json`.
  - Prevents version rollback attacks, freeze attacks (via explicit epoch/generation floors), and mix-and-match layer attacks.
  - Requires fresh Enterprise co-signing approval before activating an updated capsule version.

### 4.7 AI Model Provenance and Lifecycle Verification
- AI models inside capsules carry dedicated provenance descriptors:
  - Immutable SHA-256 digests per weight shard, tokenizer, and inference configuration.
  - in-toto / SLSA-style provenance predicate linking weights to training/quantization pipeline metadata (as asserted by the vendor).
  - Lifecycle state machine managed locally by the Control Plane: `Imported` -> `Approved` -> `Active` -> `Deprecated` / `Revoked`.

---

## 5. End-to-End Data Flows

### 5.1 Packaging & Offline Distribution Flow
1. Vendor Packager gathers OCI image, model weights, SBOM, and in-toto provenance.
2. Packager normalizes artifacts, encrypts sensitive layers with fresh DEK, wraps DEK, and signs capsule manifest via Vendor key.
3. Operator transports sealed capsule + offline TUF metadata across the air gap via approved physical transfer medium.

### 5.2 Import, Dual-Authority Approval & Deployment Flow
1. Enterprise Control Plane verifies capsule structural hashes, TUF metadata, SBOM presence, and Vendor signature offline.
2. Compliance & Assurance Engine evaluates local enterprise policy and writes an evidence record.
3. Enterprise Approver signs a local deployment approval artifact for the verified capsule digest.
4. Control Plane evaluates Attestation Evidence + Dual-Authority signatures -> unwraps DEK -> launches workload under the Metering Engine.

### 5.3 Metering, Receipt Export & Disconnected Update Flow
1. Workload reports metered events (or Control Plane observes runtime execution ticks) to the Metering Engine.
2. Metering Engine appends signed entries to the hash-chained Usage Ledger and advances Anti-Rollback state.
3. Enterprise Operator triggers `export-receipt`: Engine generates a receipt summarizing `[seq_start..seq_end]`, validates it against the strict receipt schema, and signs it.
4. Enterprise inspects (optional human review) and transfers the receipt out of the enclave; Vendor verifies the receipt offline/on-portal against the trusted enclave verification key and monotonic sequence continuity.
5. For updates, Vendor publishes a new TUF-wrapped capsule version; Control Plane enforces `new_version > current_version` and requires fresh Enterprise approval before cutover.

---

## 6. Implementation Status Matrix

| Component / Mechanism | Status | Notes |
| :--- | :--- | :--- |
| Architecture & Protocol Specification | **In Progress (Current)** | Defined in `docs/` |
| Core NSEP Rust Crates (`nsep-core`, `oort-cli`, `oort-cp`) | **Proposed (MVP Phase 1)** | Not yet implemented |
| Software-Emulated Attestation & File Anti-Rollback | **Simulated (MVP Target)** | Explicitly non-production; abstracted behind Rust traits |
| Local Demonstration Workload Execution | **Simulated (MVP Target)** | Local process/container demo to verify end-to-end flow |
| Real OCI Runtime + Policy-as-Code Integration | **Proposed (Phase 2)** | OCI/containerd/crun + OPA or Cedar |
| TPM 2.0 / TEE Attestation & Hardware Monotonic Counters | **Proposed (Phase 3)** | Intel TDX / AMD SEV-SNP / TPM 2.0 / HSM |
| Vendor Distribution Portal & Full Diagnostics Layer | **Proposed (Phase 4)** | Connected vendor UI/API + redacted support bundles |
