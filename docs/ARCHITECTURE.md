# OORT System Architecture

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1` + `NSEP v0.2`)  
**Status:** Phase 1 Unix Prototype Conditionally Approved | **Phase 2-A Decision:** `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M1`..`M4`, `M6` Implemented + Tier 1/2 Verified; Tier 3 Real Linux Qualification `P2A-M5` / `P2A-M7` Blocked — Spec: [`ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md), Gate: [`PHASE_2_A_EXIT_CRITERIA.md`](SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md)) | **Phase 2-B, 2-C & 2-D:** Implemented & Tier 1/2 Verified ([ADR 0004](ADR/0004-phase2b-sealed-capsule-cryptography.md), [ADR 0005](ADR/0005-phase2c-supply-chain-assurance.md), [ADR 0006](ADR/0006-phase2d-policy-engine-and-vulnerability-intel.md), [ADR 0007](ADR/0007-phase2d-rr009-merge-and-rr010-cbor-vendor.md), [`PHASE_2_B_C_EXIT_CRITERIA.md`](SECURITY_ASSURANCE/PHASE_2_B_C_EXIT_CRITERIA.md), [`PHASE_2_D_EXIT_CRITERIA.md`](SECURITY_ASSURANCE/PHASE_2_D_EXIT_CRITERIA.md)) | **Deferred:** Hardware Roots/Full TUF (`Phase 3`), Portal (`Phase 4`); see [ADR 0002](ADR/0002-phase1-protocol-decisions.md) & [ADR 0003](ADR/0003-oci-runtime-integration.md)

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

### 3.1 Capsule SDK / Vendor Packager (`oort-pkg`)
- **Role:** Authoring and deterministic packaging of software/demo artifacts.
- **Phase 1 & Phase 2-B/2-C Implemented:** Canonical CBOR manifests (`manifest.cbor` in `nsep/v0.1` plaintext or `nsep/v0.2` sealed/supply-chain), Vendor DSSE Ed25519 signatures (`signatures/vendor.dsse.json`), RFC 9180 HPKE (`X25519`/`HKDF-SHA256`/`ChaCha20Poly1305`) multi-recipient DEK wrapping + `XChaCha20Poly1305` OAE2 `StreamBE32` chunked payload encryption under `sealed/sha256/<ct_hex>`, attached CycloneDX v1.5/1.6 or SPDX v2.3 JSON SBOMs (`supply_chain/sbom.json` with explicit `SbomCompleteness` tracking), DSSE-signed in-toto v1 / SLSA Provenance v1 (`signatures/provenance.dsse.json`), atomic no-clobber packaging (`oort-pkg pack [--v2 --seal --sbom ... --provenance-key ...]`), strict layout inspection (`inspect`), and policy-gated offline verification (`oort-pkg verify`).
- **Implemented (`Phase 2-D`):** `oort-cp policy`, `oort-cp vulnerability`, and `oort-cp assurance` (`ADR 0006`, `ADR 0007`, [`POLICY_AND_VULNERABILITY.md`](PHASE_2/POLICY_AND_VULNERABILITY.md), [`ASSURANCE_EVIDENCE_SPEC.md`](PHASE_2/ASSURANCE_EVIDENCE_SPEC.md)). Deterministic sandboxed OPA/Rego evaluation (`regorus = "=0.11.0"`, zero network/wall-clock builtins, custom thread-local work-unit budget) enforces active DSSE-signed policy bundles (`KeyRole::EnterprisePolicy`, monotonic `policy_floor.json` + WAL) on every `import`, `deploy`, and `update` under `L1` exclusive lock before DEK unwrapping, evaluates verified CycloneDX/SPDX SBOM components against offline OSV feeds (`KeyRole::EnterpriseVulnerabilityFeed`, preserving `Unknown`/`Unmatched`/`unverified` freshness honestly), merges newly authenticated approvals atomically on re-import (`RR-009`), and records signed `EnterpriseAssuranceEvidenceV1` DSSE bundles (`KeyRole::EnterpriseAssurance`, strict contradiction rejection, `tier3_linux_oci_qualified: false` in software Phase 2).
- **Deferred to Phase 3:** TPM 2.0 / TEE / HSM policy counters and hardware-backed assurance evidence signing keys; full offline TUF rotation.

### 3.2 Air-Gapped Enterprise Control Plane (`oort-cp`)
- **Role:** Primary orchestrator inside the disconnected enterprise enclave boundary (`#![forbid(unsafe_code)]`, Unix cooperative `flock` + per-inode locking).
- **Responsibilities:**
  - **Offline Import & Verification:** Validates capsule digests, canonical CBOR (`v0.1`/`v0.2`), strict `payload/` vs `sealed/` layout, ciphertext integrity, SBOM schema/completeness, SLSA provenance (`VendorProvenance` default, opt-in `VendorRelease`), and Vendor DSSE signatures offline, staging ciphertext or plaintext artifacts atomically into `<enclave_dir>/capsules/<sha256>` without decrypting or advancing release floors (`oort-cp import`).
  - **Recipient Custody & Revocation (`TrustStore v0.2`):** Manages simulated `0o600` X25519 enterprise recipient keys (`oort-cp keygen --role recipient`, `oort-cp recipient list|revoke`) under `TsLock` (`oort-trust-store/v0.2`) without leaking keys to vendors or NECTRRA.
  - **Dual-Authority Gate:** Checks both trusted `VendorRelease` signature and target-enclave-bound `EnterpriseApproval` v2 (`nsep-enterprise-approval/v2`) signed against the persisted enclave instance identity (`oort-cp identity init/rotate/recover`), deferring sealed DEK unwrapping strictly until after all verification, approval, floor, capability, and attestation checks succeed.
  - **Attestation & Policy Gate:** Enforces `ExecutionRequirements` (`nsep-exec-req/v2`/`v3`) fail-closed and validates simulated attestation evidence tied to a 32-byte random deployment challenge before staging or decrypting payloads.
  - **Workload Lifecycle:** Supports both Phase 1 `SimulatedWorkloadRuntime` (host subprocess demo runner for `v2` non-strict capsules) and the Phase 2-A `OciRuntimeAdapter` (`--runtime oci` with explicit pinned `--runtime-bin` + `--runtime-sha256` and zero simulation fallback) implementing read-only `rootfs/` assembly (including transient chunked decryption for sealed capsules), `config.json` generation, `PreStartVerifier`, bounded streaming I/O, `PendingExecutionTx` crash journaling + orphan container reaper (`oort-cp runtime cleanup [--reconcile]`), and `"runs"` metering per [ADR 0003](ADR/0003-oci-runtime-integration.md). Tier 3 real Linux behavioral qualification remains blocked pending a rootless Linux host with delegated cgroup v2 (`cpu`/`memory`/`pids`) and user namespaces.

### 3.3 Automated Compliance and Assurance Engine (`Phase 2-D Implemented — Software Signers`)
- **Role:** Deterministic offline Policy-as-Code enforcement, OSV SBOM vulnerability intelligence, and signed audit evidence generation ([ADR 0006](ADR/0006-phase2d-policy-engine-and-vulnerability-intel.md), [`POLICY_AND_VULNERABILITY.md`](PHASE_2/POLICY_AND_VULNERABILITY.md), [`ASSURANCE_EVIDENCE_SPEC.md`](PHASE_2/ASSURANCE_EVIDENCE_SPEC.md)).
- **Capabilities:**
  - Enforces DSSE-signed `PolicyBundleV1` Rego bundles (`KeyRole::EnterprisePolicy`) deterministically under sandboxed `regorus 0.11.0` with four-state outcomes (`permit`, `permit_with_obligations`, `deny`, `indeterminate`), mandatory obligation verification, explicit `--trusted-epoch-s` time handling, and `policy_floor.json` + WAL rollback resistance (`disabled`/`enforced`/`strict_required`).
  - Matches verified CycloneDX/SPDX SBOMs against DSSE-signed offline OSV feeds (`KeyRole::EnterpriseVulnerabilityFeed`) across `crates.io`/`npm`/`Go`/`PyPI`, separating upstream origin provenance (`upstream_source_verified`) from enterprise import authorization and preserving `unknown`/`unmatched`/`"unverified"` freshness without false safety claims.
  - Emits immutable, WAL-journaled signed **Enterprise Assurance Evidence Bundles (`EnterpriseAssuranceEvidenceV1`, `KeyRole::EnterpriseAssurance`)** binding verified capsule digests, non-collapsed supply-chain posture, policy decisions/inputs, vulnerability summaries, host capability status, and enterprise approval references (`oort-cp assurance generate|verify|inspect|export|list`).
- **Constraint:** Uses software-backed Enterprise keys (`SIMULATED - NOT FOR PRODUCTION`) until Phase 3 HSM/TPM/TEE hardware keys, and **never** claims automatic regulatory certification (FedRAMP/CMMC/HIPAA). Evidence bundles support human assessors.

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

### 4.1 Deterministic Sealed Capsule Format (`ADR 0002` v0.1 & `ADR 0004/0005` v0.2)
- **Phase 1 `nsep/v0.1` Layout:**
  - `manifest.cbor` (strict RFC 8949 core deterministic CBOR via `serde_ipld_dagcbor`, without floats, duplicate keys, or path collisions)
  - `payload/sha256/<64-hex>` (plaintext content-addressed payload files)
  - `signatures/vendor.dsse.json` (Ed25519 DSSE PAE envelope signed by `VendorRelease`)
  - `approvals/*.json` (enclave-bound `nsep-enterprise-approval/v2` `.dsse.json` artifacts)
- **Phase 2-B / 2-C `nsep/v0.2` Extensions ([`SEALED_CAPSULE_SPEC.md`](PHASE_2/SEALED_CAPSULE_SPEC.md), [`SBOM_AND_PROVENANCE.md`](PHASE_2/SBOM_AND_PROVENANCE.md)):**
  - `sealed/sha256/<64-hex>` (`XChaCha20Poly1305` OAE2 `StreamBE32` encrypted payload chunks, mutually exclusive with `payload/`), bound via non-circular `SealContext` + encrypted `PlaintextDigestEntry` table + multi-recipient RFC 9180 HPKE DEK wraps inside `SealingHeader`
  - `supply_chain/sbom.json` (bounded CycloneDX v1.5/1.6 or SPDX v2.3 JSON with explicit `SbomCompleteness` tracking)
  - `signatures/provenance.dsse.json` (`application/vnd.in-toto+json` SLSA Provenance v1 DSSE envelope signed by `VendorProvenance`, or explicit opt-in `VendorRelease`)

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

### 4.6 Verifiable Disconnected Software Updates (`Phase 3-A TUF v1.0.37 Implemented — Software Custody`)
- Implements offline **The Update Framework (TUF) Specification v1.0.37** per [`ADR 0008`](ADR/0008-phase3a-offline-tuf-repository-architecture.md) and [`TUF_OFFLINE_REPOSITORY_SPEC.md`](PHASE_3/TUF_OFFLINE_REPOSITORY_SPEC.md):
  - Enforces separate `Root`, `Targets`, `Snapshot`, and `Timestamp` roles (plus prioritized recursive delegations) using OLPC Canonical JSON (`olpc-cjson`), multi-algorithm `Ed25519` + `ECDSA P-256` signatures (reporting RSA as honest `Unsupported`), out-of-band bootstrap (`oort-cp repository trust`), sequential `N -> N+1` Root rotation with §5.3.11 cache purge, offline multi-party threshold ceremonies (`oort-pkg repository metadata`), §6.2 consistent snapshots, WAL crash recovery (`.pending_tuf_tx.json` under `TsLock(0) -> L1(1) -> L2 TufRepo(2)`), and mandatory explicit `--trusted-epoch-s` capture (failing closed as `Indeterminate` on missing/regressed clocks without OS wall-clock fallback).
  - Streams and unpacks verified `oort-capsule-bundle/v1` packages safely and hands off strictly to NSEP import + Phase 2-B/C/D policy verification (`oort-cp repository import`), preserving no-DEK-unwrap and mandatory `EnterpriseApproval` v2 before activation (`oort-cp deploy`). Software TUF keys (`0o600`), `repo_state.json` floors, and operator-supplied epochs remain explicitly non-hardware-backed (`SIMULATED - NOT FOR PRODUCTION`).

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
| Architecture, Threat Model & ADRs (`ADR 0001`, `ADR 0002`) | **Implemented & Synchronized** | Defined in `docs/`, `docs/ADR/`, and `docs/SECURITY_ASSURANCE/` |
| Core NSEP Rust Crates (`nsep-core`, `oort-pkg`, `oort-cp`, `demo-workload`) | **Implemented (Phase 1 Unix Prototype)** | `#![forbid(unsafe_code)]`; integrity/signing capsules without AEAD; cooperative `flock` locking (`TsLock(0) -> L1(1) -> L2/Capsule(2) -> L3(3)`) |
| Software-Simulated Providers (`Identity`, `Attestation`, `KeyCustody`, `AntiRollback`) | **Simulated (`NOT FOR PRODUCTION`)** | Isolated behind Rust traits (`providers.rs`); host-admin/snapshot clonable |
| Local Demonstration Workload Execution (`SimulatedWorkloadRuntime`) | **Simulated (Host Subprocess)** | Runs staged `0o700` artifacts with cleared env; non-sandboxed |
| Phase 2-A Direct Rootless OCI Runtime (`OciRuntimeAdapter`, `crun`/`runc`, `ADR 0003`) | **Implementation Complete; Qual Blocked (`P2A-M5`/`M7`)** | Bundle builder, driver + `PreStartVerifier`, `PendingExecutionTx` reaper, `oort-cp` integration & Tier 1/2 tests complete; Tier 3 execution awaits a dedicated rootless Linux VM ([`ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md), [`oci-linux-qualification.yml`](../.github/workflows/oci-linux-qualification.yml)) |
| Phase 2-B Sealed Capsule Distribution (`nsep/v0.2`, `ADR 0004`) | **Implemented & Tier 1/2 Verified** | RFC 9180 HPKE (`X25519`/`HKDF-SHA256`/`ChaCha20Poly1305`) + `XChaCha20Poly1305` `StreamBE32`, `TrustStore v0.2` recipient custody/revocation (`LocalSoftwareRecipientKeyProvider`, `SIMULATED - NOT FOR PRODUCTION`), deferred unwrap into `0o700` staging/`rootfs/` |
| Phase 2-C Supply-Chain Assurance (`ADR 0005`) | **Implemented & Tier 1/2 Verified** | Bounded CycloneDX v1.5/1.6 & SPDX v2.3 JSON, `SbomCompleteness` honesty (`LocalFileInventory` never `VendorAttested`), DSSE in-toto v1/SLSA Provenance v1, `reproducibility_verified: false`, `OfflineVerificationReport` |
| Phase 2-D Policy-as-Code, Offline Vulnerability & Signed Assurance (`ADR 0006`, `ADR 0007`) | **Implemented & Tier 1/2 Verified** | Sandboxed `regorus 0.11.0` Rego (`EnterprisePolicy` DSSE + `policy_floor.json` WAL + obligations before DEK unwrap), offline OSV feeds (`EnterpriseVulnerabilityFeed` `crates.io`/`npm`/`Go`/`PyPI` + honest `Unknown`/`unverified` freshness), signed `EnterpriseAssuranceEvidenceV1` (`EnterpriseAssurance` WAL), `RR-009` re-import approval merge, `RR-010` `cbor4ii` decision + `scripts/prepare-offline-vendor.sh` |
| Phase 3-A Offline TUF v1.0.37 Repository Infrastructure (`ADR 0008`) | **Implemented & Offline Verified (`Software Custody`)** | Pure-Rust `tuf_repo` (`olpc-cjson`, `Ed25519` + `P-256`), detached ceremonies, sequential Root rotation + §5.3.11 purge, delegations, consistent snapshots, WAL recovery, mandatory `--trusted-epoch-s`, `TUF -> NSEP` CLI/pipeline; software keys/floors & manual epoch remain `SIMULATED - NOT FOR PRODUCTION` |
| TPM 2.0 / TEE Attestation, HSM/PKCS#11 Custody, Hardware Counters & Hardware Clocks | **Deferred to Phase 3 Hardware Milestones** | Intel TDX / AMD SEV-SNP / NVIDIA CC / TPM 2.0 quotes, HSM wrap/unwrap, hardware NV monotonic counters, attested time |
| Vendor Distribution Portal & Full Diagnostics Layer | **Deferred to Phase 4** | Connected vendor UI/API + redacted support bundles |
