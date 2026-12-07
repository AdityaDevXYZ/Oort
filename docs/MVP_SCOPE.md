# OORT MVP Scope Specification (v0.1 — Local End-to-End Lifecycle)

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP`)  
**Status:** Specification Only (Awaiting Approval Before Implementation)

---

## 1. MVP Objective

Deliver a **locally testable, deterministic, end-to-end NSEP lifecycle** implemented in Rust that demonstrates all core workflow stages on a single developer workstation without requiring cloud accounts, external internet access, or specialized TEE/TPM hardware.

The MVP validates protocol ergonomics, schema contracts, trust-domain separation, cryptographic signature verification, metering ledger integrity, receipt schema enforcement, and offline updates—while **explicitly labeling simulated security boundaries**.

---

## 2. Target End-to-End Lifecycle (MVP Acceptance Flow)

The MVP must execute the following 9-step lifecycle locally via CLI commands (using local directories to represent the Vendor workspace, Offline Transfer medium, and Air-Gapped Enterprise Enclave):

1. **Package Application:** Vendor Packager (`oort-pkg`) ingests a demonstration workload artifact (e.g., a small sample executable/script + dummy model weight file), generates/attaches a minimal SBOM and in-toto-style provenance manifest, and produces a deterministic staging layout.
2. **Generate Signed Capsule:** `oort-pkg` encrypts payload layers with a fresh DEK (via vetted AEAD crate), wraps the DEK for the target policy, and signs the capsule manifest using the Vendor trust key (DSSE envelope).
3. **Verify Offline:** Enterprise Control Plane (`oort-cp`) inspects the capsule in an offline transfer directory (zero network calls), verifies structural SHA-256 digests, SBOM/provenance presence, and Vendor signature against the local Trust Registry (`vendor/`).
4. **Import & Dual-Authority Approve:** `oort-cp` imports the verified capsule into enclave storage, runs basic policy checks, and records an Enterprise operator co-signature (`enterprise/` key) approving execution.
5. **Deploy Demonstration Workload:** `oort-cp` evaluates the **simulated** attestation quote, validates dual-authority approval, unwraps the DEK, decrypts the demo workload into an isolated temporary execution directory, and runs the demonstration workload.
6. **Record Usage:** During workload execution (or via simulated workload ticks), the Offline Metering Engine verifies entitlement limits, appends signed entries to the hash-chained Usage Ledger, and updates the **simulated** anti-rollback counter file.
7. **Export Signed Receipt:** Operator invokes `oort-cp receipt export`; the Metering Engine aggregates the unexported sequence range, validates output strictly against the allow-listed receipt JSON Schema, signs with the enclave metering key, and writes the receipt to the outbound transfer directory.
8. **Verify Receipt:** Vendor-side verification command (`oort-pkg receipt verify`) validates the receipt schema, enclave signature, capsule digest, and sequence continuity against prior receipts.
9. **Process an Update:** Vendor packages `v0.2.0` of the demonstration workload with TUF-style version metadata; Enterprise imports and verifies `v0.2.0` offline (confirming rollback to `v0.1.0` is rejected), re-applies Enterprise approval, and transitions the active deployment to `v0.2.0`.

---

## 3. Simulated vs. Real Hardware-Backed Security Matrix

The MVP **must** print clear runtime banners/warnings and tag all artifacts indicating when simulated providers are active.

| Security Mechanism | MVP Implementation (**Simulated**) | Production Target (**Hardware-Backed**) |
| :--- | :--- | :--- |
| **Platform Attestation** | `SimulatedAttestationProvider`: emits a locally signed claim document asserting static software measurements | `TpmAttestationProvider` / `TeeAttestationProvider`: hardware-signed TPM 2.0 PCR quotes, Intel TDX / AMD SEV-SNP / NVIDIA CC reports verified against hardware vendor roots |
| **Key Custody & Sealing** | `LocalSoftwareKeyProvider`: local dev keypair files in workspace (protected only by OS file permissions) | `HsmKeyProvider` / `TeeSealedKeyProvider`: vendor HSMs + enterprise HSM/TPM-sealed unwrap keys |
| **Anti-Rollback State** | `FileAntiRollbackStore`: local atomic JSON/binary state file + ledger hash verification | `HardwareAntiRollbackStore`: TPM 2.0 NV monotonic counters, RPMB, or HSM-backed monotonic counters |
| **Workload Isolation** | Local sandboxed subprocess / temporary workspace with explicit cleanup | Rootless OCI/containerd runtime, confidential VMs, encrypted memory & GPU CC |
| **Air-Gap Transfer** | Local filesystem directory (`./transfer/inbound`, `./transfer/outbound`) | Physical write-once/verified media, cross-domain guards, or unidirectional data diodes |
| **Time Source for Licenses** | Local system clock + monotonic sequence checks (explicitly vulnerable to host clock manipulation in MVP) | Signed trusted time stamps / hardware monotonic timers / relative uptime bounds |

---

## 4. In-Scope vs. Out-of-Scope for MVP

### In-Scope (MVP v0.1)
- Rust Cargo workspace (`nsep-core`, `oort-pkg`, `oort-cp`, `oort-demo-workload`).
- Canonical capsule format & deterministic hashing.
- Standard vetted cryptography (`ed25519-dalek` / `ring` / `aes-gcm` or `chacha20poly1305` + `sha2` — exact crates locked at implementation kickoff).
- DSSE-aligned signature envelopes and offline Trust Registry layout (`vendor`, `enterprise`, `nectrra`).
- Trait abstractions (`AttestationProvider`, `KeyCustodyProvider`, `AntiRollbackStore`, `WorkloadRuntime`) separating protocol logic from simulated backends.
- Hash-chained usage ledger, strict schema-constrained receipt validation, and receipt continuity verification.
- TUF-style monotonic version enforcement for offline updates (preventing downgrade).
- Automated integration test running the full 9-step lifecycle locally.

### Out-of-Scope (Deferred to Post-MVP Phases)
- Real TPM 2.0, Intel TDX, AMD SEV-SNP, or NVIDIA GPU Confidential Computing drivers/verifiers.
- Production containerd / Kubernetes / Firecracker orchestration.
- Web UI for Vendor Distribution Portal or Enterprise dashboard.
- Full OPA/Cedar policy engine with external offline CVE feed ingestion.
- Delta binary patching (MVP updates use full sealed capsule replacements with TUF version enforcement).
- Encrypted remote support/diagnostics bundle pipeline (beyond basic local inspect commands).

---

## 5. MVP Definition of Done (Exit Criteria)

1. A single deterministic integration test (and documented CLI walkthrough) completes steps 1–9 cleanly offline with zero network calls.
2. Tampering tests fail deterministically:
   - Modified capsule byte -> fails digest/AEAD verification.
   - Missing Enterprise co-signature -> blocked at Dual-Authority Gate.
   - Simulated attestation mismatch -> blocked before DEK unwrap.
   - Truncated usage ledger -> detected by anti-rollback state check.
   - Extra/unlisted field injected into receipt -> rejected by schema validator.
   - Attempted downgrade from `v0.2.0` back to `v0.1.0` -> rejected by offline update verifier.
3. All simulated mechanisms are visibly labeled `[SIMULATED - NOT FOR PRODUCTION]` in CLI output, logs, and documentation.
