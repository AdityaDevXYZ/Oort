# OORT MVP Scope Specification (v0.1 — Local End-to-End Lifecycle)

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1`)  
**Status:** Implemented — Phase 1 Unix Prototype (`nsep-core`, `oort-pkg`, `oort-cp`, `demo-workload`)  
**See Also:** [ADR 0002 (Phase 1 Decisions)](ADR/0002-phase1-protocol-decisions.md), [Phase 1.3-B Security Closure](SECURITY_ASSURANCE/PHASE_1_3_B_CONSOLIDATED_CLOSURE.md)

---

## 1. MVP Objective

Deliver a **locally testable, deterministic, end-to-end NSEP lifecycle** implemented in Rust on Unix hosts that demonstrates core workflow stages without requiring cloud accounts, external internet access, or specialized TEE/TPM hardware.

The Phase 1 prototype validates protocol serialization contracts (`serde_ipld_dagcbor`), DSSE signature envelopes (`dsse 0.1.7`), three-domain `TrustStore` isolation, enclave-bound dual-authority approval, crash-consistent metering ledgers, strict receipt validation, atomic import/activation separation, cooperative cross-process locking, and monotonic offline updates—while **explicitly labeling simulated security boundaries and deferring AEAD, SBOM/in-toto, OCI containers, and TPM/TEE/HSM hardware roots to Phase 2/3**.

---

## 2. Target End-to-End Lifecycle (MVP Acceptance Flow)

The Phase 1 prototype executes the following lifecycle locally via CLI binaries `oort-pkg` and `oort-cp` (using local Unix directories to represent the Vendor workspace, Offline Transfer medium, and Air-Gapped Enterprise Enclave):

1. **Generate Keys & Initialize Enclave Identity:** `oort-pkg keygen` / `oort-cp keygen` generate Ed25519 keys into `0o600` files and update the local `TrustStore` atomically under `TsLock`; `oort-cp identity init` creates persistent software enclave instance credentials (`0o700`/`0o600`) under `<enclave_dir>/identity/`.
2. **Package & Sign Capsule (`oort-pkg pack`):** Normalizes relative payload paths, hashes files into `payload/sha256/<hex>` (plaintext in Phase 1; AEAD payload sealing deferred to Phase 2/3, SBOM/in-toto deferred to Phase 2), serializes canonical `manifest.cbor`, signs via Vendor `VendorRelease` DSSE envelope (`signatures/vendor.dsse.json`), self-verifies, and publishes atomically without clobbering existing targets.
3. **Verify Offline (`oort-cp verify` / `oort-pkg verify`):** Inspects and cryptographically verifies payload hashes, strict layout, and Vendor DSSE signatures against `TrustStore`. When `--require-approval` is set, both `oort-cp verify` and `oort-pkg verify` fail closed unless an explicit target enclave (`--enclave-dir` or `--target-identity`) is supplied.
4. **Import & Enclave-Bound Approve (`oort-cp import`, `oort-cp approve`):** `import` atomically stages and verifies the bundle into `<enclave_dir>/capsules/<sha256>` without advancing the anti-rollback release floor. Re-importing an identical already-imported digest is idempotent without merging external approvals; operators run `oort-cp approve` directly against `<enclave_dir>/capsules/<sha256>` (or prior to import) to bind `nsep-enterprise-approval/v2` to the target enclave identity (`--enclave-dir` or `--target-identity`).
5. **Deploy Demonstration Workload (`oort-cp deploy <capsule_digest>`):** Loads verified enclave identity & `TrustStore` under coordinated locks (`TsLock -> L1`), checks dual-authority v2 approval, `ExecutionRequirements` (`nsep-exec-req/v2`), and live challenge PoP + simulated attestation, stages verified payloads into `0o700` `staging/stage-*`, and executes `SimulatedWorkloadRuntime`.
6. **Record Metered Usage (`nsep-core::metering`):** Appends canonical CBOR-v2 hash-chained events (`simulated_metering: true`) under `L1 -> L2 -> L3` locks using `PendingUsageRecord` WAL recovery before committing the monotonic `release_sequence` activation floor (`PendingActivationTx`). Note: a crash between workload metering and activation commit retains the billed event while keeping the activation floor uncommitted cleanly for retry.
7. **Export Signed Receipt (`oort-cp usage export`):** Exports the earliest contiguous unexported event group sharing `(vendor_id, application_id, capsule_digest, unit_kind)` into an enclave outbox and delivers an allowlisted DSSE `UsageReceipt` without overwriting existing files (`NoClobber`). Supports `oort-cp usage recover` and `oort-cp identity recover` for deterministic WAL recovery.
8. **Verify Receipt (`oort-pkg receipt verify` / `oort-cp receipt verify`):** Validates strict receipt schema (`#[serde(deny_unknown_fields)]`), `EnterpriseMetering` DSSE signature against `TrustStore`, capsule digest, and continuity (`--min-seq-start`).
9. **Process Disconnected Update (`oort-cp update`):** Verifies candidate bundle offline against target enclave identity, enforces `candidate.release_sequence > active.release_sequence` against reconciled floor, imports atomically, executes updated workload, and advances the active deployment floor.

---

## 3. Simulated vs. Real Hardware-Backed Security Matrix

Phase 1 binaries visibly print `[SIMULATED - NOT FOR PRODUCTION]` markers and fail closed whenever non-simulated hardware requirements (`requires_attestation = true`, `network_isolated = true`, `min_memory_mb > 0`, `ProhibitSimulated`) are requested (`ExecutionRequirements` v2).

| Security Mechanism | Phase 1 Implementation (**Simulated / Unix-Only**) | Phase 2 / 3 Production Target |
| :--- | :--- | :--- |
| **Enclave Instance Identity** | `LocalSoftwareEnclaveIdentityProvider`: local `0o600` Ed25519 identity files + `EnclaveIdentityRotationStatement` (clonable by host admin `TA-1`) | Hardware-rooted TPM/TEE identity (`EnclaveIdentityAssurance::HardwareBacked`) |
| **Platform Attestation** | `SimulatedAttestationProvider`: host-signed software measurement claim tied to 32-byte deployment challenge | `TpmAttestationProvider` / `TeeAttestationProvider` (TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC) |
| **Key Custody & Sealing** | `LocalSoftwareKeyProvider`: owner-only (`0o600`) local JSON key files on Unix (`Zeroizing` wrapper) | `HsmKeyProvider` / `TeeSealedKeyProvider` + AEAD DEK wrapping |
| **Payload Confidentiality** | Plaintext `payload/sha256/<hex>` (integrity + authenticity via SHA-256 + DSSE only) | Streaming AEAD encryption (`AES-256-GCM` / `ChaCha20-Poly1305`) & attested DEK release |
| **Anti-Rollback State** | `FileAntiRollbackStore`: atomic JSON files + WAL + hash chain + cooperative Unix `flock` | TPM 2.0 NV monotonic counters, RPMB, or HSM hardware counters |
| **Workload Isolation** | `SimulatedWorkloadRuntime`: host child process (`env_clear`) staged in `0o700` dir | Rootless OCI/containerd runtime, seccomp, network namespaces, encrypted memory |
| **Air-Gap & Platform** | Local POSIX/Unix directory transfer with `O_NOFOLLOW`, `RENAME_NOREPLACE`, and `flock` | Physical verified media / data diodes; offline TUF + hardware roots |
| **Usage Time Bounds** | Monotonic sequence numbers only (`UsageEvent`/`UsageReceipt` omit timestamps) | Signed trusted time bounds / hardware uptime attestations |

---

## 4. In-Scope vs. Deferred Scope

### Implemented in Phase 1 (`v0.1.0`)
- Rust Cargo workspace (`nsep-core`, `oort-pkg`, `oort-cp`, `oort-demo-workload`) with `#![forbid(unsafe_code)]`.
- Deterministic RFC 8949 canonical CBOR (`serde_ipld_dagcbor`), Ed25519 (`ed25519-dalek` + `getrandom`), SHA-256 (`sha2`), DSSE v1 PAE (`dsse 0.1.7`), cooperative OS `flock` + per-inode locking (`rustix`).
- Offline `TrustStore` domain/role separation and global key/ID uniqueness.
- Enclave instance identity + authenticated generation rotation + v2 enclave-bound approvals + WAL crash recovery across identity, metering, export, import, and activation.
- Comprehensive unit, integration, `SIGKILL`, concurrency, and CLI end-to-end test suite.

### Deferred to Post-Phase 1 (Phase 2 / Phase 3 / Phase 4)
- **Phase 2:** Rootless OCI/containerd workload runtime, streaming AEAD payload sealing & DEK wrapping, SPDX/CycloneDX SBOM + in-toto provenance verification, OPA/Cedar Compliance & Assurance Engine, and re-import approval merging.
- **Phase 3:** TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC attestation, HSM/TPM hardware key custody & monotonic counters, full offline multi-role TUF (`root/timestamp/snapshot/targets`) + revocation + threshold signing, and trusted time bounds.
- **Phase 4:** Vendor Distribution Portal web UI/API, redacted Support & Diagnostics pipeline, fuzzing harnesses, reproducible builds, and third-party cryptographic audit.

---

## 5. Phase 1 Definition of Done (Exit Criteria)

1. Deterministic CLI and integration suites complete packaging, offline verification (with explicit target identity enforcement), atomic import, dual-authority approval, workload deployment, hash-chained metering, receipt export (`oort-cp usage export`) & verification, and non-downgrade updates (`oort-cp update`) offline on POSIX/Unix hosts.
2. Adversarial tamper, downgraded release, `PendingActivationTx`/rotation identity mismatch, path traversal/symlink, lock-hierarchy, and OS `SIGKILL` crash tests fail closed or recover deterministically.
3. All simulated mechanisms are visibly labeled `[SIMULATED - NOT FOR PRODUCTION]`, and non-simulated `ExecutionRequirements` fail closed cleanly.
4. Security policy configuration (`deny.toml` and `.github/workflows/security-ci.yml`) enforces formatting, `clippy -D warnings`, workspace tests, `cargo-audit`, and `cargo-deny` in connected CI.
