# OORT Threat Model

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1` + `NSEP v0.2`)  
**Status:** Phase 1 Unix Prototype Conditionally Approved | Phase 2-A OCI Impl Complete (Linux Qual Blocked) | Phase 2-B/2-C/2-D Implemented (Software Key Custody Simulation — Not Production)

---

## 1. Scope and Methodology

This threat model analyzes security risks across the OORT distribution, execution, metering, and update lifecycle. It uses explicit **trust boundaries**, **threat actors**, **STRIDE-oriented attack vectors**, **security assumptions**, and **explicit non-guarantees**.

> [!WARNING]
> **MVP / Phase 2 Prototype Security Posture:** The current Unix prototype enforces strict offline verification, Phase 2-B RFC 9180 HPKE + `XChaCha20Poly1305` `StreamBE32` capsule sealing (`nsep/v0.2`), Phase 2-C CycloneDX/SPDX + DSSE SLSA provenance checks (`docs/ADR/0004`, `docs/ADR/0005`), and Phase 2-D sandboxed offline Rego policy enforcement, OSV SBOM vulnerability matching, and signed `EnterpriseAssuranceEvidenceV1` bundles (`docs/ADR/0006`, `docs/ADR/0007`), **but** relies on **simulated** local software enclave identity keys, simulated `0o600` X25519 recipient custody keys (`LocalSoftwareRecipientKeyProvider`), software policy/assurance/feed DSSE keys, simulated attestation, and file-backed anti-rollback state (`FileAntiRollbackStore`, `policy_floor.json`, `feeds_floor.json`). This prototype **must never** be treated as secure against privileged host/root compromise (`TA-1`), untrusted workload escape (`TA-4` prior to Tier 3 rootless OCI qualification and Phase 3 TEE isolation), cold-boot/disk cloning, or non-POSIX environments. Hardware-backed roots of trust remain deferred to Phase 3.

---

## 2. Trust Boundaries

1. **TB-1: Vendor Build & Packaging Boundary** — Separates vendor CI/CD, source weights, and signing keys from distribution artifacts.
2. **TB-2: Physical / Air-Gap Transfer Boundary** — Separates connected vendor infrastructure from disconnected enterprise enclaves (inbound capsules/updates, outbound receipts/diagnostics).
3. **TB-3: Enterprise Enclave Perimeter** — Separates the air-gapped OORT Control Plane and storage from untrusted external networks.
4. **TB-4: Host vs. Workload / Attested Execution Boundary** — Separates the host OS / hypervisor / enclave admin from decrypted payload DEKs and model weights (in production, reinforced via TEEs/GPUs; in MVP, a software boundary only).
5. **TB-5: Metering & Anti-Rollback Persistence Boundary** — Separates the usage ledger and monotonic counters from unprivileged tampering or VM snapshot rollback.
6. **TB-6: NECTRRA Protocol/Tooling Boundary** — Separates NECTRRA-published specifications and reference binaries from Vendor/Enterprise secrets and runtime data.

---

## 3. Threat Actors

| Actor | Capability / Position | Primary Objectives |
| :--- | :--- | :--- |
| **TA-1: Malicious Enterprise Insider / Host Admin** | Root/physical access to enterprise hosts, VM snapshots, and local disks | Extract decrypted vendor model weights/IP; clone workloads; roll back metering ledger or replay old receipts to under-report usage |
| **TA-2: Compromised Vendor Build / Malicious Vendor Insider** | Access to vendor packaging pipeline or update distribution | Inject trojans/backdoors into capsules; exfiltrate classified enterprise data via covert channels in updates or receipts; push unauthorized downgrade |
| **TA-3: Supply-Chain / Transfer Medium Attacker** | Access to physical media, staging servers, or transfer diodes between Vendor and Enterprise | Tamper with capsules or updates in transit; mix-and-match stale layers; intercept or forge usage receipts |
| **TA-4: Compromised Workload / Untrusted Prompt Input** | Executes inside the deployed AI/software container or sends adversarial prompts | Escape runtime sandbox; tamper with metering events; leak sensitive enterprise data through outbound channels |
| **TA-5: Compromised NECTRRA Infrastructure** | Compromised NECTRRA website/repo or rogue NECTRRA operator | Backdoor reference binaries; alter protocol roots to intercept vendor IP or control enterprise deployments |

---

## 4. Threat Analysis & Mitigations (STRIDE)

### 4.1 Capsule & Update Tampering / Supply-Chain Substitution (TB-1, TB-2)
- **Threats:** Modified binaries/weights in transit; stale vulnerable version served via freeze/rollback attack; mix-and-match of incompatible layers.
- **Mitigations:**
  - Content-addressed SHA-256 digests across deterministic capsule manifests (`NSEP`).
  - **Phase 2-C Provenance & SBOM Integrity (`nsep/v0.2`):** Attaches bounded `supply_chain/sbom.json` (CycloneDX 1.5/1.6 or SPDX 2.3 JSON) committed inside `manifest.cbor` and verified against `SbomCompleteness` honesty rules (`LocalFileInventory` rejected when `VendorAttested` is required), plus DSSE-signed in-toto v1 / SLSA Provenance v1 envelopes (`signatures/provenance.dsse.json`) enforcing `VendorProvenance` role separation (or explicit opt-in `VendorRelease`), full artifact subject digest matching, and non-transplantable `externalParameters` release binding (`docs/PHASE_2/SBOM_AND_PROVENANCE.md`).
  - TUF offline repository semantics (`root`, `snapshot`, `targets`, epoch-based `timestamp`) enforcing strict monotonic version floors.
  - **Dual-Authority Gate:** Enterprise co-signing prevents silent vendor push without local review; enclave-bound v2 approvals (`nsep-enterprise-approval/v2`) cryptographically bind enterprise authorization to the specific target enclave instance public-key fingerprint and generation so approvals cannot be transferred silently across distinct enclave instances.
  - **Phase 2-D Policy-as-Code, OSV Feed Authenticity & Evidence Non-Bypassability:** Enclave policy bundles (`KeyRole::EnterprisePolicy`), offline OSV vulnerability feeds (`KeyRole::EnterpriseVulnerabilityFeed`), and Assurance Evidence Bundles (`KeyRole::EnterpriseAssurance`) isolate Vendor/NECTRRA domains cleanly (vendor keys cannot author or weaken enterprise policies/evidence). Policy enforcement runs under `L1` exclusive lock before DEK unwrapping (`import`/`deploy`/`update`) and cannot be disabled by CLI flags once a policy floor exists (`disabled` downgrade blocked). Rego execution runs zero network/IO/OS-clock builtins under deterministic thread-local work-unit metering (`10_000` ticks), missing facts/trusted-time emit `Indeterminate`, and `Unknown`/unsupported SBOM ecosystems fail closed without claiming `NotAffected` (`docs/PHASE_2/POLICY_AND_VULNERABILITY.md`). Software-backed policy/feed floors remain reversible by host admins via offline disk snapshot rollback (`TA-1`) until Phase 3 hardware counters.

### 4.2 Unauthorized Execution & IP Extraction (TB-3, TB-4)
- **Threats:** Running sealed capsules on unauthorized infrastructure; extracting plaintext DEKs or model weights from disk or memory.
- **Mitigations:**
  - *(Phase 2-A Decision: `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED`)*: Per [ADR 0003](ADR/0003-oci-runtime-integration.md), [Phase 2-A Threat & Attack-Surface Analysis](PHASE_2/THREAT_AND_ATTACK_SURFACE.md), and [ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md](PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md), `OciRuntimeAdapter` implements fail-closed Linux rootless host capability probing (`HostCapabilityProbe`), pin-first `RuntimeBinaryVerifier` (explicit absolute path, `O_NOFOLLOW`, SHA-256 verification before `--version` and re-verified before `create`/`start`), `nsep-exec-req/v3` (`OciExecutionProfile`), isolated `0o700` read-only `RootfsAssembler` + strict `OciBundleBuilder`, `PreStartVerifier`, `PendingExecutionTx` orphan reaper, and `oort-cp deploy/update --runtime oci` / `runtime cleanup [--reconcile]` (with zero fallback to simulation). Tier 1/2 unit, mocked subreaper driver, and CLI tests pass; Tier 3 kernel behavioral verification (`T-OCI-01`..`T-OCI-16` in `oci_linux_qualification_p2a_m5.rs`) awaits execution on a dedicated rootless Linux VM (`os error 13` / `apparmor_restrict_unprivileged_userns=1` on stock `ubuntu-latest`, `Unsupported` on Termux Android).
  - *(Phase 2-B Implemented)*: `nsep/v0.2` capsules encrypt payloads in transit and inside enclave `capsules/` storage using fresh per-capsule DEKs wrapped via RFC 9180 HPKE (`X25519` + `HKDF-SHA256` + `ChaCha20Poly1305`) for authorized Enterprise `TrustStore v0.2` recipients, plus `HKDF-SHA256` subkey derivation and `XChaCha20Poly1305` OAE2 `StreamBE32` chunked encryption bound via `SealContext` AAD ([ADR 0004](ADR/0004-phase2b-sealed-capsule-cryptography.md)). `import` persists ciphertext only; decryption waits strictly until approval, floor, capability, attestation, and recipient revocation gates succeed, streaming into transient `0o700` staging/`rootfs/` (`SIMULATED - NOT FOR PRODUCTION` recipient custody until Phase 3 HSM/TPM/TEE).
  - *(Phase 1 Prototype Boundary)*: Per [ADR 0002](ADR/0002-phase1-protocol-decisions.md), Phase 1 capsules contain **plaintext** `payload/sha256/<hex>` files authenticated by SHA-256 and DSSE signatures (no confidentiality against host/disk readers). Phase 1 `ExecutionRequirements` (`nsep-exec-req/v2`) and `validate_enclave_identity_and_challenge_with_trust_store_locked` enforce hardware/network/memory policies by failing closed when real hardware isolation or non-simulated providers are requested.

### 4.3 Metering Tampering & VM Snapshot Rollback (TB-5)
- **Threats:** Restoring a VM snapshot or backing up ledger files to erase recorded usage; truncating usage logs; forging zero-usage receipts.
- **Mitigations:**
  - Hash-chained usage ledger linking every event to prior hash and monotonic sequence number.
  - Enclave metering key signature on ledger checkpoints and receipts.
  - Production anti-rollback state stored in hardware monotonic counters (TPM NV index / RPMB / HSM) so disk snapshots cannot revert `last_seq`.
  - Vendor receipt verification checks sequential continuity (`prev_seq_end + 1 == next_seq_start`) across exported receipts.

### 4.4 Air-Gap Data Exfiltration via Receipts or Diagnostics (TB-2)
- **Threats:** A compromised workload or malicious vendor configuration smuggles classified enterprise data out inside usage receipts or support bundles.
- **Mitigations:**
  - **Schema-Constrained Receipts:** Strict allow-list schema permitting only typed IDs, integers, timestamps/epochs, and cryptographic hashes/signatures—zero free-form text or dynamic blobs.
  - Deterministic inspection CLI allowing enterprise security officers to review human-readable decoded receipts prior to crossing the air gap; inspection enforces strict capsule/DSSE structural and payload integrity without substituting for signature verification against `TrustStore`, and CLI output operations enforce no-clobber/explicit-replacement atomic publication and no-follow path validation.
  - Diagnostics layer uses explicit redaction and schema allow-lists.

### 4.5 Compromised NECTRRA Authority (TB-6)
- **Threats:** Malicious NECTRRA release attempting to decrypt vendor IP or disable enterprise workloads.
- **Mitigations:**
  - Three-domain trust separation: NECTRRA holds **no** vendor payload decryption keys and **no** enterprise approval keys.
  - Open protocol schemas and reproducible/verifiable builds for OORT reference binaries.
  - Enterprise Trust Registry independently pins Vendor and Enterprise roots.

### 4.6 Multi-Process State Concurrency, Race Conditions & Recovery Interleaving (TB-3, TB-5)
- **Threats:** Concurrent OORT control-plane/packaging processes (`oort-cp`, `oort-pkg`) or concurrent threads within one process issuing overlapping RMW transitions against shared persistent state — corrupting `TrustStore`, losing metered events or double-exporting receipts in `UsageLedger`, bypassing `FileAntiRollbackStore` release floors, clobbering enclave identity rotation state, or tearing mid-recovery state transitions (`PendingActivationTx`, `PendingUsageRecord`, `PendingExportTx`, `PendingEnclaveRotationTx`).
- **Mitigations:**
  - Cooperative OS advisory file locking (`flock` via `rustix::fs::flock` on Unix) composed with in-process per-inode `(st_dev, st_ino)` RW coordination (`crates/nsep-core/src/lock.rs`) enforcing a **global acyclic lock hierarchy** at runtime: **`TsLock (Tier 0, Shared/Exclusive) -> L1 Enclave (Tier 1, enclave.lock) -> L2 Per-Scope Metering / Capsule (Tier 2; mutually non-nestable) -> L3 Per-Scope AntiRollback (Tier 3)`**.
  - Lock acquisition and state/key/inspect paths enforce intermediate ancestor symlink validation (`check_no_intermediate_user_symlinks`), `O_NOFOLLOW`, owner-only permissions (`0o600`/`0o700`), and fail closed (`NsepError::LockError`, exit code `1`) on timeout, reentrancy, lock-order inversion, or unsupported platforms/filesystems.
  - Upon abrupt crash or `SIGKILL`, the OS kernel releases advisory `flock` descriptors automatically so subsequent locked operations execute WAL recovery cleanly (`recover_identity`, `recover_enclave_metering`, `recover_local_enclave_deployment`, `recover_imported_capsules`, sweeping orphaned `staging/stage-*` and scope-isolated `.state-tmp-*`). Note: `PendingEnclaveRotationTx` recovery verifies `EnclaveIdentityRotationStatement` DSSE signatures against `TrustStore` before rolling forward or aborting, and unauthenticated callers fail closed.
  - **At-Least-Once Workload Metering Semantics:** Inside `deploy_capsule_locked`, durable usage metering commits after workload execution (`exit_code == 0`) immediately prior to `PendingActivationTx` release-floor commit. A crash cleanly between metering and activation commit retains the metered event (`last_sequence == 1`) while leaving `active_release_floor == 0` until retry.

---

## 5. Security Assumptions

1. **Cryptographic Primitives:** Standard algorithms implemented in vetted libraries (e.g., SHA-256, Ed25519/ECDSA P-256, AES-256-GCM/ChaCha20-Poly1305) remain unbroken.
2. **Private Key Hygiene:** Vendor signing keys and Enterprise approval keys are generated and stored securely (HSMs/offline air-gapped ceremonies in production).
3. **Physical Security of Enclave:** Air-gap transfer procedures follow organizational media-handling controls; physical destruction/tampering of hardware roots of trust is outside pure software prevention.
4. **Monotonic Clock / Epoch Discipline:** While exact wall-clock sync may drift offline, monotonic ordering and hardware/signed time bounds are respected for time-limited licenses.

---

## 6. Explicit Non-Guarantees

OORT explicitly refuses to make overbroad security claims:

1. **Confidential Computing Does Not Make IP Extraction Impossible:**
   - Even with Intel TDX, AMD SEV-SNP, or NVIDIA Confidential Computing, side-channel attacks (microarchitectural/power/timing), hardware fault injection, physical interposers, compromised silicon firmware, or **model extraction via legitimate API outputs** (distillation/querying) remain possible. Confidential computing raises attacker cost; it does not provide mathematical invulnerability.
2. **Offline Anti-Rollback Requires Hardware Support:**
   - Without hardware monotonic counters (e.g., TPM NV / HSM / RPMB), a privileged host admin can snapshot and restore disk files completely undetected between exports. Thus, MVP file-based anti-rollback is strictly a simulation.
3. **Zero Covert-Channel Prevention Under Fully Malicious Code:**
   - Schema-constrained receipts block high-bandwidth arbitrary data exfiltration, but extremely low-bandwidth timing/counter modulation (e.g., encoding bits in integer usage counts) cannot be eliminated cryptographically alone; enterprises must still audit/inspect workloads and receipt anomalies.
4. **No Automated Compliance Certification:**
   - Passing OORT policy checks does not equal regulatory compliance certification.
5. **Software Enclave Instance Identity Is Vulnerable to Host-Level Cloning (Phase 1):**
   - Phase 1 `LocalSoftwareEnclaveIdentityProvider` enforces local cryptographic separation between distinct enclave instances under normal operation, but stores private identity key material in owner-only host files (`SIMULATED - NOT FOR PRODUCTION`). A privileged host administrator (`TA-1`) or VM/disk snapshot attacker capable of copying local enclave identity storage can clone that software-backed identity until replaced by hardware-backed TPM/TEE identity custody.
6. **OS Advisory File Locking Is Cooperative and Does Not Defeat Privileged Host Tampering:**
   - Phase 1.2/1.3-B OS `flock` + in-process per-inode locks serialize legitimate cooperating OORT processes/threads accessing local enclave, anti-rollback, metering, and `TrustStore` files. Advisory locks do **not** prevent a privileged host administrator (`TA-1`), root/rogue non-OORT host software ignoring advisory locks, network/non-POSIX lock-bypassing filesystems, or offline VM disk snapshot restoration from reading, truncating, overwriting, or rolling back persistent state.
7. **Unix Kernel & Local-Filesystem Requirement (Phase 1/2 Platform Boundary):**
   - POSIX/Unix kernel guarantees (`openat(O_NOFOLLOW)`, `mkdirat`, `fchmod`, `fsync` on directories, `flock`, and `RENAME_NOREPLACE` when supported) underpin filesystem safety. Non-Unix platforms fail closed with `NsepError::LockError` on write/lock operations and lack POSIX mode/symlink-descriptor enforcement; network/distributed filesystems (e.g., NFS/SMB lacking coherent kernel `flock`) are explicitly unsupported. `SimulatedWorkloadRuntime::deploy_and_run` drops its verified payload file descriptor before spawning `Command::new(&target)` rather than invoking `fexecve`, leaving an inherent local subprocess TOCTOU race for `SimulatedWorkloadRuntime` (only permitted on non-strict capsules). Phase 2-A `OciRuntimeAdapter` eliminates that flat staging subprocess path behind `OciBundleBuilder` (`0o700`, `root.readonly = true`, single-UID `userns`, `PreStartVerifier`) while still documenting that real Linux kernel enforcement (`P2A-M5`) requires execution on a provisioned rootless Linux host with delegated cgroup v2 (`cpu`/`memory`/`pids`) and user namespaces.
8. **Phase 2-B Software Recipient Custody, Best-Effort Zeroization & Authorized Plaintext Window:**
   - `LocalSoftwareRecipientKeyProvider` protects Enterprise X25519 private keys in `0o600` disk files and uses `zeroize::Zeroizing` for best-effort clearing of transient DEKs/subkeys/shared secrets in user space. This does **not** resist a privileged host admin (`TA-1`), disk snapshot capture, swap/page-cache retention prior to overwrite, or vendor retention of plaintext/DEKs originated before sealing. During authorized execution in Phase 2, decrypted payloads exist transiently inside private `0o700` staging or container `rootfs/` directories (cleaned on completion/crash); hardware-encrypted confidential memory execution is deferred to Phase 3.
9. **Phase 3-A Software TUF Keys, File-Backed Version Floors & Operator Trusted Clocks (`SIMULATED - NOT FOR PRODUCTION`):**
   - `LocalSoftwareTufKey` stores offline TUF private keys in `0o600` host files, enclave `repo_state.json` persists TUF version/epoch floors under cooperative POSIX `flock`, and `ManualTrustedTime` (`--trusted-epoch-s`) is operationally supplied (`OperatorSuppliedNotHardwareBacked`). OORT never falls back to host `SystemTime::now()` and detects epoch regression (`< last_trusted_epoch_s`), **but** host-root / offline disk snapshot restoration (`TA-1`) or inaccurate operator-supplied epochs can still defeat software-only rollback/freeze resistance until HSM/PKCS#11 custody, TPM NV monotonic counters, and hardware-attested clocks land in later hardware Phase 3 milestones (`docs/SECURITY_ASSURANCE/PHASE_3_DEFERRED_WORK.md`).
