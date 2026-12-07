# OORT Threat Model

**Product:** OORT (by NECTRRA)  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP`)  
**Status:** Architecture & Specification Only

---

## 1. Scope and Methodology

This threat model analyzes security risks across the OORT distribution, execution, metering, and update lifecycle. It uses explicit **trust boundaries**, **threat actors**, **STRIDE-oriented attack vectors**, **security assumptions**, and **explicit non-guarantees**.

> [!WARNING]
> **MVP vs. Production Security Posture:** The planned MVP uses **simulated** attestation, local software key rings, and local file-backed anti-rollback state to verify protocol workflows. A local MVP demonstration **must never** be treated as secure against root/host compromise, cold-boot attacks, or state rollback. Hardware-backed mitigations apply only to later production phases.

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
  - Vendor DSSE signatures over manifests, SBOMs, and in-toto provenance.
  - TUF offline repository semantics (`root`, `snapshot`, `targets`, epoch-based `timestamp`) enforcing strict monotonic version floors.
  - **Dual-Authority Gate:** Enterprise co-signing prevents silent vendor push without local review; enclave-bound v2 approvals (`nsep-enterprise-approval/v2`) cryptographically bind enterprise authorization to the specific target enclave instance public-key fingerprint and generation so approvals cannot be transferred silently across distinct enclave instances.

### 4.2 Unauthorized Execution & IP Extraction (TB-3, TB-4)
- **Threats:** Running sealed capsules on unauthorized hardware; extracting plaintext DEKs or model weights from disk or memory.
- **Mitigations:**
  - Payload layers encrypted at rest with AEAD (`AES-256-GCM` / `ChaCha20-Poly1305` via vetted libraries).
  - Production policy-based key release conditioned on hardware attestation (TPM 2.0 / TDX / SEV-SNP / NVIDIA CC) + dual-authority approvals.
  - *(MVP Note)*: MVP uses simulated software attestation and local keys solely for functional testing.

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
- **Threats:** Concurrent OORT control-plane/packaging processes (`oort-cp`, `oort-pkg`) or concurrent threads within one process issuing overlapping RMW transitions against shared persistent state — corrupting `TrustStore`, losing metered events or double-exporting receipts in `UsageLedger`, bypassing `FileAntiRollbackStore` release floors, clobbering enclave identity rotation state, or tearing mid-recovery state transitions (`PendingActivationTx`, `UsageTxState`, `PendingRotationRecord`).
- **Mitigations:**
  - Cooperative OS advisory file locking (`flock` via `rustix::fs::flock` on Unix) composed with in-process per-inode `(st_dev, st_ino)` RW coordination (`crates/nsep-core/src/lock.rs`) using an acyclic lock hierarchy (`TsLock` standalone; `L1 enclave.lock` / `L1_cap` -> `L2 per-scope metering lock` -> `L3 per-scope anti-rollback lock`).
  - Lock paths undergo symlink/`O_NOFOLLOW`/special-file/owner-only permission validation (`NsepError::UnsafePath`), remain persistent without unlink/rename/truncation races, and fail closed (`NsepError::LockError`, exit code `1`) on timeout, reentrancy, or unsupported platforms/filesystems.
  - Upon abrupt worker crash or `SIGKILL`, the OS kernel releases advisory `flock` descriptors automatically so subsequent locked operations execute Phase 1.2 transactional recovery cleanly before reading or mutating durable state.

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
   - Phase 1.2 OS `flock` + in-process per-inode locks serialize legitimate cooperating OORT processes/threads accessing local enclave, anti-rollback, metering, and `TrustStore` files. Advisory locks do **not** prevent a privileged host administrator (`TA-1`), root/rogue non-OORT host software ignoring advisory locks, network/non-POSIX lock-bypassing filesystems, or offline VM disk snapshot restoration from reading, truncating, overwriting, or rolling back persistent state.
