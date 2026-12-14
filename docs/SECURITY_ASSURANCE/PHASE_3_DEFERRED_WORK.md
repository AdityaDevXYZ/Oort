# Phase 3 Deferred Hardware & Qualification Work Ledger

- **Product:** OORT (`AdityaDevXYZ/Oort`, `branch: main`)
- **Current Milestone:** Phase 3-A (Software-Only Offline TUF Repository & Update Verification Infrastructure)
- **Preserved Gate:** `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED`

---

## Remaining Phase 3 Items Explicitly Deferred Beyond Phase 3-A

Every item below requires hardware security devices, platform confidential computing silicon, or dedicated host infrastructure unavailable inside this software-only Phase 3-A milestone:

| Deferred Item | Replacement Target in Current Codebase | Reason Deferred | Exit Dependency |
|---|---|---|---|
| **TPM 2.0 Attestation Provider** | `SimulatedAttestationProvider` (`crates/nsep-core/src/providers.rs`) | Requires physical/vTPM device, EK root endorsement verification, and PCR quote validation | Hardware Phase 3-B |
| **Intel TDX / AMD SEV-SNP / NVIDIA CC TEE Attestation** | `ExecutionRequirements::requires_attestation` / `SimulatedWorkloadRuntime` | Requires physical confidential computing hardware platforms and vendor collateral verification | Hardware Phase 3-B |
| **Hardware Monotonic Anti-Rollback Counters** | `FileAntiRollbackStore` & enclave TUF `repo_state.json` software version floors | Requires TPM 2.0 NV monotonic indices or HSM non-volatile counters resisting offline disk snapshot rollback | Hardware Phase 3-B |
| **HSM / PKCS#11 Custody (NSEP & TUF Signers + Unwrap)** | `LocalSoftwareKeyProvider`, `LocalSoftwareRecipientKeyProvider`, `LocalSoftwareEnclaveIdentityProvider`, `LocalSoftwareTufKey` | Software `0o600` key custody marked `SIMULATED - NOT FOR PRODUCTION` until HSM/PKCS#11 session providers | Hardware Phase 3-B |
| **Hardware-Attested Trusted Time Oracle** | `ManualTrustedTime` (`--trusted-epoch-s`, `OperatorSuppliedNotHardwareBacked`) | Requires RTC/Roughtime/TPM/TEE hardware clock attestation to resist host operator clock spoofing | Hardware Phase 3-B |
| **Tier 3 Real Linux Rootless OCI Behavioral Qualification (`T-OCI-01`..`16`)** | `real_linux_oci_behavioral_qualification_t_oci_01_to_16` (`#[ignore]`, `crates/nsep-core/tests/oci_linux_qualification_p2a_m5.rs`) | Requires dedicated disposable rootless Linux VM with delegated cgroup v2 (`cpu`/`memory`/`pids`) & userns (`P2A-M5`/`M7`) | Provisioned Linux VM |
| **Multi-GiB Streaming `ENOSPC` / Fault Hardware Stress** | Bounded unit/integration fault tests (`64 KiB` streaming + WAL fault injection) | Hardware block-device / quota-sandbox harness deferred | Dedicated Linux Test Harness |
| **Phase 4 Vendor Portal, Diagnostics Bundle, Fuzzing & External Security Audit** | Local `oort-pkg` + `oort-cp` CLIs and internal assurance reviews | Scheduled for Phase 4 (`v1.0-rc`) after Phase 3 hardware roots | Phase 4 |

---

## Explicit Non-Claims Maintained

- Phase 3-A completion establishes **software-only offline TUF v1.0.37 repository distribution and update verification**, **NOT** overall Phase 3 completion and **NOT** production security readiness.
- No simulated software key, software version floor, or manual `--trusted-epoch-s` value implies hardware security, host-root immunity, or formal compliance certification.
