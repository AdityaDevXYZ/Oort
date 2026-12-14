# ADR 0008: Phase 3-A Standards-Based Offline TUF Repository & Update Architecture

- **Status:** Accepted
- **Date:** 2026-12-14
- **Protocol Scope:** TUF Specification v1.0.37 (`Last modified: 8 October 2026`) integrated with `nsep/v0.1` + `nsep/v0.2`
- **Related ADRs:** [0002-phase1-protocol-decisions.md](./0002-phase1-protocol-decisions.md), [0004-phase2b-sealed-capsule-cryptography.md](./0004-phase2b-sealed-capsule-cryptography.md), [0006-phase2d-policy-engine-and-vulnerability-intel.md](./0006-phase2d-policy-engine-and-vulnerability-intel.md)

---

## 1. Context

OORT distributes cryptographically sealed capsules across physical air gaps (`oort-pkg` -> removable media -> `oort-cp`). Phase 1 and Phase 2 enforce individual capsule authenticity (`VendorRelease`), supply-chain integrity (`VendorProvenance`, CycloneDX/SPDX SBOMs), enterprise deployment authorization (`EnterpriseApproval` v2 bound to enclave identity), sandboxed policy compliance (`EnterprisePolicy`), and per-(vendor, application) monotonic release floors (`FileAntiRollbackStore`), **without** repository-wide freeze protection, mix-and-match prevention across releases/artifacts, independent role threshold key management, sequential root key rotation, or standards-based target repository distribution.

Phase 3-A introduces the software-only TUF repository authoring (`oort-pkg repository`) and offline verification/import (`oort-cp repository`) subsystem. All hardware-backed roots of trust (TPM 2.0, Intel TDX, AMD SEV-SNP, NVIDIA CC, HSM/PKCS#11 key custody, hardware monotonic counters, hardware trusted clocks) remain deferred to later Phase 3 hardware milestones.

---

## 2. Authoritative TUF Specification Version

Verified directly from `https://theupdateframework.github.io/specification/latest/`:
- **Published Version:** **TUF Specification `1.0.37`** (`Last modified: 8 October 2026`).
- **Scope Verified:** §4 Document Formats (OLPC canonical JSON metaformat, signed envelopes, `keyval`/`keyid`, ISO-8601 UTC datetimes, `root.json`, `snapshot.json`, `targets.json` & delegations, `timestamp.json`) and §5 Detailed Client Workflow (fixed update start time §5.1, out-of-band root load §5.2, sequential root rotation & fast-forward recovery §5.3, timestamp update §5.4, snapshot update §5.5, targets update & delegated DFS §5.6, target fetch & consistent snapshots §5.7).

---

## 3. Rust Ecosystem Evaluation & Architectural Selection

We inspected the source code, `Cargo.toml` MSRV, dependency graphs, `crates.io` license metadata vs [`deny.toml`](../../deny.toml), `RustSec` advisories, and trusted-time semantics across the maintained Rust TUF ecosystem:

| Candidate | MSRV vs `1.88` | License & Advisory Gate (`deny.toml`) | Trusted-Time Injection (§5.1) | Rollback / Spec Gaps Inspected | Offline Ceremony & Air-Gap Fit | Verdict |
|---|---|---|---|---|---|---|
| **`tough 0.24.1`** | **Undeclared** (`None`) | **FAIL** — `aws-lc-rs 1.20.0` (`ISC AND (Apache-2.0 OR ISC)`) & `aws-lc-sys 0.48.0` (`... AND MIT-0`); `ISC` & `MIT-0` disallowed in `deny.toml`; CMake/C toolchain required | **BLOCKER** — `Datastore::system_time()` calls `jiff::Timestamp::now()`; `RepositoryLoader` accepts no external clock (`ExpirationEnforcement::Unsafe` forbidden) | Supports standard delegations (no TAP 3 / TAP 4); non-optional `tokio`, `rustls`, `httptest` | `SignedRole::new` requires live key sources together; no detached payload prepare / collect ceremony | **REJECTED** |
| **`tuf 0.3.0-beta14`** (`rust-tuf`) | `1.80.0` | **FAIL** — pulls `ring 0.17.14` (`Apache-2.0 AND ISC`; `ISC` disallowed in `deny.toml`) | **PASS** — exposes `*_with_start_time(&start_time)` | **BLOCKER** — omits §5.4.2 (`// FIXME(#294)`) timestamp snapshot-version rollback check & §5.5.3 (`// FIXME(#295)`) snapshot targets-version / removed-role check in `database.rs`; rejects `spec_version: "1.0.37"`; Ed25519-only (`1.root.json` RSA ref fails) | Pre-1.0 beta (`beta14`); `default-features = false` drops `hyper` but keeps `futures-executor` | **REJECTED** |
| **`libdd-tuf 0.3.1`** | Undeclared (`None`) | **FAIL** — `ring ^0.17` (`AND ISC`) + legacy `derp` | Inherited `rust-tuf` fork | Fork of pre-1.0 `rust-tuf` with Datadog transport focus | HTTP/async oriented | **REJECTED** |
| **`tuffet 0.1.0`** | **FAIL (`1.96`)** | Uses `ed25519-dalek ^3.0`, `rsa =0.10.0-rc.19`, `jiff` | External time supported | Pre-0.2 release (`0.1.0`), breaks workspace MSRV `1.88` | Client-only | **REJECTED** |
| **`sigstore-tuf 0.18.0`** | `1.86` | `Apache-2.0` (pulls `boring ^5`, `tokio`, `sigstore-crypto`) | Sigstore-bound | Sigstore TUF root specialization, not general vendor repo authoring | Client-only | **REJECTED** |
| **`nsep_core::tuf_repo` + `olpc-cjson 0.1.4` + `p256 0.14.0`** | **PASS (`<= 1.88`)** | **PASS** — `olpc-cjson` (`MIT OR Apache-2.0` -> `unicode-normalization`), `p256 0.14.0` (`Apache-2.0 OR MIT`, MSRV `1.85`), existing `ed25519-dalek 3.0.0`, `sha2 0.11.3`, zero new duplicates (`DUPS: {'syn'}` unchanged), zero RustSec advisories | **PASS** — Mandatory `TrustedTimeProvider` / `--trusted-epoch-s`; zero `SystemTime::now()` fallback; yields `Indeterminate` cleanly when absent | Directly implements complete TUF v1.0.37 §4 & §5 (including §5.4.2, §5.5.3, §5.3.11 fast-forward purge, threshold deduplication, `spec_version` `1.0` / `1.0.x`, consistent snapshots, delegated DFS) | Full pure-Rust `#![forbid(unsafe_code)]`, native detached prepare/sign/collect ceremony, `oort-pkg`/`oort-cp` WAL integration | **SELECTED** |

### Why RSA (`rsassa-pss-sha256`) Is Verified Structurally (`keyid`) While Disabled for Signing/Crypto Verification
Pure-Rust `rsa 0.9.x` is affected by **`RUSTSEC-2023-0071`** (Marvin timing attack). Adding `rsa 0.10.0` expands the dependency graph significantly (`crypto-bigint`, `crypto-primes`, `sha1`, `sha3`, duplicate random/der helpers) without security benefit to OORT, whose native trust infrastructure uses **Ed25519** (primary signing/authoring) and **ECDSA P-256** (`ecdsa-sha2-nistp256` verification via `p256 0.14.0`, zero advisories, shares `der 0.8` / `pkcs8 0.11` / `spki 0.8` / `sha2 0.11` with `Cargo.lock`). Therefore:
- Every TUF key entry (`ed25519`, `ecdsa` / `ecdsa-sha2-nistp256`, `rsa`) is validated structurally and checked for exact `keyid == sha256(cjson(key))`.
- Cryptographic signing (authoring) uses **Ed25519** (`ed25519-dalek 3.0.0`).
- Cryptographic signature verification supports **Ed25519** (`ed25519`) and **ECDSA P-256** (`ecdsa-sha2-nistp256`, SEC1 hex or SubjectPublicKeyInfo PEM).
- Any role threshold depending on an `rsa` or unknown scheme fails closed with explicit **`Unsupported`** disposition rather than weakening or bypassing signature checks.

### Maintenance Justification
Maintaining a focused, auditable TUF v1.0.37 engine inside `nsep-core/src/tuf_repo/` using `olpc-cjson` + `ed25519-dalek` + `p256` avoids forking `tough` or `rust-tuf`, keeps `#![forbid(unsafe_code)]` intact across every crate, enforces OORT's `TrustedTimeProvider`, `ResourceLimits`, `fs_safe` no-follow primitives, and `TsLock -> L1 -> L2 -> L3` lock hierarchy directly without async/tokio runtime overhead or `SystemTime::now()` leakage, and is tested directly against official TUF reference JSON patterns and adversarial security vectors.

---

## 4. Supported TUF v1.0.37 Profile & Explicitly Unsupported Features

### Supported Profile
1. **Top-Level Roles (§4.3–4.6):** `Root`, `Targets`, `Snapshot`, `Timestamp`, all strictly bounded by `ResourceLimits` (`MAX_TUF_ROOT_BYTES`, `MAX_TUF_METADATA_BYTES`, `MAX_TUF_ROOT_UPDATES`, `MAX_TUF_DELEGATED_ROLES`, `MAX_TUF_TARGET_BYTES`).
2. **Delegated Targets (§4.5, §5.6.7):** Supported for **client verification and interoperability** — `TargetsMetadata.delegations` (`keys`, prioritized `roles[]` with `name`, `keyids`, `threshold`, `terminating`, `paths` shell-glob patterns `*`/`?` without crossing `/`, and `path_hash_prefixes`), DFS with cycle detection and max-visit ceiling, and Snapshot `meta` rollback/removal protection across all delegated roles (§5.5.3). Vendor `oort-pkg` authoring defaults to top-level `targets` signing (simple/explicit air-gap publishing) with helper support for delegations where needed.
3. **Consistent Snapshots (§6.2):** Supported (`consistent_snapshot: true` default and recommended; `consistent_snapshot: false` also supported when declared by signed Root for reference interoperability). When `true`:
   - Versioned metadata `<N>.root.json`, `<N>.targets.json`, `<N>.snapshot.json`, `<N>.<role>.json` plus unversioned `timestamp.json`.
   - Content-addressed target files `<sha256>.<basename>` inside any target subdirectories (`dir/<sha256>.<basename>` per TUF §5.7 / §6.2), with target `length` + all declared supported hashes (`sha256`, `sha512`) strictly checked against the verified target role before persistence/export.
4. **Canonical Format & Thresholds (§4.1, §4.2, §5):** `olpc-cjson` canonical JSON, SHA-256 canonical `keyid` validation, duplicate `keyid` rejection inside `signatures` arrays and `role.keyids`, positive thresholds (`1 <= threshold <= authorized_distinct_keys.len()`), and strict ISO-8601/RFC-3339 UTC timestamp parsing (`YYYY-MM-DDTHH:MM:SS[.frac]Z`).
5. **Sequential Root Rotation & Fast-Forward Recovery (§5.3):** Enforces `N -> N+1` sequential root chain verification (`N` threshold + `N+1` threshold), checks final root expiration only after full chain (§5.3.5 / §5.3.10), and automatically purges cached `timestamp.json` + `snapshot.json` when Snapshot or Timestamp keys or thresholds rotate (§5.3.11) to recover cleanly from fast-forward attacks.
6. **Spec Version Compatibility:** Accepts TUF semver `"1.0"` and `"1.0.<patch>"` (`1.0.0` .. `1.0.37`); rejects major/minor mismatches (e.g., `"2.0.0"`, `"1.1.0"`).

### Explicitly Unsupported Optional Features
- **HTTP / HTTPS / remote network transport, DNS, online mirrors (`mirrors.json` role):** Rejected/disabled; all OORT TUF operations require explicit local transfer directories verified safely with `fs_safe`.
- **TAP 3 (Multi-role delegations)** and **TAP 4 (Multi-repository consensus):** Out of scope in Phase 3-A.
- **RSA (`rsassa-pss-sha256`) cryptographic verification/signing:** Structural/keyid validated only; crypto verification returns explicit `Unsupported` (`RUSTSEC-2023-0071` mitigation posture).
- **`ExpirationEnforcement::Unsafe` or wall-clock `SystemTime::now()` bypass:** Permanently prohibited.

---

## 5. Trust Domain & Key-Role Separation (TUF vs NSEP)

TUF roles and NSEP DSSE roles remain strictly separated:
1. **TUF Keys (`oort-tuf-key/v1`, simulated software Ed25519 keys):** Authenticate **repository distribution artifacts** (`root`, `targets`, `snapshot`, `timestamp` + optional delegations) using standard TUF canonical JSON signatures inside metadata files. `TrustStore` key roles (`VendorRelease`, `VendorProvenance`, `EnterpriseApproval`, `EnterpriseMetering`, `EnterprisePolicy`, `EnterpriseVulnerabilityFeed`, `EnterpriseAssurance`, `NectrraProtocol`) are **never** confused with TUF role keys and **never** accept TUF signatures as a substitute for DSSE capsule manifests, provenance, or enterprise approvals.
2. **Defense-in-Depth Verification Chain (`TUF -> NSEP`):**
   ```
   Vendor packages & signs NSEP capsule (VendorRelease + VendorProvenance)
     -> Vendor registers target inside TUF repo (metadata prepare -> offline threshold sign-request/collect -> publish)
     -> Air-gapped transfer media
     -> Enterprise out-of-band trusted Root bootstrap (`oort-cp repository trust`)
     -> Enterprise verified repo update (`oort-cp repository import/update --trusted-epoch-s ...`)
         [verifies Root chain -> Timestamp -> Snapshot -> Targets -> exact target size + SHA-256/SHA-512]
     -> Stage/export verified capsule cleanly -> `control_plane::import_capsule`
         [verifies NSEP DSSE VendorRelease, ciphertext layout, SBOM, SLSA provenance, active release floor, Phase 2-D Rego policy]
     -> `EnterpriseApproval` v2 & Enclave Identity + Attestation & Recipient DEK unwrap
     -> Workload execution
   ```
   Notice: TUF repository verification **never** triggers recipient DEK unwrapping or OCI/workload runtime execution, and a valid TUF target **never** bypasses `VendorRelease`, provenance, Phase 2-D policy, or `EnterpriseApproval` v2 gates.
3. **NECTRRA Non-Authority:** NECTRRA owns protocol specs only and never holds vendor TUF Root/Targets/Snapshot/Timestamp private keys or enterprise trust state.

---

## 6. Offline Signing Ceremony, Trusted Time, WAL & Locking

- **Detached Offline Threshold Ceremony (`oort-pkg repository metadata`):**
  1. `prepare` builds canonical unsigned role metadata (`<role>.unsigned.json` + exact canonical signing payload digest) for `root`, `targets`, `snapshot`, or `timestamp`.
  2. `sign-request` emits an explicit inspectable `oort-tuf-sign-request/v1` artifact binding canonical `signed` JSON + canonical payload bytes SHA-256 + `role` + `version` + `expires` + authorized `keyids` so keyholders review exact human-readable metadata before signing without sharing private keys across hosts.
  3. Individual offline keyholders run `oort-pkg repository metadata sign` (with their single TUF key JSON) to produce `oort-tuf-sig-fragment/v1` detached signatures.
  4. `collect-signatures` verifies each fragment against the exact `sign-request` canonical digest, role authorized `keyids`, `role`, `version`, and unique `keyid` threshold, publishing the standard signed TUF `<role>.json` only when `valid_unique_signers >= threshold`.
- **Trusted Time (`TrustedTimeProvider` & Explicit Start Epoch):**
  - Every repository verification/update captures ONE update-start epoch `start_epoch_s` at entry (§5.1) from `--trusted-epoch-s` / `TrustedTimeProvider` (recording source classification `manual_operator_supplied` vs `unavailable`).
  - Zero `SystemTime::now()` / `Utc::now()` fallback, zero file mtime inference, zero unsafe bypass.
  - Absence of trusted time yields an explicit `Indeterminate` (`NsepError::RepositoryTimeUnavailable` / exit code `2` blocking strict update acceptance, distinct from `Expired`, `Invalid`, `Unsupported`, and `Unavailable`).
- **Crash Consistency & Acyclic Locking (`TsLock(0) -> L1 Enclave(1) -> L2 Capsule/Metering/Tuf(2) -> L3 AntiRollback(3)`):**
  - Enclave TUF state lives under `<enclave_dir>/tuf/repos/<repo_id>/` (with pinned out-of-band `trusted_root.json` bootstrap metadata, current verified `root.json`, `timestamp.json`, `snapshot.json`, `targets.json`, delegated metadata, monotonic `repo_state.json`, verified `targets/` cache, and `.pending_tuf_tx.json` WAL journal).
  - Concurrent repository operations coordinate via **`L1 EnclaveLock` (Shared/Exclusive) -> `L2 TufRepoLock` (`tuf-<repo_id_sha256>.lock`)** (registered at LockTier rank 2 alongside Metering/Capsule so existing `L1 -> L2` invariants hold acyclically without inversion into `TsLock` or `L3`).
  - Pending WAL `.pending_tuf_tx.json` captures staged metadata versions/digests before atomic commit (`write_atomic_replace_nofollow` + `sync_dir_nofollow`); interrupted updates roll back or clean staged artifacts on recovery without mixing versions across repository updates.

---

## 7. Consequences & Explicitly Deferred Scope

1. **Software Custody & Clock Boundary (`SIMULATED - NOT FOR PRODUCTION`):** TUF signing keys (`0o600` JSON), local `repo_state.json` version floors, and operator-supplied `--trusted-epoch-s` protect against transfer tampering and cooperating-process rollback/freeze, **not** privileged host admins (`TA-1`) modifying disk snapshots or supplying skewed manual epochs until Phase 3 TPM/TEE/HSM hardware roots arrive.
2. **Independent Preserved Gates:** Phase 2-A retains **`PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED`**; Phase 3 overall remains incomplete until TPM/TDX/SEV-SNP/NVIDIA CC attestation, HSM custody, and hardware anti-rollback/time are implemented and qualified.
