# ADR 0007: Resolution of Roadmap Items `RR-009` and `RR-010`

- **Status:** Accepted
- **Date:** 2026-12-14
- **Scope:** Re-Import Approval Merging (`RR-009`), Canonical CBOR Engine Assessment (`cbor4ii` vs `serde_ipld_dagcbor`), and Multi-Target Offline Cargo Vendoring (`RR-010`)
- **References:** [`RESIDUAL_RISK_REGISTER.md`](../SECURITY_ASSURANCE/RESIDUAL_RISK_REGISTER.md), [`AUDIT_CLOSURE_MATRIX.md`](../SECURITY_ASSURANCE/AUDIT_CLOSURE_MATRIX.md)

---

## 1. Resolution of `RR-009`: Authenticated Re-Import Approval Merging

### Prior Behavior
In Phase 1 (`AUDIT-008`, `RR-009`), re-importing an external capsule directory whose `capsule_digest` already existed under `<enclave_dir>/capsules/<sha256>` hit `ErrorKind::AlreadyExists`, verified the existing imported directory, and returned early without copying or merging newly signed approvals attached in `<source_capsule>/approvals/`.

### Design & Security Requirements
Re-importing an already-imported capsule with fresh enclave-bound `EnterpriseApproval` v2 signatures must work cleanly without enabling replay, overwrite corruption, or cross-enclave substitution:
1. Run strictly under exclusive `L1` enclave lock (`acquire_enclave_lock(..., Exclusive)`).
2. Verify that `source_capsule_dir` and existing `dest_dir` both authenticate cleanly and match on **exact `capsule_digest` and `manifest_sha256`** (`sealing_mode`, manifest identity, and payloads already match content-addressed state).
3. Validate **every** approval artifact in `source_capsule_dir/approvals/*.json` **before mutating `dest_dir/approvals/`**:
   - Reject symlinks, non-regular files, hidden files, unsafe names, oversized approvals (`> max_enterprise_approval_bytes`), or total approval counts exceeding `max_approval_files_per_capsule`.
   - Require valid `EnterpriseApproval` (`v2`) DSSE signature verified against `TrustStore` (`TrustDomain::Enterprise`, `KeyRole::EnterpriseApproval`), exact binding to `verified.manifest`, `verified.manifest_sha256`, and initialized local `EnclaveInstanceIdentity` (exact `enterprise_id`, `enclave_id`, `identity_key_id`, `identity_public_key_sha256`, `identity_generation`).
   - Legacy `v1` unbound approvals or foreign-enclave / stale-generation approvals **never merge** and cause fail-closed rejection of invalid external approval sets!
4. Conflict and idempotency rules per `(approved_by_key_id, enclave_identity_key_id)` inside `dest_dir/approvals/`:
   - If the target approval filename does not exist in `dest_dir/approvals/`, persist atomically into a private same-directory temporary file and publish no-clobber (`write_atomic_noclobber_nofollow`) + `sync_dir_nofollow`.
   - If an identical file already exists in `dest_dir/approvals/` with byte-for-byte identical bytes, treat cleanly as idempotent (zero rewrite).
   - If a file already exists for the same `(approved_by_key_id, enclave_identity_key_id)` with **different** contents (conflicting note or distinct signature timestamp/nonce), **fail closed** during automatic re-import merge so existing valid state is never silently overwritten (`oort-cp approve` remains the explicit operator intentional-replacement path).
5. Re-verify the resulting `dest_dir` after merge and record explicit `merged_approvals_count` on `ImportedCapsuleSummary`.

### Preserved `RR-009` OS Platform Boundary
`RENAME_NOREPLACE` fallback (`ENOSYS`/`EINVAL`/`ENOTSUP`) and non-Unix `flock` / `O_NOFOLLOW` unavailability remain documented POSIX local-filesystem constraints (Phase 1 `COND-003`), enforced fail closed via `NsepError::LockError`.

---

## 2. Resolution of `RR-010` Part A: Direct `cbor4ii` vs `serde_ipld_dagcbor` Evaluation

### Empirical Inspection (`Cargo.lock` & Source Audit)
Roadmap item `RR-010` suggested evaluating direct migration from `serde_ipld_dagcbor 0.7.0` (`ipld-core 0.4.3`, `cbor4ii 1.2.5`) directly to `cbor4ii::serde` to remove `ipld-core`/`cid`/`multibase`/`base256emoji` and duplicate `syn 2.0.119`.

Direct source inspection of installed crates (`cbor4ii-1.2.5/src/serde/{ser.rs, de.rs}` vs `serde_ipld_dagcbor-0.7.0/src/{ser.rs, de.rs}`):
- `serde_ipld_dagcbor 0.7.0` implements **~55 KiB of explicit DAG-CBOR RFC 7049 / RFC 8949 canonical rules**:
  - Sorts serialized map keys by **CBOR-encoded byte length first, then bytewise** (`ser.rs:424-474`).
  - Rejects out-of-order and duplicate map keys on decode (`de.rs:723-811`, `DecodeError::UnorderedKey`).
  - Rejects non-minimal integers and non-minimal lengths (`check_minimal`, `de.rs:298-342, 497, 520, 806`).
  - Rejects indefinite-length containers (`is_indefinite`, `de.rs:331`) and non-finite `NaN`/`Infinity` floats (`ser.rs:137`, `de.rs:413-466`).
  - Rejects trailing garbage bytes cleanly.
- `cbor4ii::serde` (`1.2.5`) implements **only generic non-canonical CBOR** plus nesting-depth checks (`depth_overflow`). Zero canonical sorting, zero duplicate-key rejection, zero minimal-integer validation, and zero indefinite-length banning exist inside `cbor4ii::serde`.

### Decision
**Retain `serde_ipld_dagcbor 0.7.0`** (`less-strict-decoding` disabled) inside `crates/nsep-core/src/cbor.rs`:
- Replacing `serde_ipld_dagcbor` with `cbor4ii::serde` would silently weaken canonical CBOR verification or require re-writing and auditing custom sort/duplicate/minimality logic with risk to existing `nsep/v0.1` and `nsep/v0.2` signatures and hashes.
- Meanwhile `multiple-versions = "warn"` in `deny.toml` remains untouched, all existing canonical tests pass (`cbor.rs::tests`), and zero `cargo-audit` advisories affect `serde_ipld_dagcbor 0.7.0` or `cbor4ii 1.2.5`.

---

## 3. Resolution of `RR-010` Part B: Multi-Target Cargo Vendoring & Offline Build Readiness

### Root Cause Observed
Unfiltered `cargo metadata --locked --offline` historically failed (`exit 101`) on single-target caches missing Windows-only transitive packages (`anstyle-wincon v3.0.12`, `windows-link`, `windows-sys`, etc.), whereas all four targets declared in `deny.toml`:
- `aarch64-linux-android`
- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`
- `aarch64-apple-darwin`

already resolve completely offline with `--filter-platform <target> --locked --offline`.

### Implemented Offline Readiness Deliverable
- Provide a repeatable offline packaging helper script [`scripts/prepare-offline-vendor.sh`](../../scripts/prepare-offline-vendor.sh) and documentation in [`OFFLINE_DEPLOYMENT_AND_VERIFICATION.md`](../PHASE_2/OFFLINE_DEPLOYMENT_AND_VERIFICATION.md) showing how to:
  1. Generate a complete `Cargo.lock`-verified `vendor/` directory + `.cargo/config.toml` snippet via `cargo vendor --locked` for air-gapped build transfers without modifying `Cargo.lock` or adding arbitrary unnecessary targets.
  2. Verify `cargo check --workspace --locked --offline` cleanly on every target whose Rust target stdlib & linker toolchain is actually installed on the build host (explicitly reporting uninstalled cross-targets as **unbuilt/unverified locally** rather than claiming unexecuted cross-builds).
  3. Keep multi-megabyte third-party crate tarballs/source trees out of Git source control by default unless producing a release air-gap build tarball (`docs/SECURITY_ASSURANCE/` policy).
