# Phase 3-A Offline TUF Repository & Secure Update Specification

- **Product:** OORT (`AdityaDevXYZ/Oort`)
- **Organization:** NECTRRA
- **Protocol:** NSEP (`nsep/v0.1` + `nsep/v0.2`) + **The Update Framework (TUF) Specification v1.0.37**
- **Decision Basis:** [`ADR 0008`](../ADR/0008-phase3a-offline-tuf-repository-architecture.md)
- **Status:** Phase 3-A Software Infrastructure (`SIMULATED - NOT FOR PRODUCTION` for software TUF keys, file-backed floors, and operator-supplied trusted epoch)

---

## 1. Repository & Transfer Layout

### 1.1 Vendor Transfer Directory (`oort-pkg repository`)
- `<repo_dir>/metadata/`:
  - `1.root.json`, `2.root.json`, ... (numbered root chain required for sequential TUF §5.3 verification)
  - With `consistent_snapshot: true` (default and recommended):
    - `<N>.targets.json`
    - `<N>.<delegated_role>.json`
    - `<N>.snapshot.json`
    - `timestamp.json` (unversioned entry-point role)
  - With `consistent_snapshot: false`: unprefixed `targets.json`, `<delegated_role>.json`, `snapshot.json`, `timestamp.json`.
- `<repo_dir>/targets/`:
  - With `consistent_snapshot: true`: `<dir>/<sha256>.<filename>` (e.g. `acme-ai/model-x/<sha256>.v1.oortcap`)
  - With `consistent_snapshot: false`: `<dir>/<filename>`
- `<repo_dir>/.oort-repo-author/` (authoring workspace state isolated from transfer bundle):
  - `author_state.json`, `blobs/` (`0o700`), `.publish_tx.json`.

### 1.2 Enclave Persistent State (`oort-cp repository`)
- `<enclave_dir>/tuf/repos/<repo_id>/`:
  - `bootstrap_root.json` (immutable initial operator-trusted Root artifact)
  - `root.json` and `<N>.root.json` (verified sequential roots)
  - `timestamp.json`, `snapshot.json`, `targets.json`, `delegations/<role>.json`
  - `repo_state.json` (persisted version floors `root_version`, `timestamp_version`, `timestamp_snapshot_version`, `snapshot_version`, `targets_version`, `snapshot_role_versions`, `last_trusted_epoch_s`, `bootstrap_root_sha256`, `fast_forward_recovery_count`)
  - `.pending_tuf_tx.json`, `.wal_backup/`, `.wal_stage/` (two-phase crash-recovery journal)
- Locks (`TsLock(0) -> L1 Enclave(1) -> L2 TufRepo(2) [non-nestable with Capsule/Metering] -> L3 AntiRollback(3)`):
  - Level-2 advisory file lock at `<enclave_dir>/.locks/tuf-<sha256(repo_id)>.lock`.

---

## 2. Cryptographic Profile & Canonicalization

- **Canonical Preimage:** OLPC Canonical JSON (`olpc-cjson 0.1.4`) matching TUF §4 metadata hashing and signature generation.
- **No-Duplicate JSON Decoding:** Custom `serde` deserializer rejects duplicate object keys in JSON metadata (`signatures`, `signed`, `keys`, `roles`, `meta`, `targets`).
- **Algorithms Supported & Enforced:**
  - `Ed25519` (`keytype: "ed25519"`, `scheme: "ed25519"`, strict cofactor verification via `ed25519-dalek` v3.0.0; weak small-order points rejected).
  - `ECDSA P-256` (`keytype: "ecdsa"` or `"ecdsa-sha2-nistp256"`, `scheme: "ecdsa-sha2-nistp256"`, ASN.1 DER signatures, SPKI PEM or uncompressed SEC1 hex public keys via `p256` v0.14.0).
  - Unimplemented legacy schemes (e.g. `"rsa"`) pass structural `keyid` SHA-256 checks and fail closed with **`NsepError::TufUnsupported`** (`RepositoryOutcomeKind::Unsupported`), never silently succeeding.
- **TUF vs NSEP Key Separation:** TUF keys (`oort-tuf-key/v1`, `oort-tuf-public-key/v1`) never verify NSEP DSSE capsules/approvals/policies; NSEP `TrustStore` keys cannot impersonate TUF roles. Vendor authoring rejects key sharing across `root`, `targets`, `snapshot`, and `timestamp`.

---

## 3. Offline Multi-Party Signing Ceremony Workflow

1. **Keyholder generation (`0o600` private, never printed):**
   - `oort-pkg repository keygen --entity-id acme-ai --role root --out root1.priv.json --public-out root1.pub.json`
2. **Initialize repo (`root` + `targets` + `snapshot` + `timestamp` thresholds):**
   - `oort-pkg repository init <repo_dir> --repo-id ... --vendor-id ... --expires ... --root-key ... --targets-threshold 2 ...`
3. **Prepare unsigned role JSON (or new Root rotation):**
   - `oort-pkg repository metadata prepare <repo_dir> --role targets --out targets.prep.json`
   - For Root rotation: `oort-pkg repository metadata prepare <repo_dir> --role root --bump-version --root-key new.pub.json --out root2.prep.json`
4. **Create inspectable canonical signing request (`oort-tuf-sign-request/v1`):**
   - `oort-pkg repository metadata sign-request --role-file targets.prep.json --repo-dir <repo_dir> --out targets.req.json`
   - For Root rotation: pass `--prior-root 1.root.json` so both old & new root key IDs are listed.
5. **Distributed keyholders sign independently on offline machines (`oort-tuf-sig-fragment/v1`):**
   - `oort-pkg repository metadata sign --request targets.req.json --key holder1.priv.json --out targets.f1.json`
6. **Combine & verify thresholds offline (`TUF §4.2.1` distinct keyids):**
   - `oort-pkg repository metadata collect-signatures --role-file targets.prep.json --repo-dir <repo_dir> --sig-fragment targets.f1.json --sig-fragment targets.f2.json --out targets.signed.json`
   - For Root rotation: pass `--prior-root 1.root.json` (`collect_tuf_rotated_root_signatures` enforces BOTH prior root threshold AND new root threshold).
7. **Publish verified metadata & consistent targets atomically:**
   - `oort-pkg repository publish <repo_dir> --targets-signed targets.signed.json --root-key ...`

---

## 4. Enterprise Verification, Bootstrap, Trusted Time & TUF -> NSEP Lifecycle

1. **Out-of-Band Trust Bootstrap:**
   - `oort-cp repository trust --enclave-dir ... --repo-id ... --root <1.root.json> [--expected-root-sha256 <hex>]`
   - Refuses re-bootstrapping an existing `repo_id` (rotations happen ONLY via authenticated `repository update`).
2. **Explicit Trusted Time & Fail-Closed Outcomes:**
   - All verification (`verify`, `update`, `list-targets`, `export-target`, `import`) requires explicit `--trusted-epoch-s <u64>` captured once at update start (§5.1).
   - Omitting `--trusted-epoch-s`, regression below persisted `last_trusted_epoch_s` (clock freeze/rollback protection), or out-of-range epochs return **`TufTimeIndeterminate`** (`outcome: "indeterminate"`, exit code `2`). Never falls back to `SystemTime::now()` or unsafe expiration bypass.
   - Distinct outcome taxonomy: `verified`, `invalid`, `unavailable`, `unsupported`, `expired`, `indeterminate`.
3. **Complete §5 Verification Order & WAL Commit:**
   - Sequential Root chain `N -> N+1` verifying old AND new thresholds; §5.3.11 purges cached `timestamp`/`snapshot`/`targets` upon Timestamp/Snapshot key rotation; Timestamp rollback + §5.4.3.2 `snapshot.version` check; Snapshot hash/length + §5.5.3 rollback checks across `targets.json` + delegated roles; Targets rollback + prioritized DFS delegation verification (`paths`, `path_hash_prefixes`, `terminating`, cycle bounds); Two-phase WAL commit (`.wal_backup` + `.wal_stage` + `.pending_tuf_tx.json`: `Prepared` rolls back, `MetadataCommitted` rolls forward).
4. **TUF -> NSEP Pipeline Handoff (`oort-cp repository import`):**
   - TUF update + consistent target hash/size verification (`L1 Shared -> L2 TufRepo`) -> drops TUF lock cleanly -> streams & unpacks `oort-capsule-bundle/v1` into `0o700` staging -> validates optional authenticated `custom.oort_capsule` metadata against verified NSEP capsule -> invokes `import_capsule_to_local_enclave_with_options_at_trust_store_path` (`TsLock -> L1 Exclusive -> L3`, enforcing NSEP v0.1/v0.2 signatures, SBOM/Provenance, Phase 2-D Rego policy, and Assurance generation).
   - **Invariant Preserved:** `oort-cp repository import` NEVER unwraps DEKs, NEVER executes OCI/workloads, and STILL requires enclave-bound `EnterpriseApproval` v2 (`oort-cp approve`) before `oort-cp deploy`.

---

## 5. Honest Phase 3-A Limitations (`SIMULATED - NOT FOR PRODUCTION`)

- Local private TUF signing keys are software files protected with POSIX `0o600` (vulnerable to host admin / VM cloning until Phase 3 HSM/PKCS#11).
- Enclave `repo_state.json` version floors rely on filesystem persistence + POSIX advisory `flock` (vulnerable to disk snapshot rollback until TPM NV / HSM monotonic counters).
- Operator `--trusted-epoch-s` is operationally attested (`OperatorSuppliedNotHardwareBacked`) rather than hardware-signed until hardware trusted clocks land.
- Tier 3 real Linux OCI behavioral qualification (`P2A-M5`) remains a separate blocked gate unaffected by Phase 3-A.
