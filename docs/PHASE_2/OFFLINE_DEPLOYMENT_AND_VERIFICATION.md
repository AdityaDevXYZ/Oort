# OORT Phase 2-B/2-C: Offline Verification, Approval & Enclave Deployment Lifecycle

- **Scope:** End-to-end air-gapped verification, policy gates, enclave import, activation, recovery, and CLI workflows for `nsep/v0.1` and `nsep/v0.2`
- **Primary Implementation:** [`crates/nsep-core/src/capsule.rs`](../../crates/nsep-core/src/capsule.rs), [`crates/nsep-core/src/control_plane.rs`](../../crates/nsep-core/src/control_plane.rs), [`crates/oort-pkg/src/main.rs`](../../crates/oort-pkg/src/main.rs), [`crates/oort-cp/src/main.rs`](../../crates/oort-cp/src/main.rs)

---

## 1. Strict Ordered Pipeline

1. **Pre-Authentication Layout & Canonicality (`validate_capsule_layout`, `CapsuleManifestDocument`):**
   Rejects symlinks, unexpected files/directories, traversal paths, oversized artifacts, non-canonical CBOR integers/key order, and co-existing `payload/` + `sealed/` directories before touching any private key.
2. **Vendor Signature Gate (`verify_dsse_envelope` with `KeyRole::VendorRelease`):**
   Verifies Ed25519 DSSE signature matching `manifest.vendor_id` against `TrustStore.keys` using key-value evaluation (never trusting `keyid` hints alone).
3. **Supply-Chain & Ciphertext Verification (`OfflineVerificationPolicy`):**
   - Validates `sealed/sha256/<ct_hex>` sizes & ciphertext SHA-256 digests (`SealingHeader` & `SealContext` recomputed SHA-256 check).
   - Validates `supply_chain/sbom.json` if present or required by `require_sbom` / `require_vendor_attested_sbom`.
   - Validates `signatures/provenance.dsse.json` if present or required by `require_provenance` (enforcing `KeyRole::VendorProvenance` unless `allow_vendor_release_key_for_provenance` is set).
4. **Recipient Unwrap Gate (Verify-Only Option / Deploy-Mandatory):**
   - During `oort-pkg verify` / `oort-cp verify`, `--recipient-key` verifies local DEK unwrap authorization in memory cleanly without saving plaintext (`RecipientAccessState::UnwrappedVerified`).
   - During `oort-cp import`, **no recipient private key is required or decrypted**: `copy_verified_capsule_internal` copies encrypted `sealed/sha256/<ct_hex>` blobs + metadata atomically into `<enclave_dir>/capsules/<sha256>` without advancing the release floor.
5. **Enclave Deployment & Update Commit Gate (`deploy_for_local_enclave_with_options*` / `update_for_local_enclave_with_options*`):**
   Enforces, inside continuous exclusive enclave locking (`TsLock(0) -> L1(1) -> L2(2) -> L3(3)`):
   - Enclave-bound `EnterpriseApproval` v2 matching persistent local `EnclaveInstanceIdentity` (`identity_public_key_sha256` & `identity_generation`).
   - `OfflineVerificationPolicy` checks (sealing, SBOM, provenance, provenance key role).
   - Monotonic release floor (`FileAntiRollbackStore`) & `ExecutionRequirements` (`v2`/`v3`) + challenge attestation validation + `HostCapabilityProbe` (for `--runtime oci`).
   - **Only after all above gates succeed:** unwraps `capsule_dek` via `RecipientKeyProvider` (`TrustStore.recipients` verified `Active` and enterprise-matched), then streams decrypted chunks into private `0o700` transient `staging/` (`SimulatedWorkloadRuntime`) or OCI container `rootfs/` (`OciRuntimeAdapter`).
6. **Execution, Metering, Crash Journal & Cleanup:**
   Executes workload, commits `"runs"` metering cleanly (at-least-once semantics on post-exit crash), atomically persists `PendingActivationTx` -> `ActiveDeploymentRecord` + release floor bump, and cleans all transient plaintext staging/rootfs directories.

---

## 2. Non-Collapsed Structured Report (`OfflineVerificationReport`)

`verify` outputs retain individual assurance statuses under `verification_report` rather than collapsing them to one boolean:
- `sealing`: `SealingVerificationState` (`PlaintextV1`, `PlaintextV2`, or `SealedVerified { cipher_suite, recipient_key_ids, sealed_payload_count }`)
- `recipient_access`: `RecipientAccessState` (`NotApplicable`, `NotAttempted`, `UnwrappedVerified { recipient_key_id, key_custody }`)
- `sbom`: `SbomVerificationState` (`Absent` or `Verified { format, spec_version, completeness, component_count, sbom_sha256 }`)
- `provenance`: `ProvenanceVerificationState` (`Absent` or `Verified { signer_key_id, signer_role, builder_id, build_type, invocation_id, subject_count, reproducibility_verified: false, offline_generated: true }`)
- `approvals`: `ApprovalVerificationState` (`NoneVerified` or `EnclaveBoundVerified { approval_count, legacy_unbound_count, approver_key_ids }`)

---

## 3. End-to-End Offline CLI Walkthrough

### Vendor Packaging (`oort-pkg`)
```bash
# 1. Generate vendor release + provenance keys (plus enterprise approval & recipient keys on enterprise side)
oort-pkg keygen --role release --key-id v-rel-1 --vendor-id acme --out ./v-rel.json --trust-store ./ts.json
oort-pkg keygen --role provenance --key-id v-prov-1 --vendor-id acme --out ./v-prov.json --trust-store ./ts.json
oort-cp keygen --role recipient --key-id ent-rcpt-1 --enterprise-id acme-ent --out ./ent-rcpt.json --trust-store ./ts.json

# 2. Pack NSEP v0.2 sealed capsule with VendorAttested SBOM + in-toto/SLSA Provenance
oort-pkg pack \
  --source ./src --out ./cap-v2 \
  --app-id model-svc --vendor-id acme --version 2.0.0 --sequence 1 \
  --entrypoint demo.sh \
  --v2 --seal --trust-store ./ts.json --recipient-enterprise acme-ent \
  --sbom ./cyclonedx-sbom.json --sbom-completeness vendor-attested \
  --provenance-key ./v-prov.json \
  --key ./v-rel.json

# Or generate an explicitly labeled local file inventory (NEVER vendor-attested):
oort-pkg pack ... --v2 --seal --local-file-inventory ...
```

### Air-Gapped Verification, Import, Approval & Deployment (`oort-cp`)
```bash
# Initialize enclave identity
oort-cp identity init --enclave-dir ./enclave --enterprise-id acme-ent --enclave-id edge-1 --public-out ./edge-1.pub.json

# Verify sealed + VendorAttested SBOM + provenance + recipient decryption access offline
oort-cp verify --capsule ./cap-v2 --trust-store ./ts.json \
  --require-sealed --require-sbom --require-vendor-attested-sbom --require-provenance \
  --recipient-key ./ent-rcpt.json

# Import ciphertext bundle atomically (does not decrypt or advance floor)
oort-cp import --capsule ./cap-v2 --enclave-dir ./enclave --trust-store ./ts.json \
  --require-sealed --require-sbom --require-provenance

# Enterprise approval bound to local enclave identity
oort-cp approve --capsule ./cap-v2 --enclave-dir ./enclave --trust-store ./ts.json --key ./ent-app.json

# Deploy (validates dual authority, floor, provenance, and unwraps DEK into transient 0o700 staging)
oort-cp deploy --capsule-digest sha256:<hex> --enclave-dir ./enclave --trust-store ./ts.json \
  --require-sealed --require-sbom --require-provenance --recipient-key ./ent-rcpt.json
```
