# OORT Phase 2-C: Offline SBOM & SLSA/in-toto Provenance Specification

- **Protocol Scope:** `nsep/v0.2` (`supply_chain/sbom.json` and `signatures/provenance.dsse.json`)
- **Architecture Decision:** [ADR 0005: Phase 2-C Software Supply-Chain Assurance Architecture](../ADR/0005-phase2c-supply-chain-assurance.md)
- **Primary Implementation:** [`crates/nsep-core/src/supply_chain.rs`](../../crates/nsep-core/src/supply_chain.rs), [`crates/nsep-core/src/capsule.rs`](../../crates/nsep-core/src/capsule.rs)

---

## 1. Design Philosophy & Air-Gap Honesty

Phase 2-C verifies **offline structural validity, publisher authenticity, completeness truthfulness, and cryptographic capsule binding**. It performs zero HTTP lookups, zero transparency-log queries, and makes zero unsupported compliance claims:

- **No External CVE Feeds:** Offline verification checks SBOM schema, component metadata, and hash binding; CVE matching and policy-as-code vulnerability thresholds remain in Phase 2-D / offline feed tooling.
- **No False Completeness Promotion:** Hashing payload files inside a folder yields only a file list, never transitive software dependency lineage. OORT surfaces this explicitly via `SbomCompleteness`.
- **No False Reproducibility Claims:** `OortProvenanceHonesty::reproducibility_verified` is strictly `false` unless backed by an external deterministic rebuild verifier.

---

## 2. Supported SBOM Schemas (`supply_chain/sbom.json`)

Both `pack_capsule_v2` and capsule verification/inspection validate `supply_chain/sbom.json` via bounded streaming reads (`MAX_SBOM_BYTES = 4 MiB`), JSON nesting depth bounds (`<= 32` levels), component count bounds (`MAX_SBOM_COMPONENTS = 4_096`), bounded text lengths, and canonical lowercase 64-hex SHA-256 verification.

### 2.1 CycloneDX JSON (`v1.5` & `v1.6`)
Validated fields include:
- `bomFormat == "CycloneDX"`, `specVersion` in `{"1.5", "1.6"}`, `version >= 1`.
- Optional `serialNumber` and `metadata` (`timestamp`, `tools`, `component`, `properties`).
- `components`: deduplicated optional `bom-ref` identifiers, bounded `type` and `name`, optional `version`/`purl`/`cpe`, and SHA-256 `hashes` verified as 64 lowercase hex characters.

### 2.2 SPDX JSON (`SPDX-2.3`)
Validated fields include:
- `spdxVersion == "SPDX-2.3"`, `dataLicense == "CC0-1.0"`, `SPDXID == "SPDXRef-DOCUMENT"`, non-empty `name`, non-empty URI `documentNamespace`.
- `creationInfo`: non-empty `created` timestamp and 1..=64 `creators`.
- `packages`: unique `SPDXRef-*` identifiers, non-empty `name`, bounded `versionInfo`/`downloadLocation`, and `SHA256` `checksums` verified as 64 lowercase hex characters.

---

## 3. SBOM Completeness Classification (`SbomCompleteness`)

Every `SbomReference` inside `CapsuleManifestV2` records one of three variants:

| Variant | Wire String | Meaning | Policy Gate Behavior |
|---|---|---|---|
| `VendorAttested` | `"vendor_attested"` | Publisher-supplied dependency/software SBOM | Satisfies `require_vendor_attested_sbom: true` |
| `LocalFileInventory` | `"local_file_inventory"` | Mechanically generated payload file inventory (`oort-local-file-inventory`) | Rejected when `require_vendor_attested_sbom: true`; **cannot be promoted** to `VendorAttested` |
| `PartialEvidence` | `"partial_evidence"` | Partial or unannotated inventory | Rejected when `require_vendor_attested_sbom: true` |

Anti-misrepresentation rules enforced in `validate_sbom_json_bytes_with_declared`:
- Any SBOM bearing tool/creator marker `"oort-local-file-inventory"` is locked to `LocalFileInventory` and fails with `SupplyChainError` if declared `VendorAttested`.
- CycloneDX documents with `metadata.properties` `"oort:sbom_completeness"` conflicting with the manifest declaration fail with `SupplyChainError`.
- Unannotated external SBOM files evaluated without a manifest declaration default conservatively to `PartialEvidence`.

---

## 4. in-toto Statement v1 & SLSA Provenance v1 Verification (`signatures/provenance.dsse.json`)

Provenance envelopes follow **DSSE v1 PAE**:
- Required `payloadType`: `"application/vnd.in-toto+json"` (`IN_TOTO_DSSE_PAYLOAD_TYPE`).
- Decoded JSON Statement rules:
  - `_type == "https://in-toto.io/Statement/v1"` (`IN_TOTO_STATEMENT_TYPE_V1`)
  - `predicateType == "https://slsa.dev/provenance/v1"` (`SLSA_PROVENANCE_PREDICATE_V1`)
  - Non-empty, name-unique `subject` entries carrying lowercase 64-hex `digest.sha256` digests.
  - `predicate.buildDefinition`: valid URI scheme `buildType`, `externalParameters` binding `vendorId`, `applicationId`, `applicationVersion`, `releaseSequence`, `sealingMode` (`"sealed"` / `"plaintext"`), optional `sbomSha256` & `sbomCompleteness`, and validated `resolvedDependencies`.
  - `predicate.runDetails`: valid URI scheme `builder.id`, non-empty `metadata.invocationId`, and `oortAssurance` with `offlineGenerated: true` and `reproducibilityVerified: false`.

### 4.1 Role Separation & Anti-Transplantation Rules
1. **Default Role Discipline:** Provenance verification accepts `TrustDomain::Vendor` keys with `KeyRole::VendorProvenance` matching `manifest.vendor_id` (`entity_id`). Keys carrying `KeyRole::VendorRelease` are **rejected** for provenance unless policy explicitly enables `allow_vendor_release_key_for_provenance: true` (`--allow-vendor-release-provenance`), which is surfaced directly in `OfflineVerificationReport`. Enterprise and NECTRRA keys are never permitted to sign vendor provenance.
2. **Release Binding:** Every field in `externalParameters` must match the verified `CapsuleManifestV2`. Substituting a signed provenance bundle from another version, sequence, vendor, application, or sealing mode fails closed.
3. **Complete Subject Binding (Digest Coverage):** `subject` must contain matching SHA-256 digests for `manifest.cbor`, `supply_chain/sbom.json` (when attached), **and every payload/sealed blob committed in the manifest** (`payload/sha256/<hex>` or `sealed/sha256/<hex>`), and any subject name matching a capsule artifact must match its actual SHA-256 digest.

---

## 5. Acyclic Packaging & Verification DAG

```text
  Payload / Sealed Ciphertext Blobs + supply_chain/sbom.json
                       │  (exact SHA-256 hashes committed in manifest)
                       ▼
                  manifest.cbor (signed -> signatures/vendor.dsse.json)
                       │  (manifest SHA-256 + sbom SHA-256 + blob SHA-256s in subjects)
                       ▼
           signatures/provenance.dsse.json (VendorProvenance signature)
                       │
                       ▼
          approvals/*.json (enclave-bound EnterpriseApproval v2)
```

Because no outer artifact digest is hashed back into an inner structure, verification validates bottom-up cleanly without hash circularity.
