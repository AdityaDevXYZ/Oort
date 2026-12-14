//! Phase 2-C Offline Software Supply-Chain Assurance (`SBOM` & `in-toto v1 / SLSA Provenance v1`).
//!
//! Validates strictly bounded CycloneDX v1.5/v1.6 JSON and SPDX v2.3 JSON SBOM documents and
//! DSSE-signed in-toto Statement v1 / SLSA Provenance v1 attestations without external network
//! calls or unvetted parser dependencies (ADR 0005).
//!
//! Honest assurance invariants:
//! - Mechanical local file inventory generation MUST be labeled [`SbomCompleteness::LocalFileInventory`]
//!   and is rejected if misrepresented as [`SbomCompleteness::VendorAttested`].
//! - Reproducible build status (`reproducibility_verified`) MUST NOT be claimed (`false`) unless an
//!   independent rebuild verification oracle actually verified bit-for-bit output equivalence.
//! - Offline verification does NOT perform live CVE feed lookups or remote Rekor log checks.

use std::collections::{BTreeMap, BTreeSet};

use dsse::Envelope;
use serde::{Deserialize, Serialize};

use crate::error::{NsepError, Result};
use crate::fs_safe::{read_bounded_regular_file_nofollow, BoundedReadKind};
use crate::limits::ResourceLimits;
use crate::manifest::{validate_non_empty_identifier, validate_sha256_hex};
use crate::providers::KeyCustodyProvider;
use crate::signing::{sign_bytes_dsse, verify_dsse_envelope, VerifiedDsseArtifact};
use crate::trust::{KeyRole, TrustDomain, TrustStore};

/// DSSE `payloadType` required for in-toto Statement v1 envelopes.
pub const IN_TOTO_DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Exact `_type` URI required by in-toto Statement v1.0.
pub const IN_TOTO_STATEMENT_TYPE_V1: &str = "https://in-toto.io/Statement/v1";

/// Exact `predicateType` URI required by SLSA Provenance v1.0.
pub const SLSA_PROVENANCE_PREDICATE_V1: &str = "https://slsa.dev/provenance/v1";

/// CycloneDX JSON `bomFormat` marker.
pub const CYCLONEDX_BOM_FORMAT: &str = "CycloneDX";

/// Supported CycloneDX JSON specification versions.
pub const CYCLONEDX_SPEC_VERSIONS: [&str; 2] = ["1.5", "1.6"];

/// Supported SPDX JSON version (`SPDX-2.3`).
pub const SPDX_VERSION_2_3: &str = "SPDX-2.3";

/// Mandatory SPDX 2.3 `dataLicense`.
pub const SPDX_DATA_LICENSE: &str = "CC0-1.0";

/// Mandatory SPDX 2.3 document element identifier.
pub const SPDX_DOCUMENT_ID: &str = "SPDXRef-DOCUMENT";

/// Tool marker stamped onto mechanically generated local file inventories so tooling never
/// misclassifies them as vendor-attested transitive dependency SBOMs.
pub const LOCAL_FILE_INVENTORY_TOOL_NAME: &str = "oort-local-file-inventory";

const MAX_JSON_NESTING_DEPTH: usize = 32;

/// Supported capsule SBOM document formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SbomFormat {
    /// OWASP CycloneDX v1.5 / v1.6 JSON (`supply_chain/sbom.json`).
    CycloneDxJson,
    /// ISO/IEC 5962 SPDX v2.3 JSON (`supply_chain/sbom.json`).
    SpdxJson,
}

impl SbomFormat {
    /// Returns the short canonical label committed inside [`crate::sealing::SealSupplyChainBinding`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CycloneDxJson => "cyclonedx",
            Self::SpdxJson => "spdx",
        }
    }
}

/// Explicit honesty classification for what an attached SBOM actually represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SbomCompleteness {
    /// Publisher-provided dependency + component SBOM attesting upstream software composition.
    VendorAttested,
    /// Mechanically generated inventory of packaged files (names, byte lengths, SHA-256 digests)
    /// only. Contains no transitive dependency lineage and MUST NOT be promoted to `VendorAttested`.
    LocalFileInventory,
    /// Explicitly partial software inventory evidence.
    PartialEvidence,
}

impl SbomCompleteness {
    /// Returns canonical snake_case identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VendorAttested => "vendor_attested",
            Self::LocalFileInventory => "local_file_inventory",
            Self::PartialEvidence => "partial_evidence",
        }
    }

    /// Returns `true` only when the SBOM is explicitly marked as vendor-attested.
    pub fn is_vendor_attested(self) -> bool {
        matches!(self, Self::VendorAttested)
    }
}

/// Canonical SBOM reference committed inside signed `nsep/v0.2` manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomReference {
    /// Format (`cyclonedx_json` or `spdx_json`).
    pub format: SbomFormat,
    /// Specification version (`"1.5"`, `"1.6"`, or `"SPDX-2.3"`).
    pub spec_version: String,
    /// Honest completeness classification (`VendorAttested`, `LocalFileInventory`, or `PartialEvidence`).
    pub completeness: SbomCompleteness,
    /// Lowercase SHA-256 hex digest of exact `supply_chain/sbom.json` bytes.
    pub sbom_sha256: String,
    /// Exact byte size of `supply_chain/sbom.json`.
    pub sbom_size: u64,
}

impl SbomReference {
    /// Validates format, version string, digest format, and bounded size.
    pub fn validate(&self, limits: &ResourceLimits) -> Result<()> {
        match self.format {
            SbomFormat::CycloneDxJson => {
                if !CYCLONEDX_SPEC_VERSIONS.contains(&self.spec_version.as_str()) {
                    return Err(NsepError::SupplyChainError(format!(
                        "unsupported CycloneDX specVersion `{}` (supported: 1.5, 1.6)",
                        self.spec_version
                    )));
                }
            }
            SbomFormat::SpdxJson => {
                if self.spec_version != SPDX_VERSION_2_3 {
                    return Err(NsepError::SupplyChainError(format!(
                        "unsupported SPDX spdxVersion `{}` (expected `{SPDX_VERSION_2_3}`)",
                        self.spec_version
                    )));
                }
            }
        }
        validate_sha256_hex(&self.sbom_sha256)?;
        if self.sbom_size == 0 || self.sbom_size > limits.max_sbom_bytes as u64 {
            return Err(NsepError::SupplyChainError(format!(
                "SBOM size {} out of valid range 1..={}",
                self.sbom_size, limits.max_sbom_bytes
            )));
        }
        Ok(())
    }
}

/// Supply-chain evidence reference embedded inside `nsep/v0.2` capsule manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyChainMetadata {
    /// Optional attached `supply_chain/sbom.json` reference.
    pub sbom: Option<SbomReference>,
    /// Indicates whether `signatures/provenance.dsse.json` was issued with this capsule.
    pub provenance_attached: bool,
}

impl SupplyChainMetadata {
    /// Validates manifest-declared SBOM binding consistency.
    pub fn validate(&self, limits: &ResourceLimits) -> Result<()> {
        if let Some(sbom) = &self.sbom {
            sbom.validate(limits)?;
        }
        Ok(())
    }
}

/// Result summary returned after bounded parsing and strict validation of `supply_chain/sbom.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedSbom {
    /// Detected SBOM format (`cyclonedx_json` or `spdx_json`).
    pub format: SbomFormat,
    /// Validated specification version string.
    pub spec_version: String,
    /// Completeness classification matching manifest declaration / document markers.
    pub completeness: SbomCompleteness,
    /// Lowercase SHA-256 hex digest of raw `supply_chain/sbom.json` bytes.
    pub sbom_sha256: String,
    /// Number of validated components/packages in the document.
    pub component_count: usize,
    /// Primary top-level component or document name.
    pub root_name: String,
}

/// Canonical component/package summary extracted from a validated CycloneDX or SPDX SBOM for
/// offline vulnerability intelligence matching (never constructed prior to schema validation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponentDescriptor {
    /// Component kind (`"library"`, `"application"`, `"spdx-package"`, etc.).
    pub component_type: String,
    /// Declared component or package name.
    pub name: String,
    /// Optional declared component version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional Package URL (`pkg:...`) used for ecosystem-aware vulnerability matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Optional SHA-256 hex digest recorded in SBOM hashes/checksums.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Payload descriptor passed when building an honest [`SbomCompleteness::LocalFileInventory`] SBOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInventoryItem {
    /// Canonical relative payload path inside the capsule.
    pub logical_path: String,
    /// Exact plaintext file length in bytes.
    pub size: u64,
    /// Lowercase SHA-256 hex digest of plaintext bytes.
    pub sha256: String,
}

/// Generates a CycloneDX v1.6 JSON document explicitly tagged with tool
/// [`LOCAL_FILE_INVENTORY_TOOL_NAME`] and completeness `"local_file_inventory"`.
///
/// NOTE: This produces a file-level hash inventory only, never a vendor-attested software
/// lineage or dependency graph.
pub fn generate_local_file_inventory_sbom(
    vendor_id: &str,
    application_id: &str,
    application_version: &str,
    items: &[LocalInventoryItem],
) -> Result<(Vec<u8>, SbomReference)> {
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    validate_non_empty_identifier("application_version", application_version)?;

    let mut components = Vec::with_capacity(items.len());
    for item in items {
        validate_sha256_hex(&item.sha256)?;
        components.push(serde_json::json!({
            "type": "file",
            "bom-ref": format!("file:{}", item.logical_path),
            "name": item.logical_path,
            "version": application_version,
            "hashes": [
                {
                    "alg": "SHA-256",
                    "content": item.sha256,
                }
            ],
            "properties": [
                {
                    "name": "oort:size_bytes",
                    "value": item.size.to_string(),
                }
            ]
        }));
    }

    let doc = serde_json::json!({
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": LOCAL_FILE_INVENTORY_TOOL_NAME,
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": application_id,
                "version": application_version,
                "supplier": {
                    "name": vendor_id
                }
            },
            "properties": [
                {
                    "name": "oort:sbom_completeness",
                    "value": SbomCompleteness::LocalFileInventory.as_str(),
                }
            ]
        },
        "components": components,
    });

    let bytes = serde_json::to_vec_pretty(&doc)?;
    let sbom_sha256 = crate::cbor::sha256_hex(&bytes);
    let sbom_size = bytes.len() as u64;
    let reference = SbomReference {
        format: SbomFormat::CycloneDxJson,
        spec_version: "1.6".to_string(),
        completeness: SbomCompleteness::LocalFileInventory,
        sbom_sha256,
        sbom_size,
    };
    Ok((bytes, reference))
}

/// Safely reads an external SBOM JSON file from disk using bounded I/O without following
/// symlinks (`limits.max_sbom_bytes`).
pub fn read_sbom_file_bounded(path: &std::path::Path, limits: &ResourceLimits) -> Result<Vec<u8>> {
    limits.validate()?;
    read_bounded_regular_file_nofollow(path, limits.max_sbom_bytes, BoundedReadKind::SbomJson)
}

/// Parses and validates raw JSON SBOM bytes against strict CycloneDX v1.5/v1.6 or SPDX v2.3
/// rules, bounded sizes, nesting limits, and explicit completeness consistency.
pub fn validate_sbom_json_bytes(
    bytes: &[u8],
    expected_ref: Option<&SbomReference>,
    limits: &ResourceLimits,
) -> Result<ValidatedSbom> {
    validate_sbom_json_bytes_with_declared(bytes, expected_ref, None, limits)
}

/// Variant of [`validate_sbom_json_bytes`] allowing packaging callers to assert an intended
/// [`SbomCompleteness`] classification before constructing the manifest [`SbomReference`], while
/// still rejecting `oort-local-file-inventory` promotion or contradictory SBOM property markers.
pub fn validate_sbom_json_bytes_with_declared(
    bytes: &[u8],
    expected_ref: Option<&SbomReference>,
    declared_completeness: Option<SbomCompleteness>,
    limits: &ResourceLimits,
) -> Result<ValidatedSbom> {
    limits.validate()?;
    if bytes.is_empty() || bytes.len() > limits.max_sbom_bytes {
        return Err(NsepError::SupplyChainError(format!(
            "SBOM document size {} out of valid bounds 1..={}",
            bytes.len(),
            limits.max_sbom_bytes
        )));
    }
    check_json_nesting_depth(bytes, MAX_JSON_NESTING_DEPTH)?;

    let actual_sha256 = crate::cbor::sha256_hex(bytes);
    if let Some(expected) = expected_ref {
        expected.validate(limits)?;
        if actual_sha256 != expected.sbom_sha256 || bytes.len() as u64 != expected.sbom_size {
            return Err(NsepError::SupplyChainError(format!(
                "SBOM digest/size mismatch: manifest commits `({}, {})`, actual `({}, {})`",
                expected.sbom_size,
                expected.sbom_sha256,
                bytes.len(),
                actual_sha256
            )));
        }
        if let Some(decl) = declared_completeness {
            if decl != expected.completeness {
                return Err(NsepError::SupplyChainError(format!(
                    "declared SBOM completeness `{}` mismatches expected reference `{}`",
                    decl.as_str(),
                    expected.completeness.as_str()
                )));
            }
        }
    }

    let eff_declared = expected_ref
        .map(|r| r.completeness)
        .or(declared_completeness);

    let raw_val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| NsepError::SupplyChainError(format!("malformed SBOM JSON document: {e}")))?;
    let obj = raw_val.as_object().ok_or_else(|| {
        NsepError::SupplyChainError("SBOM JSON root must be an object".to_string())
    })?;

    let validated = if obj.get("bomFormat").and_then(|v| v.as_str()) == Some(CYCLONEDX_BOM_FORMAT) {
        validate_cyclonedx_doc(bytes, &actual_sha256, eff_declared, limits)?
    } else if obj.get("spdxVersion").is_some() {
        validate_spdx_doc(bytes, &actual_sha256, eff_declared, limits)?
    } else {
        return Err(NsepError::SupplyChainError(
            "unrecognized SBOM JSON format (expected CycloneDX 1.5/1.6 or SPDX 2.3)".to_string(),
        ));
    };

    if let Some(expected) = expected_ref {
        if validated.format != expected.format
            || validated.spec_version != expected.spec_version
            || validated.completeness != expected.completeness
        {
            return Err(NsepError::SupplyChainError(format!(
                "SBOM metadata {:?}/`{}`/{:?} mismatches manifest expectation {:?}/`{}`/{:?}",
                validated.format,
                validated.spec_version,
                validated.completeness,
                expected.format,
                expected.spec_version,
                expected.completeness
            )));
        }
    }

    Ok(validated)
}

/// Validates bounded SBOM JSON bytes against `expected_ref` and extracts validated component
/// descriptors (`name`, `version`, `purl`, `sha256`) for downstream offline vulnerability checks.
pub fn extract_sbom_components(
    bytes: &[u8],
    expected_ref: Option<&SbomReference>,
    limits: &ResourceLimits,
) -> Result<(ValidatedSbom, Vec<SbomComponentDescriptor>)> {
    let validated = validate_sbom_json_bytes_with_declared(bytes, expected_ref, None, limits)?;
    let mut components_out = Vec::new();
    match validated.format {
        SbomFormat::CycloneDxJson => {
            let doc: CycloneDxDoc = serde_json::from_slice(bytes)?;
            for c in doc.components.unwrap_or_default() {
                let sha = c.hashes.as_ref().and_then(|hs| {
                    hs.iter()
                        .find(|h| h.alg == "SHA-256")
                        .map(|h| h.content.clone())
                });
                components_out.push(SbomComponentDescriptor {
                    component_type: c.component_type,
                    name: c.name,
                    version: c.version,
                    purl: c.purl,
                    sha256: sha,
                });
            }
        }
        SbomFormat::SpdxJson => {
            let doc: SpdxDoc = serde_json::from_slice(bytes)?;
            for pkg in doc.packages {
                let purl = pkg.external_refs.as_ref().and_then(|refs| {
                    refs.iter()
                        .find(|r| r.reference_type == "purl")
                        .map(|r| r.reference_locator.clone())
                });
                let sha = pkg.checksums.as_ref().and_then(|cs| {
                    cs.iter()
                        .find(|c| c.algorithm == "SHA256")
                        .map(|c| c.checksum_value.clone())
                });
                components_out.push(SbomComponentDescriptor {
                    component_type: "spdx-package".to_string(),
                    name: pkg.name,
                    version: pkg.version_info,
                    purl,
                    sha256: sha,
                });
            }
        }
    }
    Ok((validated, components_out))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxDoc {
    bom_format: String,
    spec_version: String,
    version: u64,
    #[serde(default)]
    serial_number: Option<String>,
    metadata: Option<CycloneDxMetadata>,
    components: Option<Vec<CycloneDxComponent>>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxMetadata {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    tools: Option<serde_json::Value>,
    #[serde(default)]
    component: Option<CycloneDxComponent>,
    #[serde(default)]
    properties: Option<Vec<CycloneDxProperty>>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxProperty {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct CycloneDxComponent {
    #[serde(rename = "type")]
    component_type: String,
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    bom_ref: Option<String>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    cpe: Option<String>,
    #[serde(default)]
    hashes: Option<Vec<CycloneDxHash>>,
}

#[derive(Debug, Deserialize)]
struct CycloneDxHash {
    alg: String,
    content: String,
}

const CYCLONEDX_COMPONENT_TYPES: [&str; 12] = [
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
];

fn validate_cyclonedx_doc(
    bytes: &[u8],
    actual_sha256: &str,
    declared_completeness: Option<SbomCompleteness>,
    limits: &ResourceLimits,
) -> Result<ValidatedSbom> {
    let doc: CycloneDxDoc = serde_json::from_slice(bytes)
        .map_err(|e| NsepError::SupplyChainError(format!("invalid CycloneDX JSON schema: {e}")))?;
    if doc.bom_format != CYCLONEDX_BOM_FORMAT {
        return Err(NsepError::SupplyChainError(format!(
            "unexpected CycloneDX bomFormat `{}`",
            doc.bom_format
        )));
    }
    if !CYCLONEDX_SPEC_VERSIONS.contains(&doc.spec_version.as_str()) {
        return Err(NsepError::SupplyChainError(format!(
            "unsupported CycloneDX specVersion `{}` (supported: 1.5, 1.6)",
            doc.spec_version
        )));
    }
    if doc.version == 0 {
        return Err(NsepError::SupplyChainError(
            "CycloneDX version must be >= 1".to_string(),
        ));
    }
    if let Some(serial) = &doc.serial_number {
        validate_bounded_text("serialNumber", serial, 128)?;
        if !serial.starts_with("urn:uuid:") {
            return Err(NsepError::SupplyChainError(format!(
                "invalid CycloneDX serialNumber `{serial}`"
            )));
        }
    }

    let meta = doc.metadata.as_ref().ok_or_else(|| {
        NsepError::SupplyChainError("CycloneDX SBOM must contain `metadata`".to_string())
    })?;
    if let Some(ts) = &meta.timestamp {
        validate_bounded_text("metadata.timestamp", ts, 64)?;
    }
    let root_name = match &meta.component {
        Some(c) => {
            validate_cyclonedx_component(c, "metadata.component")?;
            c.name.clone()
        }
        None => "unnamed-cyclonedx-bom".to_string(),
    };

    let mut is_local_inventory_marker = false;
    if let Some(tools) = &meta.tools {
        if tools_contain_marker(tools, LOCAL_FILE_INVENTORY_TOOL_NAME) {
            is_local_inventory_marker = true;
        }
    }
    let mut prop_completeness: Option<SbomCompleteness> = None;
    if let Some(props) = &meta.properties {
        if props.len() > 256 {
            return Err(NsepError::SupplyChainError(
                "CycloneDX metadata.properties exceeds limit (256)".to_string(),
            ));
        }
        for prop in props {
            validate_bounded_text("metadata.properties[].name", &prop.name, 128)?;
            validate_bounded_text("metadata.properties[].value", &prop.value, 512)?;
            if prop.name == "oort:sbom_completeness" {
                prop_completeness = Some(parse_completeness_str(&prop.value)?);
            }
        }
    }

    let completeness = resolve_honest_completeness(
        is_local_inventory_marker,
        prop_completeness,
        declared_completeness,
    )?;

    let components = doc.components.as_deref().unwrap_or(&[]);
    if components.len() > limits.max_sbom_components {
        return Err(NsepError::SupplyChainError(format!(
            "CycloneDX component count {} exceeds limit ({})",
            components.len(),
            limits.max_sbom_components
        )));
    }
    let mut seen_refs = BTreeSet::new();
    for (idx, comp) in components.iter().enumerate() {
        validate_cyclonedx_component(comp, &format!("components[{idx}]"))?;
        if let Some(bom_ref) = &comp.bom_ref {
            validate_bounded_text("bom-ref", bom_ref, 512)?;
            if !seen_refs.insert(bom_ref.as_str()) {
                return Err(NsepError::SupplyChainError(format!(
                    "duplicate CycloneDX bom-ref `{bom_ref}`"
                )));
            }
        }
    }

    Ok(ValidatedSbom {
        format: SbomFormat::CycloneDxJson,
        spec_version: doc.spec_version,
        completeness,
        sbom_sha256: actual_sha256.to_string(),
        component_count: components.len(),
        root_name,
    })
}

fn validate_cyclonedx_component(comp: &CycloneDxComponent, label: &str) -> Result<()> {
    if !CYCLONEDX_COMPONENT_TYPES.contains(&comp.component_type.as_str()) {
        return Err(NsepError::SupplyChainError(format!(
            "{label}.type `{}` is not a valid CycloneDX component type",
            comp.component_type
        )));
    }
    validate_bounded_text(&format!("{label}.name"), &comp.name, 512)?;
    if let Some(v) = &comp.version {
        validate_bounded_text(&format!("{label}.version"), v, 128)?;
    }
    if let Some(purl) = &comp.purl {
        validate_bounded_uri(&format!("{label}.purl"), purl, 512, &["pkg:"])?;
    }
    if let Some(cpe) = &comp.cpe {
        validate_bounded_uri(&format!("{label}.cpe"), cpe, 512, &["cpe:2.3:", "cpe:/"])?;
    }
    if let Some(hashes) = &comp.hashes {
        if hashes.len() > 16 {
            return Err(NsepError::SupplyChainError(format!(
                "{label}.hashes exceeds maximum (16)"
            )));
        }
        for h in hashes {
            validate_bounded_text("hash.alg", &h.alg, 32)?;
            validate_bounded_text("hash.content", &h.content, 256)?;
            if h.alg == "SHA-256" {
                validate_sha256_hex(&h.content).map_err(|_| {
                    NsepError::SupplyChainError(format!(
                        "{label}.hashes contains invalid SHA-256 hex digest `{}`",
                        h.content
                    ))
                })?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxDoc {
    spdx_version: String,
    data_license: String,
    #[serde(rename = "SPDXID")]
    spdx_id: String,
    name: String,
    document_namespace: String,
    creation_info: SpdxCreationInfo,
    #[serde(default)]
    packages: Vec<SpdxPackage>,
}

#[derive(Debug, Deserialize)]
struct SpdxCreationInfo {
    created: String,
    creators: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxPackage {
    name: String,
    #[serde(rename = "SPDXID")]
    spdx_id: String,
    #[serde(default)]
    version_info: Option<String>,
    download_location: String,
    #[serde(default)]
    checksums: Option<Vec<SpdxChecksum>>,
    #[serde(default)]
    external_refs: Option<Vec<SpdxExternalRef>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxExternalRef {
    reference_category: String,
    reference_type: String,
    reference_locator: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpdxChecksum {
    algorithm: String,
    checksum_value: String,
}

fn validate_spdx_doc(
    bytes: &[u8],
    actual_sha256: &str,
    declared_completeness: Option<SbomCompleteness>,
    limits: &ResourceLimits,
) -> Result<ValidatedSbom> {
    let doc: SpdxDoc = serde_json::from_slice(bytes)
        .map_err(|e| NsepError::SupplyChainError(format!("invalid SPDX 2.3 JSON schema: {e}")))?;
    if doc.spdx_version != SPDX_VERSION_2_3 {
        return Err(NsepError::SupplyChainError(format!(
            "unsupported spdxVersion `{}` (expected `{SPDX_VERSION_2_3}`)",
            doc.spdx_version
        )));
    }
    if doc.data_license != SPDX_DATA_LICENSE {
        return Err(NsepError::SupplyChainError(format!(
            "invalid SPDX dataLicense `{}` (expected `{SPDX_DATA_LICENSE}`)",
            doc.data_license
        )));
    }
    if doc.spdx_id != SPDX_DOCUMENT_ID {
        return Err(NsepError::SupplyChainError(format!(
            "invalid SPDX document SPDXID `{}` (expected `{SPDX_DOCUMENT_ID}`)",
            doc.spdx_id
        )));
    }
    validate_bounded_text("SPDX name", &doc.name, 256)?;
    validate_bounded_uri(
        "SPDX documentNamespace",
        &doc.document_namespace,
        512,
        &["https://", "http://", "urn:"],
    )?;
    validate_bounded_text("SPDX creationInfo.created", &doc.creation_info.created, 64)?;
    if doc.creation_info.creators.is_empty() || doc.creation_info.creators.len() > 64 {
        return Err(NsepError::SupplyChainError(
            "SPDX creationInfo.creators must contain 1..=64 entries".to_string(),
        ));
    }

    let mut is_local_inventory_marker = false;
    for creator in &doc.creation_info.creators {
        validate_bounded_text("SPDX creator", creator, 256)?;
        if creator.contains(LOCAL_FILE_INVENTORY_TOOL_NAME) {
            is_local_inventory_marker = true;
        }
    }

    if doc.packages.len() > limits.max_sbom_components {
        return Err(NsepError::SupplyChainError(format!(
            "SPDX packages count {} exceeds limit ({})",
            doc.packages.len(),
            limits.max_sbom_components
        )));
    }

    let mut seen_ids = BTreeSet::new();
    for (idx, pkg) in doc.packages.iter().enumerate() {
        validate_bounded_text(&format!("packages[{idx}].name"), &pkg.name, 512)?;
        validate_bounded_text(&format!("packages[{idx}].SPDXID"), &pkg.spdx_id, 256)?;
        if !pkg.spdx_id.starts_with("SPDXRef-") {
            return Err(NsepError::SupplyChainError(format!(
                "packages[{idx}].SPDXID `{}` must start with `SPDXRef-`",
                pkg.spdx_id
            )));
        }
        if !seen_ids.insert(pkg.spdx_id.as_str()) {
            return Err(NsepError::SupplyChainError(format!(
                "duplicate SPDXID `{}` across packages",
                pkg.spdx_id
            )));
        }
        if let Some(v) = &pkg.version_info {
            validate_bounded_text(&format!("packages[{idx}].versionInfo"), v, 128)?;
        }
        validate_bounded_text(
            &format!("packages[{idx}].downloadLocation"),
            &pkg.download_location,
            512,
        )?;
        if let Some(checksums) = &pkg.checksums {
            if checksums.len() > 16 {
                return Err(NsepError::SupplyChainError(format!(
                    "packages[{idx}].checksums exceeds maximum (16)"
                )));
            }
            for cs in checksums {
                validate_bounded_text("checksum.algorithm", &cs.algorithm, 32)?;
                validate_bounded_text("checksum.checksumValue", &cs.checksum_value, 256)?;
                if cs.algorithm == "SHA256" {
                    validate_sha256_hex(&cs.checksum_value).map_err(|_| {
                        NsepError::SupplyChainError(format!(
                            "packages[{idx}].checksums invalid SHA256 hex `{}`",
                            cs.checksum_value
                        ))
                    })?;
                }
            }
        }
        if let Some(ext_refs) = &pkg.external_refs {
            if ext_refs.len() > 32 {
                return Err(NsepError::SupplyChainError(format!(
                    "packages[{idx}].externalRefs exceeds maximum (32)"
                )));
            }
            for ext in ext_refs {
                validate_bounded_text(
                    "externalRef.referenceCategory",
                    &ext.reference_category,
                    64,
                )?;
                validate_bounded_text("externalRef.referenceType", &ext.reference_type, 64)?;
                validate_bounded_text("externalRef.referenceLocator", &ext.reference_locator, 512)?;
                if ext.reference_type == "purl" {
                    validate_bounded_uri(
                        &format!("packages[{idx}].externalRefs[purl]"),
                        &ext.reference_locator,
                        512,
                        &["pkg:"],
                    )?;
                }
            }
        }
    }

    let completeness =
        resolve_honest_completeness(is_local_inventory_marker, None, declared_completeness)?;

    Ok(ValidatedSbom {
        format: SbomFormat::SpdxJson,
        spec_version: doc.spdx_version,
        completeness,
        sbom_sha256: actual_sha256.to_string(),
        component_count: doc.packages.len(),
        root_name: doc.name,
    })
}

fn resolve_honest_completeness(
    is_local_inventory_marker: bool,
    prop_completeness: Option<SbomCompleteness>,
    declared: Option<SbomCompleteness>,
) -> Result<SbomCompleteness> {
    let implied = if is_local_inventory_marker {
        SbomCompleteness::LocalFileInventory
    } else if let Some(prop) = prop_completeness {
        prop
    } else if let Some(decl) = declared {
        decl
    } else {
        SbomCompleteness::PartialEvidence
    };

    if is_local_inventory_marker && declared == Some(SbomCompleteness::VendorAttested) {
        return Err(NsepError::SupplyChainError(
            "local file inventory SBOM cannot be promoted to `vendor_attested` completeness"
                .to_string(),
        ));
    }
    if let (Some(prop), Some(decl)) = (prop_completeness, declared) {
        if prop != decl {
            return Err(NsepError::SupplyChainError(format!(
                "SBOM completeness marker `{}` mismatches manifest completeness `{}`",
                prop.as_str(),
                decl.as_str()
            )));
        }
    }
    Ok(implied)
}

fn parse_completeness_str(s: &str) -> Result<SbomCompleteness> {
    match s {
        "vendor_attested" => Ok(SbomCompleteness::VendorAttested),
        "local_file_inventory" => Ok(SbomCompleteness::LocalFileInventory),
        "partial_evidence" => Ok(SbomCompleteness::PartialEvidence),
        other => Err(NsepError::SupplyChainError(format!(
            "unknown SBOM completeness classification `{other}`"
        ))),
    }
}

fn tools_contain_marker(tools: &serde_json::Value, marker: &str) -> bool {
    match tools {
        serde_json::Value::Array(arr) => arr.iter().any(|t| tools_contain_marker(t, marker)),
        serde_json::Value::Object(map) => {
            if map.get("name").and_then(|v| v.as_str()) == Some(marker) {
                return true;
            }
            if let Some(comps) = map.get("components") {
                return tools_contain_marker(comps, marker);
            }
            false
        }
        _ => false,
    }
}

/// Subject artifact entry inside an in-toto v1.0 statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoSubject {
    /// Subject artifact name (e.g., `"manifest.cbor"`, `"supply_chain/sbom.json"`, `"sealed/sha256/<hex>"`).
    pub name: String,
    /// Map of digest algorithms (must include `"sha256"` -> 64 lowercase hex).
    pub digest: BTreeMap<String, String>,
}

/// External parameter block binding SLSA Provenance v1.0 strictly to an exact NSEP capsule release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlsaBuildExternalParameters {
    /// Vendor entity ID matching `manifest.vendor_id` and vendor signer entity ID.
    pub vendor_id: String,
    /// Application ID matching `manifest.application_id`.
    pub application_id: String,
    /// Application version matching `manifest.application_version`.
    pub application_version: String,
    /// Release sequence matching `manifest.release_sequence`.
    pub release_sequence: u64,
    /// Explicit sealing posture (`"sealed"` or `"plaintext"`).
    pub sealing_mode: String,
    /// Optional lowercase hex SHA-256 of bound `supply_chain/sbom.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_sha256: Option<String>,
    /// Optional explicit SBOM completeness tier matching `manifest.cbor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_completeness: Option<String>,
}

/// SLSA Provenance v1.0 resource descriptor (for resolved dependencies / byproducts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlsaResourceDescriptor {
    /// Resource URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Digest map (`sha256`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<BTreeMap<String, String>>,
    /// Human-readable artifact name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Media type identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

/// SLSA Provenance v1.0 `buildDefinition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlsaBuildDefinition {
    /// Explicit URI identifying the build pipeline type.
    pub build_type: String,
    /// External parameters bound tightly to capsule release metadata.
    pub external_parameters: SlsaBuildExternalParameters,
    /// Bounded optional internal builder parameters (string key -> scalar string).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub internal_parameters: BTreeMap<String, String>,
    /// Input dependencies observed during packaging/build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_dependencies: Vec<SlsaResourceDescriptor>,
}

/// SLSA Provenance v1.0 `builder` identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlsaBuilder {
    /// Builder URI identifier.
    pub id: String,
    /// Optional component version map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub version: BTreeMap<String, String>,
}

/// SLSA Provenance v1.0 build execution metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlsaBuildMetadata {
    /// Non-empty bounded build invocation identifier.
    pub invocation_id: String,
    /// Optional RFC 3339 build start timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_on: Option<String>,
    /// Optional RFC 3339 build completion timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_on: Option<String>,
}

/// Explicit honesty indicator preventing false claims of deterministic build verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OortProvenanceHonesty {
    /// Must remain `false` unless an independent deterministic rebuild oracle verified output.
    pub reproducibility_verified: bool,
    /// Records that provenance was constructed offline during air-gapped packaging.
    pub offline_generated: bool,
}

/// SLSA Provenance v1.0 `runDetails`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlsaRunDetails {
    /// Builder identity.
    pub builder: SlsaBuilder,
    /// Build invocation metadata.
    pub metadata: SlsaBuildMetadata,
    /// Optional build byproducts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byproducts: Vec<SlsaResourceDescriptor>,
    /// Honest reproducibility boundary indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oort_assurance: Option<OortProvenanceHonesty>,
}

/// SLSA Provenance v1.0 predicate body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlsaProvenancePredicateV1 {
    /// Build definition binding inputs and release identity.
    pub build_definition: SlsaBuildDefinition,
    /// Build execution metadata.
    pub run_details: SlsaRunDetails,
}

/// Complete in-toto Statement v1.0 (`application/vnd.in-toto+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InTotoStatementV1 {
    /// Exact in-toto statement schema URI ([`IN_TOTO_STATEMENT_TYPE_V1`]).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Non-empty authenticated artifact subjects bound to exact SHA-256 digests.
    pub subject: Vec<InTotoSubject>,
    /// Exact predicate schema URI ([`SLSA_PROVENANCE_PREDICATE_V1`]).
    pub predicate_type: String,
    /// SLSA Provenance v1.0 predicate.
    pub predicate: SlsaProvenancePredicateV1,
}

/// Capsule target expectations against which provenance MUST be cryptographically bound.
#[derive(Debug, Clone)]
pub struct ProvenanceBindingExpectation<'a> {
    /// Expected vendor ID.
    pub vendor_id: &'a str,
    /// Expected application ID.
    pub application_id: &'a str,
    /// Expected application version.
    pub application_version: &'a str,
    /// Expected monotonic release sequence.
    pub release_sequence: u64,
    /// Expected sealing posture (`"sealed"` or `"plaintext"`).
    pub sealing_mode: &'a str,
    /// Exact SHA-256 lowercase hex of `manifest.cbor`.
    pub manifest_sha256: &'a str,
    /// Optional expected `supply_chain/sbom.json` SHA-256 and completeness.
    pub expected_sbom: Option<(&'a str, SbomCompleteness)>,
    /// Map of all content-addressed artifact names (`manifest.cbor`, `supply_chain/sbom.json`,
    /// `payload/sha256/<h>` or `sealed/sha256/<ct>`) -> exact lowercase SHA-256 hex digest.
    pub artifact_digests: BTreeMap<String, String>,
    /// Policy toggle: default `false` requires `KeyRole::VendorProvenance`; when `true`,
    /// `KeyRole::VendorRelease` signatures are also accepted and reported transparently.
    pub allow_vendor_release_key: bool,
}

/// Verified in-toto / SLSA Provenance v1 summary surfaced by OORT offline verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedProvenance {
    /// Signer key ID from the trusted `TrustStore` key record.
    pub signer_key_id: String,
    /// Actual trusted key role used (`VendorProvenance` or explicitly allowed `VendorRelease`).
    pub signer_role: KeyRole,
    /// Provenance `predicateType` URI.
    pub predicate_type: String,
    /// Provenance `buildType` URI.
    pub build_type: String,
    /// SLSA `builder.id` URI.
    pub builder_id: String,
    /// Build `invocationId`.
    pub invocation_id: String,
    /// Authenticated subject count verified against capsule artifacts.
    pub subject_count: usize,
    /// Whether an independent deterministic build verification occurred (`false` in Phase 2-C).
    pub reproducibility_verified: bool,
}

/// Signs an [`InTotoStatementV1`] inside a DSSE v1 envelope using a `Vendor` provenance or
/// release keypair (`TrustDomain::Vendor` strictly enforced).
pub fn sign_provenance_dsse(
    statement: &InTotoStatementV1,
    vendor_signer: &dyn KeyCustodyProvider,
) -> Result<Envelope> {
    if vendor_signer.domain() != TrustDomain::Vendor
        || !matches!(
            vendor_signer.role(),
            KeyRole::VendorProvenance | KeyRole::VendorRelease
        )
    {
        return Err(NsepError::TrustViolation(format!(
            "provenance signing requires Vendor/VendorProvenance or Vendor/VendorRelease, got {:?}/{:?}",
            vendor_signer.domain(),
            vendor_signer.role()
        )));
    }
    validate_statement_syntax(statement, &ResourceLimits::default())?;
    let json_bytes = serde_json::to_vec_pretty(statement)?;
    if json_bytes.len() > ResourceLimits::default().max_dsse_envelope_bytes {
        return Err(NsepError::SupplyChainError(
            "serialized provenance statement exceeds maximum DSSE limit".to_string(),
        ));
    }
    sign_bytes_dsse(
        IN_TOTO_DSSE_PAYLOAD_TYPE,
        &json_bytes,
        vendor_signer,
        TrustDomain::Vendor,
        vendor_signer.role(),
    )
}

/// Verifies a DSSE-wrapped in-toto Statement v1.0 / SLSA Provenance v1.0 envelope against
/// `TrustStore` vendor authority, strict JSON schema/size/depth bounds, and exact capsule
/// artifact & release binding.
pub fn verify_provenance_dsse(
    envelope: &Envelope,
    trust_store: &TrustStore,
    expectation: &ProvenanceBindingExpectation<'_>,
    limits: &ResourceLimits,
) -> Result<VerifiedProvenance> {
    limits.validate()?;
    if envelope.payload_type != IN_TOTO_DSSE_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: IN_TOTO_DSSE_PAYLOAD_TYPE,
            found: envelope.payload_type.clone(),
        });
    }

    let (artifact, signer_role) = verify_provenance_signature(
        envelope,
        trust_store,
        expectation.vendor_id,
        expectation.allow_vendor_release_key,
    )?;

    if artifact.payload_bytes.len() > limits.max_dsse_envelope_bytes {
        return Err(NsepError::SupplyChainError(format!(
            "decoded provenance payload ({} bytes) exceeds DSSE bound ({})",
            artifact.payload_bytes.len(),
            limits.max_dsse_envelope_bytes
        )));
    }
    check_json_nesting_depth(&artifact.payload_bytes, MAX_JSON_NESTING_DEPTH)?;

    let statement: InTotoStatementV1 =
        serde_json::from_slice(&artifact.payload_bytes).map_err(|e| {
            NsepError::SupplyChainError(format!("malformed in-toto provenance statement JSON: {e}"))
        })?;
    validate_statement_syntax(&statement, limits)?;
    validate_provenance_binding(&statement, expectation)?;

    let reproducibility_verified = statement
        .predicate
        .run_details
        .oort_assurance
        .as_ref()
        .is_some_and(|a| a.reproducibility_verified);

    let signer_key_id = artifact
        .accepted_records
        .first()
        .ok_or_else(|| {
            NsepError::SupplyChainError("missing verified provenance signer record".into())
        })?
        .key_id
        .clone();

    Ok(VerifiedProvenance {
        signer_key_id,
        signer_role,
        predicate_type: statement.predicate_type,
        build_type: statement.predicate.build_definition.build_type,
        builder_id: statement.predicate.run_details.builder.id,
        invocation_id: statement.predicate.run_details.metadata.invocation_id,
        subject_count: statement.subject.len(),
        reproducibility_verified,
    })
}

fn verify_provenance_signature(
    envelope: &Envelope,
    trust_store: &TrustStore,
    vendor_id: &str,
    allow_vendor_release_key: bool,
) -> Result<(VerifiedDsseArtifact, KeyRole)> {
    match verify_dsse_envelope(
        envelope,
        IN_TOTO_DSSE_PAYLOAD_TYPE,
        trust_store,
        TrustDomain::Vendor,
        KeyRole::VendorProvenance,
        Some(vendor_id),
    ) {
        Ok(art) => Ok((art, KeyRole::VendorProvenance)),
        Err(prov_err) => {
            if !allow_vendor_release_key {
                return Err(NsepError::SupplyChainError(format!(
                    "provenance signature verification failed under VendorProvenance policy: {prov_err}"
                )));
            }
            let art = verify_dsse_envelope(
                envelope,
                IN_TOTO_DSSE_PAYLOAD_TYPE,
                trust_store,
                TrustDomain::Vendor,
                KeyRole::VendorRelease,
                Some(vendor_id),
            )
            .map_err(|rel_err| {
                NsepError::SupplyChainError(format!(
                    "provenance signature failed under both VendorProvenance ({prov_err}) and VendorRelease ({rel_err})"
                ))
            })?;
            Ok((art, KeyRole::VendorRelease))
        }
    }
}

fn validate_statement_syntax(stmt: &InTotoStatementV1, limits: &ResourceLimits) -> Result<()> {
    if stmt.statement_type != IN_TOTO_STATEMENT_TYPE_V1 {
        return Err(NsepError::SupplyChainError(format!(
            "unsupported in-toto _type `{}` (expected `{IN_TOTO_STATEMENT_TYPE_V1}`)",
            stmt.statement_type
        )));
    }
    if stmt.predicate_type != SLSA_PROVENANCE_PREDICATE_V1 {
        return Err(NsepError::SupplyChainError(format!(
            "unsupported provenance predicateType `{}` (expected `{SLSA_PROVENANCE_PREDICATE_V1}`)",
            stmt.predicate_type
        )));
    }
    if stmt.subject.is_empty() || stmt.subject.len() > limits.max_capsule_payload_count + 8 {
        return Err(NsepError::SupplyChainError(format!(
            "provenance subject count {} out of valid range",
            stmt.subject.len()
        )));
    }
    let mut seen_names = BTreeSet::new();
    for subj in &stmt.subject {
        validate_bounded_text("subject[].name", &subj.name, 512)?;
        if !seen_names.insert(subj.name.as_str()) {
            return Err(NsepError::SupplyChainError(format!(
                "duplicate provenance subject `{}`",
                subj.name
            )));
        }
        let sha = subj.digest.get("sha256").ok_or_else(|| {
            NsepError::SupplyChainError(format!(
                "provenance subject `{}` missing required `sha256` digest",
                subj.name
            ))
        })?;
        validate_sha256_hex(sha)?;
    }

    let def = &stmt.predicate.build_definition;
    validate_bounded_uri(
        "buildDefinition.buildType",
        &def.build_type,
        512,
        &["https://", "http://", "urn:"],
    )?;
    let ext = &def.external_parameters;
    validate_non_empty_identifier("externalParameters.vendorId", &ext.vendor_id)?;
    validate_non_empty_identifier("externalParameters.applicationId", &ext.application_id)?;
    validate_non_empty_identifier(
        "externalParameters.applicationVersion",
        &ext.application_version,
    )?;
    if ext.release_sequence == 0 {
        return Err(NsepError::SupplyChainError(
            "provenance externalParameters.releaseSequence must be >= 1".to_string(),
        ));
    }
    if !matches!(ext.sealing_mode.as_str(), "sealed" | "plaintext") {
        return Err(NsepError::SupplyChainError(format!(
            "invalid provenance externalParameters.sealingMode `{}`",
            ext.sealing_mode
        )));
    }
    if let Some(sbom_sha) = &ext.sbom_sha256 {
        validate_sha256_hex(sbom_sha)?;
    }
    if let Some(comp) = &ext.sbom_completeness {
        parse_completeness_str(comp)?;
    }
    if def.resolved_dependencies.len() > limits.max_sbom_components {
        return Err(NsepError::SupplyChainError(format!(
            "resolvedDependencies count {} exceeds limit ({})",
            def.resolved_dependencies.len(),
            limits.max_sbom_components
        )));
    }
    for (idx, dep) in def.resolved_dependencies.iter().enumerate() {
        validate_slsa_resource(dep, &format!("resolvedDependencies[{idx}]"))?;
    }

    let run = &stmt.predicate.run_details;
    validate_bounded_uri(
        "runDetails.builder.id",
        &run.builder.id,
        512,
        &["https://", "http://", "urn:"],
    )?;
    validate_bounded_text(
        "runDetails.metadata.invocationId",
        &run.metadata.invocation_id,
        256,
    )?;
    for (idx, bp) in run.byproducts.iter().enumerate() {
        validate_slsa_resource(bp, &format!("byproducts[{idx}]"))?;
    }
    Ok(())
}

fn validate_slsa_resource(res: &SlsaResourceDescriptor, label: &str) -> Result<()> {
    if res.uri.is_none() && res.digest.is_none() && res.name.is_none() {
        return Err(NsepError::SupplyChainError(format!(
            "{label} must specify at least one of uri, digest, or name"
        )));
    }
    if let Some(uri) = &res.uri {
        validate_bounded_text(&format!("{label}.uri"), uri, 512)?;
    }
    if let Some(name) = &res.name {
        validate_bounded_text(&format!("{label}.name"), name, 512)?;
    }
    if let Some(mt) = &res.media_type {
        validate_bounded_text(&format!("{label}.mediaType"), mt, 128)?;
    }
    if let Some(digests) = &res.digest {
        if digests.len() > 8 {
            return Err(NsepError::SupplyChainError(format!(
                "{label}.digest contains too many algorithms"
            )));
        }
        if let Some(sha) = digests.get("sha256") {
            validate_sha256_hex(sha)?;
        }
    }
    Ok(())
}

fn validate_provenance_binding(
    stmt: &InTotoStatementV1,
    exp: &ProvenanceBindingExpectation<'_>,
) -> Result<()> {
    let ext = &stmt.predicate.build_definition.external_parameters;
    if ext.vendor_id != exp.vendor_id
        || ext.application_id != exp.application_id
        || ext.application_version != exp.application_version
        || ext.release_sequence != exp.release_sequence
        || ext.sealing_mode != exp.sealing_mode
    {
        return Err(NsepError::SupplyChainError(format!(
            "provenance release binding ({}/{}/{} seq {} {}) mismatches capsule ({}/{}/{} seq {} {})",
            ext.vendor_id,
            ext.application_id,
            ext.application_version,
            ext.release_sequence,
            ext.sealing_mode,
            exp.vendor_id,
            exp.application_id,
            exp.application_version,
            exp.release_sequence,
            exp.sealing_mode,
        )));
    }

    match (
        exp.expected_sbom,
        (&ext.sbom_sha256, &ext.sbom_completeness),
    ) {
        (Some((sbom_sha, sbom_comp)), (Some(prov_sha), Some(prov_comp))) => {
            if prov_sha != sbom_sha || prov_comp != sbom_comp.as_str() {
                return Err(NsepError::SupplyChainError(format!(
                    "provenance SBOM binding ({prov_sha}, {prov_comp}) mismatches verified SBOM ({sbom_sha}, {})",
                    sbom_comp.as_str()
                )));
            }
        }
        (Some(_), _) => {
            return Err(NsepError::SupplyChainError(
                "provenance fails to bind attached capsule SBOM digest and completeness"
                    .to_string(),
            ));
        }
        (None, (Some(_), _)) | (None, (_, Some(_))) => {
            return Err(NsepError::SupplyChainError(
                "provenance references an SBOM that is absent from capsule".to_string(),
            ));
        }
        (None, (None, None)) => {}
    }

    let mut subj_map: BTreeMap<&str, &str> = BTreeMap::new();
    for s in &stmt.subject {
        if let Some(sha) = s.digest.get("sha256") {
            subj_map.insert(s.name.as_str(), sha.as_str());
        }
    }

    match subj_map.get("manifest.cbor") {
        Some(&sha) if sha == exp.manifest_sha256 => {}
        Some(&sha) => {
            return Err(NsepError::SupplyChainError(format!(
                "provenance manifest.cbor digest `{sha}` mismatches capsule manifest `{}`",
                exp.manifest_sha256
            )));
        }
        None => {
            return Err(NsepError::SupplyChainError(
                "provenance subjects must cover `manifest.cbor` to prevent provenance transplantation"
                    .to_string(),
            ));
        }
    }

    if let Some((sbom_sha, _)) = exp.expected_sbom {
        match subj_map.get("supply_chain/sbom.json") {
            Some(&sha) if sha == sbom_sha => {}
            Some(&sha) => {
                return Err(NsepError::SupplyChainError(format!(
                    "provenance supply_chain/sbom.json digest `{sha}` mismatches `{sbom_sha}`"
                )));
            }
            None => {
                return Err(NsepError::SupplyChainError(
                    "provenance subjects must cover attached `supply_chain/sbom.json`".to_string(),
                ));
            }
        }
    }

    // Every capsule content artifact listed in `artifact_digests` must either match if referenced
    // AND every provenance subject naming a capsule path must match without mismatch.
    for (name, actual_sha) in &exp.artifact_digests {
        if let Some(&prov_sha) = subj_map.get(name.as_str()) {
            if prov_sha != actual_sha {
                return Err(NsepError::SupplyChainError(format!(
                    "provenance subject `{name}` digest `{prov_sha}` mismatches capsule artifact `{actual_sha}`"
                )));
            }
        }
    }
    for (subj_name, subj_sha) in &subj_map {
        if *subj_name != "manifest.cbor"
            && *subj_name != "supply_chain/sbom.json"
            && !exp.artifact_digests.contains_key(*subj_name)
        {
            return Err(NsepError::SupplyChainError(format!(
                "provenance references unknown or absent capsule artifact subject `{subj_name}` (`{subj_sha}`)"
            )));
        }
    }

    Ok(())
}

fn validate_bounded_text(label: &str, value: &str, max_len: usize) -> Result<()> {
    if value.is_empty() || value.len() > max_len || value.chars().any(|c| c.is_control()) {
        return Err(NsepError::SupplyChainError(format!(
            "{label} must be 1..={max_len} bytes without control characters"
        )));
    }
    Ok(())
}

fn validate_bounded_uri(label: &str, value: &str, max_len: usize, prefixes: &[&str]) -> Result<()> {
    validate_bounded_text(label, value, max_len)?;
    if value.chars().any(char::is_whitespace) {
        return Err(NsepError::SupplyChainError(format!(
            "{label} `{value}` must not contain whitespace"
        )));
    }
    if !prefixes.iter().any(|p| value.starts_with(p)) {
        return Err(NsepError::SupplyChainError(format!(
            "{label} `{value}` must begin with one of {:?}",
            prefixes
        )));
    }
    Ok(())
}

fn check_json_nesting_depth(bytes: &[u8], max_depth: usize) -> Result<()> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(NsepError::SupplyChainError(format!(
                        "JSON nesting depth exceeds maximum allowed ({max_depth})"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::sha256_hex;
    use crate::providers::LocalSoftwareKeyProvider;

    #[test]
    fn cyclonedx_local_inventory_cannot_claim_vendor_attested_completeness() {
        let items = vec![LocalInventoryItem {
            logical_path: "bin/model".to_string(),
            size: 128,
            sha256: sha256_hex(b"abc"),
        }];
        let (bytes, sbom_ref) =
            generate_local_file_inventory_sbom("vendor-x", "app-y", "1.0.0", &items).unwrap();
        assert_eq!(sbom_ref.completeness, SbomCompleteness::LocalFileInventory);

        let parsed =
            validate_sbom_json_bytes(&bytes, Some(&sbom_ref), &ResourceLimits::default()).unwrap();
        assert_eq!(parsed.completeness, SbomCompleteness::LocalFileInventory);
        assert_eq!(parsed.format, SbomFormat::CycloneDxJson);

        // Laundering attempt pretending LocalFileInventory is VendorAttested fails closed.
        let mut lied_ref = sbom_ref;
        lied_ref.completeness = SbomCompleteness::VendorAttested;
        assert!(
            validate_sbom_json_bytes(&bytes, Some(&lied_ref), &ResourceLimits::default()).is_err()
        );
    }

    #[test]
    fn spdx_2_3_validates_and_rejects_bad_schema() {
        let spdx = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "oort-workload-bom",
            "documentNamespace": "https://vendor.example/spdx/oort-1",
            "creationInfo": {
                "created": "2026-12-14T00:00:00Z",
                "creators": ["Organization: VendorX", "Tool: syft-1.0"]
            },
            "packages": [
                {
                    "name": "model-weights",
                    "SPDXID": "SPDXRef-Pkg-Weights",
                    "versionInfo": "1.0.0",
                    "downloadLocation": "NOASSERTION",
                    "checksums": [
                        { "algorithm": "SHA256", "checksumValue": sha256_hex(b"weights") }
                    ]
                }
            ]
        });
        let bytes = serde_json::to_vec(&spdx).unwrap();
        let ref_v = SbomReference {
            format: SbomFormat::SpdxJson,
            spec_version: "SPDX-2.3".to_string(),
            completeness: SbomCompleteness::VendorAttested,
            sbom_sha256: sha256_hex(&bytes),
            sbom_size: bytes.len() as u64,
        };
        let parsed =
            validate_sbom_json_bytes(&bytes, Some(&ref_v), &ResourceLimits::default()).unwrap();
        assert_eq!(parsed.format, SbomFormat::SpdxJson);
        assert_eq!(parsed.component_count, 1);

        // Wrong dataLicense rejected.
        let mut bad = spdx;
        bad["dataLicense"] = serde_json::Value::String("MIT".into());
        assert!(validate_sbom_json_bytes(
            &serde_json::to_vec(&bad).unwrap(),
            None,
            &ResourceLimits::default()
        )
        .is_err());
    }

    #[test]
    fn provenance_signing_and_binding_rejects_transplantation_and_wrong_role() {
        let prov_key = LocalSoftwareKeyProvider::generate(
            "vp-1",
            TrustDomain::Vendor,
            KeyRole::VendorProvenance,
            "vendor-x",
        )
        .unwrap();
        let rel_key = LocalSoftwareKeyProvider::generate(
            "vr-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-x",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(prov_key.trusted_record()).unwrap();
        store.add_key(rel_key.trusted_record()).unwrap();

        let manifest_sha = sha256_hex(b"manifest");
        let sbom_sha = sha256_hex(b"sbom");
        let blob_sha = sha256_hex(b"blob");

        let stmt = InTotoStatementV1 {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![
                InTotoSubject {
                    name: "manifest.cbor".to_string(),
                    digest: [("sha256".to_string(), manifest_sha.clone())].into(),
                },
                InTotoSubject {
                    name: "supply_chain/sbom.json".to_string(),
                    digest: [("sha256".to_string(), sbom_sha.clone())].into(),
                },
                InTotoSubject {
                    name: format!("sealed/sha256/{blob_sha}"),
                    digest: [("sha256".to_string(), blob_sha.clone())].into(),
                },
            ],
            predicate_type: SLSA_PROVENANCE_PREDICATE_V1.to_string(),
            predicate: SlsaProvenancePredicateV1 {
                build_definition: SlsaBuildDefinition {
                    build_type: "https://nectrra.io/oort/build/v1".to_string(),
                    external_parameters: SlsaBuildExternalParameters {
                        vendor_id: "vendor-x".to_string(),
                        application_id: "app-y".to_string(),
                        application_version: "1.0.0".to_string(),
                        release_sequence: 1,
                        sealing_mode: "sealed".to_string(),
                        sbom_sha256: Some(sbom_sha.clone()),
                        sbom_completeness: Some("vendor_attested".to_string()),
                    },
                    internal_parameters: BTreeMap::new(),
                    resolved_dependencies: Vec::new(),
                },
                run_details: SlsaRunDetails {
                    builder: SlsaBuilder {
                        id: "https://vendor-x.example/builders/offline-1".to_string(),
                        version: BTreeMap::new(),
                    },
                    metadata: SlsaBuildMetadata {
                        invocation_id: "inv-001".to_string(),
                        started_on: None,
                        finished_on: None,
                    },
                    byproducts: Vec::new(),
                    oort_assurance: Some(OortProvenanceHonesty {
                        reproducibility_verified: false,
                        offline_generated: true,
                    }),
                },
            },
        };

        let env = sign_provenance_dsse(&stmt, &prov_key).unwrap();
        let mut art_map = BTreeMap::new();
        art_map.insert("manifest.cbor".to_string(), manifest_sha.clone());
        art_map.insert("supply_chain/sbom.json".to_string(), sbom_sha.clone());
        art_map.insert(format!("sealed/sha256/{blob_sha}"), blob_sha.clone());

        let exp = ProvenanceBindingExpectation {
            vendor_id: "vendor-x",
            application_id: "app-y",
            application_version: "1.0.0",
            release_sequence: 1,
            sealing_mode: "sealed",
            manifest_sha256: &manifest_sha,
            expected_sbom: Some((&sbom_sha, SbomCompleteness::VendorAttested)),
            artifact_digests: art_map.clone(),
            allow_vendor_release_key: false,
        };
        let verified =
            verify_provenance_dsse(&env, &store, &exp, &ResourceLimits::default()).unwrap();
        assert_eq!(verified.signer_role, KeyRole::VendorProvenance);
        assert!(!verified.reproducibility_verified);

        // Transplantation onto release_sequence = 2 rejected.
        let mut wrong_seq = exp.clone();
        wrong_seq.release_sequence = 2;
        assert!(
            verify_provenance_dsse(&env, &store, &wrong_seq, &ResourceLimits::default()).is_err()
        );

        // Signed with VendorRelease fails under default allow_vendor_release_key=false, succeeds when enabled.
        let rel_env = sign_provenance_dsse(&stmt, &rel_key).unwrap();
        assert!(
            verify_provenance_dsse(&rel_env, &store, &exp, &ResourceLimits::default()).is_err()
        );
        let mut allow_rel = exp;
        allow_rel.allow_vendor_release_key = true;
        let v_rel =
            verify_provenance_dsse(&rel_env, &store, &allow_rel, &ResourceLimits::default())
                .unwrap();
        assert_eq!(v_rel.signer_role, KeyRole::VendorRelease);
    }
}
