//! `oort-pkg`: Vendor-side packaging, signing, inspection, and verification CLI for OORT (NSEP v0.1).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use nsep_core::capsule::{
    inspect_path_strict, pack_capsule, pack_capsule_v2, verify_capsule_with_policy,
    OfflineVerificationPolicy, PackProvenanceConfig, PackRequest, PackSbomMode, PackV2Request,
};
use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::manifest::{
    ExecutionRequirements, SimulationPolicy, EXECUTION_REQUIREMENTS_SCHEMA_VERSION,
};
use nsep_core::metering::{verify_signed_receipt, ReceiptVerifyOptions};
use nsep_core::providers::{
    EnclaveInstanceIdentity, LocalSoftwareKeyProvider, LocalSoftwareRecipientKeyProvider,
};
use nsep_core::supply_chain::{read_sbom_file_bounded, SbomCompleteness};
use nsep_core::trust::{KeyRole, RecipientKeyStatus, TrustDomain, TrustStore};
use nsep_core::tuf_repo::metadata::{parse_signed_tuf_json, verify_parsed_signatures};
use nsep_core::tuf_repo::{
    add_capsule_bundle_target_to_repo, add_file_target_to_repo, canonical_payload_digest_of_signed,
    collect_tuf_detached_signatures, collect_tuf_rotated_root_signatures,
    init_offline_tuf_repository, inspect_vendor_tuf_repository, prepare_tuf_signing_request,
    prepare_vendor_role_metadata_with_refs, publish_vendor_tuf_repository,
    read_tuf_json_file_bounded, read_vendor_tuf_root_definition, remove_target_from_repo,
    sign_tuf_request_with_key, verify_offline_tuf_repository_with_trusted_root,
    verify_published_vendor_tuf_repository, write_tuf_public_json_file, LocalSoftwareTufKey,
    ManualTrustedTime, PublishRepoCredentials, RepositoryOutcomeKind, TufDetachedSignature,
    TufKeyRecord, TufPublicKeyExport, TufRoleDefinition, TufRootMetadata, TufSigningRequest,
    VendorPublishSummary, VendorRepoInitRequest,
};
use nsep_core::SIMULATED_MARKER;

#[derive(Debug, Parser)]
#[command(
    name = "oort-pkg",
    version,
    about = "OORT Vendor Packager CLI (NSEP v0.1 / v0.2 — Sealed Capsules & Supply-Chain Assurance)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a local software VendorRelease Ed25519 key (SIMULATED - NOT FOR PRODUCTION).
    Keygen(KeygenArgs),
    /// Deterministically package a payload directory into a signed capsule bundle (`nsep/v0.1` or `nsep/v0.2`).
    Pack(Box<PackArgs>),
    /// Inspect a Sealed Capsule directory or DSSE envelope as human-readable JSON.
    Inspect(InspectArgs),
    /// Verify a Sealed Capsule offline against a local TrustStore.
    Verify(VerifyArgs),
    /// Receipt verification commands.
    Receipt(ReceiptCommand),
    /// Offline TUF v1.0.37 repository authoring, threshold signing ceremony, and verification (Phase 3-A).
    Repository(RepositoryCommand),
}

#[derive(Debug, Args)]
struct RepositoryCommand {
    #[command(subcommand)]
    action: RepositorySubcommand,
}

#[derive(Debug, Subcommand)]
enum RepositorySubcommand {
    /// Generate a local software TUF signing key (`0o600` private file + optional public key export).
    Keygen(RepoKeygenArgs),
    /// Initialize an offline vendor TUF authoring workspace (`consistent_snapshot` default true).
    Init(RepoInitArgs),
    /// Inspect vendor TUF authoring state safely.
    Inspect(RepoInspectArgs),
    /// Register or remove TUF targets in vendor authoring state.
    Targets(RepoTargetsCommand),
    /// Offline multi-party TUF signing ceremony and role metadata preparation.
    Metadata(RepoMetadataCommand),
    /// Sign/collect metadata and atomically publish a verified TUF repository to disk.
    Publish(Box<RepoPublishArgs>),
    /// Verify a published offline TUF repository cleanly using explicit `--trusted-epoch-s`.
    Verify(RepoVerifyArgs),
}

#[derive(Debug, Args)]
struct RepoKeygenArgs {
    /// Authority entity identifier bound to this TUF key.
    #[arg(long)]
    entity_id: String,
    /// Advisory TUF role hint (`root`, `targets`, `snapshot`, `timestamp`, or delegation name).
    #[arg(long)]
    role: String,
    /// Output path for the private TUF key JSON (`0o600`, strict no-clobber).
    #[arg(long)]
    out: PathBuf,
    /// Optional output path for public-only key export (`oort-tuf-public-key/v1`).
    #[arg(long)]
    public_out: Option<PathBuf>,
    /// Allow atomic overwrite of `--public-out` only (private `--out` never overwrites).
    #[arg(long, requires = "public_out", default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct RepoInitArgs {
    /// Target directory to initialize as an offline vendor TUF repository.
    repo_dir: PathBuf,
    /// Logical repository identifier (safe filename segment, e.g. `vendor-alpha`).
    #[arg(long)]
    repo_id: String,
    /// Vendor identifier owning this repository.
    #[arg(long)]
    vendor_id: String,
    /// Initial ISO-8601 UTC expiration timestamp (e.g. `2030-01-01T00:00:00Z`).
    #[arg(long)]
    expires: String,
    /// Enable TUF §6.2 consistent snapshots (default true).
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    consistent_snapshot: bool,
    /// Public key export or local TUF key files authorized for `root`.
    #[arg(long = "root-key", required = true)]
    root_keys: Vec<PathBuf>,
    /// Signature threshold for `root`.
    #[arg(long, default_value_t = 1)]
    root_threshold: u32,
    /// Public key export or local TUF key files authorized for `targets`.
    #[arg(long = "targets-key", required = true)]
    targets_keys: Vec<PathBuf>,
    /// Signature threshold for `targets`.
    #[arg(long, default_value_t = 1)]
    targets_threshold: u32,
    /// Public key export or local TUF key files authorized for `snapshot`.
    #[arg(long = "snapshot-key", required = true)]
    snapshot_keys: Vec<PathBuf>,
    /// Signature threshold for `snapshot`.
    #[arg(long, default_value_t = 1)]
    snapshot_threshold: u32,
    /// Public key export or local TUF key files authorized for `timestamp`.
    #[arg(long = "timestamp-key", required = true)]
    timestamp_keys: Vec<PathBuf>,
    /// Signature threshold for `timestamp`.
    #[arg(long, default_value_t = 1)]
    timestamp_threshold: u32,
}

#[derive(Debug, Args)]
struct RepoInspectArgs {
    /// Vendor TUF authoring directory.
    repo_dir: PathBuf,
}

#[derive(Debug, Args)]
struct RepoTargetsCommand {
    #[command(subcommand)]
    action: RepoTargetsSubcommand,
}

#[derive(Debug, Subcommand)]
enum RepoTargetsSubcommand {
    /// Register an arbitrary verified file or packed NSEP capsule bundle directory as a TUF target.
    Add(RepoTargetAddArgs),
    /// Remove a target registration from vendor authoring state.
    Remove(RepoTargetRemoveArgs),
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct TargetSourceGroup {
    /// Regular artifact file to stream into the TUF repository.
    #[arg(long)]
    file: Option<PathBuf>,
    /// Verified NSEP capsule directory to package as an `oort-capsule-bundle/v1` target.
    #[arg(long)]
    capsule_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RepoTargetAddArgs {
    /// Vendor TUF repository directory.
    repo_dir: PathBuf,
    /// Normalized POSIX relative TUF target path (`TARGETPATH`; required for `--file`, optional default for `--capsule-dir`).
    #[arg(long)]
    target_path: Option<String>,
    /// Offline TrustStore JSON path used to verify an NSEP capsule before packaging (`--capsule-dir`).
    #[arg(long)]
    trust_store: Option<PathBuf>,
    #[command(flatten)]
    source: TargetSourceGroup,
}

#[derive(Debug, Args)]
struct RepoTargetRemoveArgs {
    /// Vendor TUF repository directory.
    repo_dir: PathBuf,
    /// Normalized POSIX relative TUF target path (`TARGETPATH`).
    #[arg(long)]
    target_path: String,
}

#[derive(Debug, Args)]
struct RepoMetadataCommand {
    #[command(subcommand)]
    action: RepoMetadataSubcommand,
}

#[derive(Debug, Subcommand)]
enum RepoMetadataSubcommand {
    /// Prepare next role JSON for offline multi-party threshold signing or root rotation.
    Prepare(RepoMetadataPrepareArgs),
    /// Create an inspectable canonical TUF signing request from prepared role JSON.
    SignRequest(RepoMetadataSignRequestArgs),
    /// Sign a TUF signing request with one offline private TUF key without leaking secrets.
    Sign(RepoMetadataSignArgs),
    /// Combine and verify detached keyholder signature fragments into signed TUF role JSON.
    CollectSignatures(RepoMetadataCollectArgs),
    /// Verify one signed TUF role JSON envelope offline.
    Verify(RepoMetadataVerifyArgs),
}

#[derive(Debug, Args)]
struct RepoMetadataPrepareArgs {
    /// Vendor TUF repository directory.
    repo_dir: PathBuf,
    /// Role to prepare (`root`, `targets`, `snapshot`, `timestamp`).
    #[arg(long)]
    role: String,
    /// Updated ISO-8601 UTC expiration timestamp.
    #[arg(long)]
    expires: Option<String>,
    /// Increment role metadata version before preparing.
    #[arg(long, default_value_t = false)]
    bump_version: bool,
    /// Optional replacement threshold when preparing rotated `root`.
    #[arg(long)]
    root_threshold: Option<u32>,
    /// Optional replacement `root` key files when preparing rotated `root`.
    #[arg(long = "root-key")]
    root_keys: Vec<PathBuf>,
    /// Optional pre-signed `targets` JSON file when preparing `snapshot` prior to publish.
    #[arg(long)]
    targets_signed: Option<PathBuf>,
    /// Optional pre-signed `snapshot` JSON file when preparing `timestamp` prior to publish.
    #[arg(long)]
    snapshot_signed: Option<PathBuf>,
    /// Destination path for prepared unsigned role JSON.
    #[arg(long)]
    out: PathBuf,
    /// Explicitly overwrite existing destination regular file atomically.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct RepoMetadataSignRequestArgs {
    /// Prepared role JSON file (`{ "signed": ... }` or bare role object).
    #[arg(long)]
    role_file: PathBuf,
    /// Optional logical repository ID label recorded in the signing request.
    #[arg(long)]
    repo_id: Option<String>,
    /// Optional vendor repository dir to infer role threshold and key IDs automatically.
    #[arg(long)]
    repo_dir: Option<PathBuf>,
    /// Optional prior signed Root JSON when preparing a rotated Root ceremony request.
    #[arg(long)]
    prior_root: Option<PathBuf>,
    /// Signature threshold when not inferred from `--repo-dir` / root metadata.
    #[arg(long)]
    threshold: Option<u32>,
    /// Explicit authorized SHA-256 `keyid`s (or loaded from `--public-key`).
    #[arg(long = "authorized-key-id")]
    authorized_key_ids: Vec<String>,
    /// Public key files used to authorize signers in the request.
    #[arg(long = "public-key")]
    public_keys: Vec<PathBuf>,
    /// Output path for the `oort-tuf-sign-request/v1` JSON file.
    #[arg(long)]
    out: PathBuf,
    /// Explicitly overwrite existing destination regular file atomically.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct RepoMetadataSignArgs {
    /// Path to `oort-tuf-sign-request/v1` JSON file.
    #[arg(long)]
    request: PathBuf,
    /// Path to local offline TUF private key JSON (`oort-tuf-key/v1`).
    #[arg(long)]
    key: PathBuf,
    /// Require the private key's advisory `role_hint` to match the requested TUF role.
    #[arg(long, default_value_t = false)]
    require_role_match: bool,
    /// Output path for `oort-tuf-sig-fragment/v1` detached signature JSON.
    #[arg(long)]
    out: PathBuf,
    /// Explicitly overwrite existing destination regular file atomically.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct RepoMetadataCollectArgs {
    /// Prepared role JSON file whose canonical `signed` object matches all detached fragments.
    #[arg(long)]
    role_file: PathBuf,
    /// Detached signature fragments from offline keyholders (`--sig-fragment ...`).
    #[arg(long = "sig-fragment", required = true)]
    sig_fragments: Vec<PathBuf>,
    /// Signed Root JSON supplying authorized keys & role thresholds.
    #[arg(long)]
    root: Option<PathBuf>,
    /// Prior signed Root JSON when collecting dual-threshold signatures for rotated Root.
    #[arg(long)]
    prior_root: Option<PathBuf>,
    /// Authoring repository directory supplying current Root key definitions.
    #[arg(long)]
    repo_dir: Option<PathBuf>,
    /// Explicit public key export files authorizing detached signatures.
    #[arg(long = "public-key")]
    public_keys: Vec<PathBuf>,
    /// Explicit threshold when supplying `--public-key` directly.
    #[arg(long)]
    threshold: Option<u32>,
    /// Destination path for complete signed TUF role JSON (`{ "signatures": ..., "signed": ... }`).
    #[arg(long)]
    out: PathBuf,
    /// Explicitly overwrite existing destination regular file atomically.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct RepoMetadataVerifyArgs {
    /// Signed TUF role JSON file to inspect and cryptographically verify.
    #[arg(long)]
    file: PathBuf,
    /// Signed Root JSON supplying trusted public keys & role thresholds (optional when verifying Root v1 itself).
    #[arg(long)]
    root: Option<PathBuf>,
    /// Vendor authoring directory supplying current Root definitions.
    #[arg(long)]
    repo_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RepoPublishArgs {
    /// Vendor TUF repository directory.
    repo_dir: PathBuf,
    /// Increment `targets`, `snapshot`, and `timestamp` versions if already published.
    #[arg(long, default_value_t = false)]
    bump_versions: bool,
    /// Direct signing keys for `root`.
    #[arg(long = "root-key")]
    root_keys: Vec<PathBuf>,
    /// Direct prior `root` keys when publishing a rotated Root directly.
    #[arg(long = "prior-root-key")]
    prior_root_keys: Vec<PathBuf>,
    /// Direct signing keys for `targets`.
    #[arg(long = "targets-key")]
    targets_keys: Vec<PathBuf>,
    /// Direct signing keys for `snapshot`.
    #[arg(long = "snapshot-key")]
    snapshot_keys: Vec<PathBuf>,
    /// Direct signing keys for `timestamp`.
    #[arg(long = "timestamp-key")]
    timestamp_keys: Vec<PathBuf>,
    /// Pre-signed ceremony `root` JSON file.
    #[arg(long)]
    root_signed: Option<PathBuf>,
    /// Pre-signed ceremony `targets` JSON file.
    #[arg(long)]
    targets_signed: Option<PathBuf>,
    /// Pre-signed ceremony `snapshot` JSON file.
    #[arg(long)]
    snapshot_signed: Option<PathBuf>,
    /// Pre-signed ceremony `timestamp` JSON file.
    #[arg(long)]
    timestamp_signed: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RepoVerifyArgs {
    /// Published offline TUF repository directory (`metadata/` + `targets/`).
    repo_dir: PathBuf,
    /// Optional out-of-band trusted initial Root JSON (defaults to published `1.root.json` check).
    #[arg(long)]
    trusted_root: Option<PathBuf>,
    /// Explicit offline trusted epoch seconds (omitting fails closed as `indeterminate`; zero OS wall-clock fallback).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
    /// Verify metadata chain only without streaming target blobs on disk.
    #[arg(long, default_value_t = false)]
    skip_target_blobs: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum VendorKeyRoleArg {
    /// Signs vendor capsule release manifests (`VendorRelease`).
    Release,
    /// Signs vendor SLSA/in-toto supply-chain provenance attestations (`VendorProvenance`).
    Provenance,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Key identifier written into DSSE hints and TrustStore.
    #[arg(long)]
    key_id: String,
    /// Vendor entity identifier bound to this key.
    #[arg(long)]
    vendor_id: String,
    /// Authorization role (`release` or `provenance`).
    #[arg(long, value_enum, default_value_t = VendorKeyRoleArg::Release)]
    role: VendorKeyRoleArg,
    /// Output path for the local key JSON file.
    #[arg(long)]
    out: PathBuf,
    /// Optional TrustStore JSON file to create or update with this public key.
    #[arg(long)]
    trust_store: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SbomCompletenessArg {
    /// Vendor-attested upstream dependency & artifact SBOM.
    VendorAttested,
    /// Mechanically generated local file hash inventory only (never vendor-attested).
    LocalFileInventory,
    /// Partial software evidence.
    PartialEvidence,
}

impl From<SbomCompletenessArg> for SbomCompleteness {
    fn from(value: SbomCompletenessArg) -> Self {
        match value {
            SbomCompletenessArg::VendorAttested => SbomCompleteness::VendorAttested,
            SbomCompletenessArg::LocalFileInventory => SbomCompleteness::LocalFileInventory,
            SbomCompletenessArg::PartialEvidence => SbomCompleteness::PartialEvidence,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PackSimulationPolicy {
    /// Capsule must run ONLY in a simulated runtime (Phase 1 local demo default).
    #[value(name = "require-simulated")]
    Require,
    /// Prohibits simulated runtimes; requires a non-simulated production/hardware runtime.
    #[value(name = "prohibit-simulated")]
    Prohibit,
    /// Permits either simulated or non-simulated runtimes meeting other requirements.
    #[value(name = "allow-simulated")]
    Allow,
}

impl From<PackSimulationPolicy> for SimulationPolicy {
    fn from(value: PackSimulationPolicy) -> Self {
        match value {
            PackSimulationPolicy::Require => SimulationPolicy::RequireSimulated,
            PackSimulationPolicy::Prohibit => SimulationPolicy::ProhibitSimulated,
            PackSimulationPolicy::Allow => SimulationPolicy::AllowSimulated,
        }
    }
}

#[derive(Debug, Args)]
struct PackArgs {
    /// Source directory containing regular payload files (no symlinks).
    #[arg(long)]
    source: PathBuf,
    /// Output Sealed Capsule bundle directory.
    #[arg(long)]
    out: PathBuf,
    /// Application identifier.
    #[arg(long)]
    app_id: String,
    /// Vendor identifier (must match vendor key entity_id).
    #[arg(long)]
    vendor_id: String,
    /// Application version string (e.g., 0.1.0).
    #[arg(long)]
    version: String,
    /// Monotonic release sequence (>= 1) for offline anti-rollback updates.
    #[arg(long)]
    sequence: u64,
    /// Optional relative logical path of the demonstration entrypoint inside source.
    #[arg(long)]
    entrypoint: Option<String>,
    /// Runtime simulation policy (Phase 1 MVP demo defaults to `require-simulated`).
    #[arg(long, value_enum, default_value_t = PackSimulationPolicy::Require)]
    simulation_policy: PackSimulationPolicy,
    /// Require hardware-backed attestation before deployment (default false for Phase 1 demo).
    #[arg(long, default_value_t = false)]
    requires_attestation: bool,
    /// Require runtime-enforced workload network isolation (default false for Phase 1 demo).
    #[arg(long, default_value_t = false)]
    network_isolated: bool,
    /// Minimum enforceable workload memory allocation/limit in MiB (default 0 for Phase 1 demo).
    #[arg(long, default_value_t = 0)]
    min_memory_mb: u64,
    /// Path to VendorRelease private key JSON generated by `oort-pkg keygen`.
    #[arg(long)]
    key: PathBuf,
    /// Emit an NSEP v0.2 capsule explicitly (implied by `--seal`, `--sbom`, `--local-file-inventory`, or `--provenance-key`).
    #[arg(long, default_value_t = false)]
    v2: bool,
    /// Encrypt capsule payloads with HPKE RFC 9180 DEK wrapping + XChaCha20-Poly1305 STREAM.
    #[arg(long, default_value_t = false)]
    seal: bool,
    /// Path to offline TrustStore JSON file containing authorized Enterprise recipient X25519 keys.
    #[arg(long)]
    trust_store: Option<PathBuf>,
    /// Explicit Enterprise recipient key ID(s) in `--trust-store` authorized to unwrap this sealed capsule.
    #[arg(long = "recipient-key-id")]
    recipient_key_ids: Vec<String>,
    /// Select all active recipient keys in `--trust-store` belonging to this Enterprise ID.
    #[arg(long)]
    recipient_enterprise: Option<String>,
    /// Path to an external CycloneDX v1.5/v1.6 or SPDX v2.3 JSON SBOM file (`supply_chain/sbom.json`).
    #[arg(long, conflicts_with = "local_file_inventory")]
    sbom: Option<PathBuf>,
    /// Completeness tier attributed to `--sbom`.
    #[arg(long, value_enum, default_value_t = SbomCompletenessArg::VendorAttested)]
    sbom_completeness: SbomCompletenessArg,
    /// Generate a mechanical CycloneDX v1.6 file inventory explicitly tagged `local_file_inventory`.
    #[arg(long, default_value_t = false)]
    local_file_inventory: bool,
    /// Path to vendor key (`VendorProvenance` or `VendorRelease`) signing `signatures/provenance.dsse.json`.
    #[arg(long)]
    provenance_key: Option<PathBuf>,
    /// SLSA `buildDefinition.buildType` URI written when `--provenance-key` is supplied.
    #[arg(long, default_value = "https://nectrra.io/oort/build/v1")]
    build_type: String,
    /// SLSA `runDetails.builder.id` URI written when `--provenance-key` is supplied.
    #[arg(long, default_value = "https://nectrra.io/oort/local-packager/v0.2")]
    builder_id: String,
    /// Optional SLSA `invocationId` written when `--provenance-key` is supplied.
    #[arg(long)]
    invocation_id: Option<String>,
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Path to a Sealed Capsule directory or a .dsse.json receipt/envelope.
    path: PathBuf,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Capsule directory to verify offline.
    capsule: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Require at least one valid Enterprise approval in approvals/.
    #[arg(long, default_value_t = false)]
    require_approval: bool,
    /// Optional exported public EnclaveInstanceIdentity JSON to validate enclave-bound approvals against.
    #[arg(long)]
    target_identity: Option<PathBuf>,
    /// Require confidentiality-sealed `nsep/v0.2` capsule (reject plaintext capsules).
    #[arg(long, default_value_t = false)]
    require_sealed: bool,
    /// Require verified attached `supply_chain/sbom.json`.
    #[arg(long, default_value_t = false)]
    require_sbom: bool,
    /// Require attached SBOM to declare `vendor_attested` completeness.
    #[arg(long, default_value_t = false)]
    require_vendor_attested_sbom: bool,
    /// Require verified DSSE-signed SLSA/in-toto provenance.
    #[arg(long, default_value_t = false)]
    require_provenance: bool,
    /// Allow `VendorRelease` keys to authenticate provenance when `VendorProvenance` is absent.
    #[arg(long, default_value_t = false)]
    allow_vendor_release_provenance: bool,
    /// Optional local software recipient key JSON file to cryptographically check DEK unwrapping.
    #[arg(long)]
    recipient_key: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ReceiptCommand {
    #[command(subcommand)]
    action: ReceiptSubcommand,
}

#[derive(Debug, Subcommand)]
enum ReceiptSubcommand {
    /// Verify a signed offline UsageReceipt against a TrustStore.
    Verify(ReceiptVerifyArgs),
}

#[derive(Debug, Args)]
struct ReceiptVerifyArgs {
    /// Path to the signed receipt (.dsse.json).
    receipt: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Expected vendor identifier.
    #[arg(long)]
    vendor_id: Option<String>,
    /// Expected capsule digest (`sha256:<hex>`).
    #[arg(long)]
    capsule_digest: Option<String>,
    /// Minimum allowed seq_start for continuity verification against prior receipts.
    #[arg(long)]
    min_seq_start: Option<u64>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for(&err);
            if let Some(outcome) = tuf_error_outcome(&err) {
                eprintln!("oort-pkg error [outcome={}]: {err}", outcome.as_str());
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "outcome": outcome.as_str(),
                        "error": err.to_string(),
                    })
                );
            } else {
                eprintln!("oort-pkg error: {err}");
            }
            ExitCode::from(code)
        }
    }
}

fn tuf_error_outcome(err: &NsepError) -> Option<RepositoryOutcomeKind> {
    match err {
        NsepError::TufInvalid(_)
        | NsepError::TufExpired(_)
        | NsepError::TufUnavailable(_)
        | NsepError::TufUnsupported(_)
        | NsepError::TufTimeIndeterminate(_) => Some(RepositoryOutcomeKind::from_error(err)),
        _ => None,
    }
}

fn exit_code_for(err: &NsepError) -> u8 {
    err.cli_exit_code()
}

fn run(cli: Cli) -> nsep_core::error::Result<()> {
    match cli.command {
        Commands::Keygen(args) => {
            let role = match args.role {
                VendorKeyRoleArg::Release => KeyRole::VendorRelease,
                VendorKeyRoleArg::Provenance => KeyRole::VendorProvenance,
            };
            eprintln!(
                "[{SIMULATED_MARKER}] Generating local software Vendor key ({role:?}, no HSM)."
            );
            let _key = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
                &args.key_id,
                TrustDomain::Vendor,
                role,
                &args.vendor_id,
                &args.out,
                args.trust_store.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "notice": SIMULATED_MARKER,
                    "key_id": args.key_id,
                    "domain": "vendor",
                    "role": role,
                    "vendor_id": args.vendor_id,
                    "key_file": args.out,
                    "trust_store_updated": args.trust_store,
                }))?
            );
            Ok(())
        }
        Commands::Pack(args) => {
            let args = *args;
            let sim_policy: SimulationPolicy = args.simulation_policy.into();
            let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
            let base = PackRequest {
                source_dir: args.source,
                output_dir: args.out,
                application_id: args.app_id,
                vendor_id: args.vendor_id,
                application_version: args.version,
                release_sequence: args.sequence,
                execution_requirements: ExecutionRequirements {
                    schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
                    entrypoint: args.entrypoint,
                    simulation_policy: sim_policy,
                    requires_attestation: args.requires_attestation,
                    min_memory_mb: args.min_memory_mb,
                    network_isolated: args.network_isolated,
                    oci_profile: None,
                },
            };

            let use_v2 = args.v2
                || args.seal
                || args.sbom.is_some()
                || args.local_file_inventory
                || args.provenance_key.is_some();

            let summary = if use_v2 {
                eprintln!(
                    "[{SIMULATED_MARKER}] Packaging NSEP v0.2 capsule (sealed={}, sbom={}, provenance={}).",
                    args.seal,
                    args.sbom.is_some() || args.local_file_inventory,
                    args.provenance_key.is_some(),
                );
                let recipients = if args.seal {
                    let ts_path = args.trust_store.as_ref().ok_or_else(|| {
                        NsepError::SealingError(
                            "--seal requires --trust-store containing authorized active Enterprise recipient keys"
                                .to_string(),
                        )
                    })?;
                    let locked_store = TrustStore::open_locked(ts_path)?;
                    let store = locked_store.store();
                    if args.recipient_key_ids.is_empty() && args.recipient_enterprise.is_none() {
                        return Err(NsepError::SealingError(
                            "--seal requires explicit --recipient-key-id or --recipient-enterprise selection"
                                .to_string(),
                        ));
                    }
                    let mut selected = Vec::new();
                    for rid in &args.recipient_key_ids {
                        let rec = store
                            .recipients
                            .iter()
                            .find(|r| &r.key_id == rid)
                            .ok_or_else(|| {
                                NsepError::TrustViolation(format!(
                                    "recipient key_id `{rid}` not found in TrustStore"
                                ))
                            })?;
                        if rec.domain != TrustDomain::Enterprise {
                            return Err(NsepError::TrustViolation(format!(
                                "recipient `{rid}` belongs to non-Enterprise domain {:?}",
                                rec.domain
                            )));
                        }
                        if !matches!(rec.status, RecipientKeyStatus::Active) {
                            return Err(NsepError::TrustViolation(format!(
                                "recipient `{rid}` is revoked and cannot be targeted"
                            )));
                        }
                        selected.push(rec.clone());
                    }
                    if let Some(ent_id) = &args.recipient_enterprise {
                        let active = store.active_recipients_for(Some(ent_id))?;
                        if active.is_empty() {
                            return Err(NsepError::TrustViolation(format!(
                                "no active recipient keys registered for enterprise `{ent_id}`"
                            )));
                        }
                        for rec in active {
                            if !selected.iter().any(|s| s.key_id == rec.key_id) {
                                selected.push(rec);
                            }
                        }
                    }
                    selected
                } else {
                    if !args.recipient_key_ids.is_empty() || args.recipient_enterprise.is_some() {
                        return Err(NsepError::SealingError(
                            "--recipient-key-id / --recipient-enterprise require --seal"
                                .to_string(),
                        ));
                    }
                    Vec::new()
                };

                let limits = ResourceLimits::default();
                let sbom_mode = if let Some(sbom_path) = &args.sbom {
                    let bytes = read_sbom_file_bounded(sbom_path, &limits)?;
                    PackSbomMode::Provided {
                        bytes,
                        completeness: args.sbom_completeness.into(),
                    }
                } else if args.local_file_inventory {
                    PackSbomMode::LocalFileInventory
                } else {
                    PackSbomMode::None
                };

                let prov_signer = match &args.provenance_key {
                    Some(p) => Some(LocalSoftwareKeyProvider::load_from_path(p)?),
                    None => None,
                };
                let inv_id = args
                    .invocation_id
                    .unwrap_or_else(|| format!("oort-pkg-seq-{}", base.release_sequence));
                let prov_cfg = prov_signer.as_ref().map(|signer| PackProvenanceConfig {
                    signer,
                    build_type: args.build_type.clone(),
                    builder_id: args.builder_id.clone(),
                    invocation_id: inv_id,
                    resolved_dependencies: Vec::new(),
                });

                let req_v2 = PackV2Request {
                    base,
                    sealing_enabled: args.seal,
                    recipients,
                    sbom: sbom_mode,
                    provenance: prov_cfg,
                };
                pack_capsule_v2(&req_v2, &key)?
            } else {
                eprintln!(
                    "[{SIMULATED_MARKER}] Packaging integrity-protected & signed NSEP v0.1 capsule (simulation_policy={sim_policy:?}, requires_attestation={}, network_isolated={}, min_memory_mb={}).",
                    base.execution_requirements.requires_attestation,
                    base.execution_requirements.network_isolated,
                    base.execution_requirements.min_memory_mb
                );
                pack_capsule(&base, &key)?
            };
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::Inspect(args) => {
            let inspected = inspect_path_strict(&args.path)?;
            println!("{}", serde_json::to_string_pretty(&inspected)?);
            Ok(())
        }
        Commands::Verify(args) => {
            let locked_store = TrustStore::open_locked(&args.trust_store)?;
            let target_id = args
                .target_identity
                .as_ref()
                .map(|p| EnclaveInstanceIdentity::load_public_from_path(p))
                .transpose()?;
            if args.require_approval && target_id.is_none() {
                return Err(NsepError::ApprovalRequired(
                    "oort-pkg verify --require-approval requires --target-identity to verify enclave-bound EnterpriseApproval"
                        .to_string(),
                ));
            }
            let recipient_prov = args
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let policy = OfflineVerificationPolicy {
                require_approval: args.require_approval,
                require_sealed: args.require_sealed,
                require_sbom: args.require_sbom,
                require_vendor_attested_sbom: args.require_vendor_attested_sbom,
                require_provenance: args.require_provenance,
                allow_vendor_release_key_for_provenance: args.allow_vendor_release_provenance,
                require_recipient_unwrap: recipient_prov.is_some(),
            };
            let verified = verify_capsule_with_policy(
                &args.capsule,
                locked_store.store(),
                target_id.as_ref(),
                recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn nsep_core::providers::RecipientKeyProvider),
                &policy,
                &ResourceLimits::default(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "protocol_version": verified.protocol_version(),
                    "sealing_mode": verified.sealing_mode,
                    "capsule_digest": verified.capsule_digest,
                    "application_id": verified.manifest.application_id,
                    "vendor_id": verified.manifest.vendor_id,
                    "application_version": verified.manifest.application_version,
                    "release_sequence": verified.manifest.release_sequence,
                    "payload_count": verified.manifest_v2.as_ref().map_or(verified.manifest.payloads.len(), |v2| {
                        if v2.sealed_payloads.is_empty() { v2.payloads.len() } else { v2.sealed_payloads.len() }
                    }),
                    "vendor_signers": verified.vendor_signers.iter().map(|s| &s.key_id).collect::<Vec<_>>(),
                    "enterprise_approvals": verified.verified_approvals.len(),
                    "legacy_unbound_approvals": verified.legacy_unbound_approvals.len(),
                    "verification_report": verified.verification_report,
                }))?
            );
            Ok(())
        }
        Commands::Receipt(cmd) => match cmd.action {
            ReceiptSubcommand::Verify(args) => {
                let locked_store = TrustStore::open_locked(&args.trust_store)?;
                let opts = ReceiptVerifyOptions {
                    expected_vendor_id: args.vendor_id,
                    expected_capsule_digest: args.capsule_digest,
                    expected_min_seq_start: args.min_seq_start,
                };
                let verified = verify_signed_receipt(&args.receipt, locked_store.store(), &opts)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": true,
                        "notice": format!("{SIMULATED_MARKER}: receipt attests synthetic demonstration usage"),
                        "receipt": verified.receipt,
                        "signers": verified.signers.iter().map(|s| &s.key_id).collect::<Vec<_>>(),
                    }))?
                );
                Ok(())
            }
        },
        Commands::Repository(cmd) => run_repository_command(cmd),
    }
}

fn load_public_tuf_key_entry(
    path: &Path,
    limits: &ResourceLimits,
) -> nsep_core::error::Result<(String, TufKeyRecord)> {
    if let Ok(pub_exp) = TufPublicKeyExport::load_from_path(path, limits) {
        return Ok((pub_exp.key_id, pub_exp.key));
    }
    let key = LocalSoftwareTufKey::load_from_path(path)?;
    Ok((key.key_id().to_string(), key.public_key_record().clone()))
}

fn build_key_dict_and_role(
    paths: &[PathBuf],
    threshold: u32,
    all_keys: &mut BTreeMap<String, TufKeyRecord>,
    limits: &ResourceLimits,
) -> nsep_core::error::Result<TufRoleDefinition> {
    let mut keyids = Vec::with_capacity(paths.len());
    for p in paths {
        let (kid, rec) = load_public_tuf_key_entry(p, limits)?;
        if let Some(existing) = all_keys.get(&kid) {
            if existing != &rec {
                return Err(NsepError::TufInvalid(format!(
                    "conflicting public key definition for keyid `{kid}`"
                )));
            }
        }
        all_keys.insert(kid.clone(), rec);
        keyids.push(kid);
    }
    Ok(TufRoleDefinition { threshold, keyids })
}

fn role_def_from_root<'a>(
    root: &'a TufRootMetadata,
    role: &str,
) -> nsep_core::error::Result<&'a TufRoleDefinition> {
    match role {
        "root" => Ok(&root.roles.root),
        "targets" => Ok(&root.roles.targets),
        "snapshot" => Ok(&root.roles.snapshot),
        "timestamp" => Ok(&root.roles.timestamp),
        other => Err(NsepError::TufInvalid(format!(
            "cannot infer top-level role keys for `{other}` from root metadata"
        ))),
    }
}

fn run_repository_command(cmd: RepositoryCommand) -> nsep_core::error::Result<()> {
    let limits = ResourceLimits::default();
    match cmd.action {
        RepositorySubcommand::Keygen(args) => {
            eprintln!(
                "[{SIMULATED_MARKER}] Generating local software TUF signing key (`0o600`, no HSM)."
            );
            let key = LocalSoftwareTufKey::generate(&args.entity_id, &args.role)?;
            key.save_to_path(&args.out)?;
            if let Some(pub_out) = &args.public_out {
                let pub_exp = TufPublicKeyExport::from_signing_key(&key)?;
                pub_exp.save_to_path(pub_out, args.overwrite)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "notice": SIMULATED_MARKER,
                    "key_id": key.key_id(),
                    "entity_id": key.entity_id(),
                    "role_hint": key.role_hint(),
                    "key_type": key.public_key_record().keytype,
                    "scheme": key.public_key_record().scheme,
                    "key_file": args.out,
                    "public_key_file": args.public_out,
                }))?
            );
            Ok(())
        }
        RepositorySubcommand::Init(args) => {
            let mut keys = BTreeMap::new();
            let root_role =
                build_key_dict_and_role(&args.root_keys, args.root_threshold, &mut keys, &limits)?;
            let targets_role = build_key_dict_and_role(
                &args.targets_keys,
                args.targets_threshold,
                &mut keys,
                &limits,
            )?;
            let snapshot_role = build_key_dict_and_role(
                &args.snapshot_keys,
                args.snapshot_threshold,
                &mut keys,
                &limits,
            )?;
            let timestamp_role = build_key_dict_and_role(
                &args.timestamp_keys,
                args.timestamp_threshold,
                &mut keys,
                &limits,
            )?;
            let summary = init_offline_tuf_repository(
                &args.repo_dir,
                &VendorRepoInitRequest {
                    repository_id: args.repo_id,
                    vendor_id: args.vendor_id,
                    consistent_snapshot: args.consistent_snapshot,
                    keys,
                    root_role,
                    targets_role,
                    snapshot_role,
                    timestamp_role,
                    initial_expires_iso8601: args.expires,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        RepositorySubcommand::Inspect(args) => {
            let report = inspect_vendor_tuf_repository(&args.repo_dir)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RepositorySubcommand::Targets(tcmd) => match tcmd.action {
            RepoTargetsSubcommand::Add(args) => {
                let summary = if let Some(file_path) = args.source.file {
                    let tp = args.target_path.as_deref().ok_or_else(|| {
                        NsepError::TufInvalid(
                            "repository targets add --file requires `--target-path`".to_string(),
                        )
                    })?;
                    add_file_target_to_repo(&args.repo_dir, &file_path, tp, None, &limits)?
                } else if let Some(cap_dir) = args.source.capsule_dir {
                    let ts_path = args.trust_store.as_ref().ok_or_else(|| {
                        NsepError::TrustViolation(
                            "repository targets add --capsule-dir requires `--trust-store` to verify vendor authenticity before publication"
                                .to_string(),
                        )
                    })?;
                    let locked_ts = TrustStore::open_locked(ts_path)?;
                    add_capsule_bundle_target_to_repo(
                        &args.repo_dir,
                        &cap_dir,
                        locked_ts.store(),
                        args.target_path.as_deref(),
                        &limits,
                    )?
                } else {
                    return Err(NsepError::TufInvalid(
                        "either --file or --capsule-dir is required".to_string(),
                    ));
                };
                println!("{}", serde_json::to_string_pretty(&summary)?);
                Ok(())
            }
            RepoTargetsSubcommand::Remove(args) => {
                let removed = remove_target_from_repo(&args.repo_dir, &args.target_path)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "target_path": args.target_path,
                        "removed": removed,
                    }))?
                );
                Ok(())
            }
        },
        RepositorySubcommand::Metadata(mcmd) => match mcmd.action {
            RepoMetadataSubcommand::Prepare(args) => {
                let (updated_keys, updated_roles) = if args.role == "root"
                    && (!args.root_keys.is_empty() || args.root_threshold.is_some())
                {
                    let cur_root = read_vendor_tuf_root_definition(&args.repo_dir)?;
                    let new_thresh = args.root_threshold.unwrap_or(cur_root.roles.root.threshold);
                    let mut new_keys = cur_root.keys.clone();
                    let new_root_role = if args.root_keys.is_empty() {
                        TufRoleDefinition {
                            threshold: new_thresh,
                            keyids: cur_root.roles.root.keyids.clone(),
                        }
                    } else {
                        // Retain active non-root keys while replacing root key IDs cleanly.
                        let non_root_kids: BTreeSet<&str> = cur_root
                            .roles
                            .targets
                            .keyids
                            .iter()
                            .chain(cur_root.roles.snapshot.keyids.iter())
                            .chain(cur_root.roles.timestamp.keyids.iter())
                            .map(String::as_str)
                            .collect();
                        new_keys.retain(|k, _| non_root_kids.contains(k.as_str()));
                        build_key_dict_and_role(
                            &args.root_keys,
                            new_thresh,
                            &mut new_keys,
                            &limits,
                        )?
                    };
                    let mut roles = cur_root.roles;
                    roles.root = new_root_role;
                    (Some(new_keys), Some(roles))
                } else {
                    (None, None)
                };
                let targets_bytes = args
                    .targets_signed
                    .as_ref()
                    .map(|p| read_tuf_json_file_bounded(p, &limits))
                    .transpose()?;
                let snapshot_bytes = args
                    .snapshot_signed
                    .as_ref()
                    .map(|p| read_tuf_json_file_bounded(p, &limits))
                    .transpose()?;
                let raw = prepare_vendor_role_metadata_with_refs(
                    &args.repo_dir,
                    &args.role,
                    args.expires.as_deref(),
                    args.bump_version,
                    updated_keys,
                    updated_roles,
                    targets_bytes.as_deref(),
                    snapshot_bytes.as_deref(),
                )?;
                write_tuf_public_json_file(&args.out, &raw, args.overwrite)?;
                let digest = canonical_payload_digest_of_signed(&raw)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "prepared": true,
                        "role": args.role,
                        "out": args.out,
                        "canonical_payload_sha256": digest,
                    }))?
                );
                Ok(())
            }
            RepoMetadataSubcommand::SignRequest(args) => {
                let raw_role = read_tuf_json_file_bounded(&args.role_file, &limits)?;
                let val: serde_json::Value = serde_json::from_slice(&raw_role)?;
                let signed_val = val.get("signed").unwrap_or(&val);
                let role_name = signed_val
                    .get("_type")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| NsepError::TufInvalid("role file missing `_type`".into()))?
                    .to_string();

                let mut keyids = args.authorized_key_ids.clone();
                for pk in &args.public_keys {
                    let (kid, _) = load_public_tuf_key_entry(pk, &limits)?;
                    if !keyids.contains(&kid) {
                        keyids.push(kid);
                    }
                }
                let threshold = if let Some(prior_path) = &args.prior_root {
                    if role_name != "root" {
                        return Err(NsepError::TufInvalid(
                            "--prior-root is valid only when signing rotated `root` metadata"
                                .to_string(),
                        ));
                    }
                    let prior_raw = read_tuf_json_file_bounded(prior_path, &limits)?;
                    let prior = parse_signed_tuf_json::<TufRootMetadata>(&prior_raw, "prior_root")?;
                    let next_root: TufRootMetadata = serde_json::from_value(signed_val.clone())?;
                    if keyids.is_empty() {
                        let mut seen = BTreeSet::new();
                        for k in prior
                            .typed
                            .roles
                            .root
                            .keyids
                            .iter()
                            .chain(next_root.roles.root.keyids.iter())
                        {
                            if seen.insert(k.as_str()) {
                                keyids.push(k.clone());
                            }
                        }
                    }
                    args.threshold.unwrap_or(next_root.roles.root.threshold)
                } else if !keyids.is_empty() {
                    args.threshold.unwrap_or(1)
                } else if let Some(repo_dir) = &args.repo_dir {
                    let root = read_vendor_tuf_root_definition(repo_dir)?;
                    let def = role_def_from_root(&root, &role_name)?;
                    keyids = def.keyids.clone();
                    args.threshold.unwrap_or(def.threshold)
                } else if role_name == "root" {
                    let root: TufRootMetadata = serde_json::from_value(signed_val.clone())?;
                    keyids = root.roles.root.keyids;
                    args.threshold.unwrap_or(root.roles.root.threshold)
                } else {
                    return Err(NsepError::TufInvalid(
                        "sign-request requires `--repo-dir`, `--prior-root`, `--public-key`, or `--authorized-key-id`"
                            .to_string(),
                    ));
                };

                let req = prepare_tuf_signing_request(
                    args.repo_id.as_deref(),
                    &raw_role,
                    threshold,
                    &keyids,
                )?;
                let req_bytes = serde_json::to_vec_pretty(&req)?;
                write_tuf_public_json_file(&args.out, &req_bytes, args.overwrite)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": req.simulated_notice,
                        "role": req.role,
                        "version": req.version,
                        "threshold": req.threshold,
                        "authorized_key_ids": req.authorized_key_ids,
                        "canonical_payload_sha256": req.canonical_payload_sha256,
                        "out": args.out,
                    }))?
                );
                Ok(())
            }
            RepoMetadataSubcommand::Sign(args) => {
                let req_raw = read_tuf_json_file_bounded(&args.request, &limits)?;
                let req: TufSigningRequest = serde_json::from_slice(&req_raw)?;
                let key = LocalSoftwareTufKey::load_from_path(&args.key)?;
                let frag = sign_tuf_request_with_key(&req, &key, args.require_role_match)?;
                let frag_bytes = serde_json::to_vec_pretty(&frag)?;
                write_tuf_public_json_file(&args.out, &frag_bytes, args.overwrite)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "signed": true,
                        "role": frag.role,
                        "version": frag.version,
                        "key_id": frag.key_id,
                        "canonical_payload_sha256": frag.canonical_payload_sha256,
                        "out": args.out,
                    }))?
                );
                Ok(())
            }
            RepoMetadataSubcommand::CollectSignatures(args) => {
                let raw_role = read_tuf_json_file_bounded(&args.role_file, &limits)?;
                let mut frags: Vec<TufDetachedSignature> =
                    Vec::with_capacity(args.sig_fragments.len());
                for fp in &args.sig_fragments {
                    let fraw = read_tuf_json_file_bounded(fp, &limits)?;
                    let frag: TufDetachedSignature = serde_json::from_slice(&fraw)?;
                    frags.push(frag);
                }
                let signed_bytes = if let Some(prior_path) = &args.prior_root {
                    let prior_raw = read_tuf_json_file_bounded(prior_path, &limits)?;
                    let prior = parse_signed_tuf_json::<TufRootMetadata>(&prior_raw, "prior_root")?;
                    collect_tuf_rotated_root_signatures(
                        &prior.typed.keys,
                        &prior.typed.roles.root.keyids,
                        prior.typed.roles.root.threshold,
                        &raw_role,
                        &frags,
                    )?
                } else {
                    let val: serde_json::Value = serde_json::from_slice(&raw_role)?;
                    let signed_val = val.get("signed").unwrap_or(&val);
                    let role_name = signed_val
                        .get("_type")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| NsepError::TufInvalid("role file missing `_type`".into()))?
                        .to_string();

                    let (auth_keys, auth_ids, threshold) = if !args.public_keys.is_empty() {
                        let mut kmap = BTreeMap::new();
                        let def = build_key_dict_and_role(
                            &args.public_keys,
                            args.threshold.unwrap_or(1),
                            &mut kmap,
                            &limits,
                        )?;
                        (kmap, def.keyids, def.threshold)
                    } else if let Some(root_path) = &args.root {
                        let root_raw = read_tuf_json_file_bounded(root_path, &limits)?;
                        let root = parse_signed_tuf_json::<TufRootMetadata>(&root_raw, "root")?;
                        let def = role_def_from_root(&root.typed, &role_name)?.clone();
                        (root.typed.keys, def.keyids, def.threshold)
                    } else if let Some(repo_dir) = &args.repo_dir {
                        let root = read_vendor_tuf_root_definition(repo_dir)?;
                        let def = role_def_from_root(&root, &role_name)?.clone();
                        (root.keys, def.keyids, def.threshold)
                    } else if role_name == "root" {
                        let root: TufRootMetadata = serde_json::from_value(signed_val.clone())?;
                        (root.keys, root.roles.root.keyids, root.roles.root.threshold)
                    } else {
                        return Err(NsepError::TufInvalid(
                            "collect-signatures requires `--root`, `--repo-dir`, `--prior-root`, or `--public-key`"
                                .to_string(),
                        ));
                    };
                    collect_tuf_detached_signatures(
                        &raw_role, &auth_keys, &auth_ids, threshold, &frags,
                    )?
                };
                write_tuf_public_json_file(&args.out, &signed_bytes, args.overwrite)?;
                let digest = canonical_payload_digest_of_signed(&signed_bytes)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "collected": true,
                        "out": args.out,
                        "canonical_payload_sha256": digest,
                    }))?
                );
                Ok(())
            }
            RepoMetadataSubcommand::Verify(args) => {
                let raw = read_tuf_json_file_bounded(&args.file, &limits)?;
                let parsed = parse_signed_tuf_json::<serde_json::Value>(&raw, "metadata")?;
                let role_name = parsed
                    .typed
                    .get("_type")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| NsepError::TufInvalid("signed object missing `_type`".into()))?
                    .to_string();
                let root_meta = if let Some(root_path) = &args.root {
                    let r_raw = read_tuf_json_file_bounded(root_path, &limits)?;
                    parse_signed_tuf_json::<TufRootMetadata>(&r_raw, "root")?.typed
                } else if let Some(repo_dir) = &args.repo_dir {
                    read_vendor_tuf_root_definition(repo_dir)?
                } else if role_name == "root" {
                    parse_signed_tuf_json::<TufRootMetadata>(&raw, "root")?.typed
                } else {
                    return Err(NsepError::TufInvalid(
                        "metadata verify requires `--root` or `--repo-dir` for non-root roles"
                            .to_string(),
                    ));
                };
                let def = role_def_from_root(&root_meta, &role_name)?;
                verify_parsed_signatures(
                    &role_name,
                    &parsed,
                    def.threshold,
                    &def.keyids,
                    &root_meta.keys,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "outcome": RepositoryOutcomeKind::Verified.as_str(),
                        "verified": true,
                        "role": role_name,
                        "signature_count": parsed.signatures.len(),
                        "threshold": def.threshold,
                    }))?
                );
                Ok(())
            }
        },
        RepositorySubcommand::Publish(args) => {
            let args = *args;
            let load_keys =
                |paths: &[PathBuf]| -> nsep_core::error::Result<Vec<LocalSoftwareTufKey>> {
                    paths
                        .iter()
                        .map(|p| LocalSoftwareTufKey::load_from_path(p))
                        .collect()
                };
            let root_owned = load_keys(&args.root_keys)?;
            let prior_root_owned = load_keys(&args.prior_root_keys)?;
            let targets_owned = load_keys(&args.targets_keys)?;
            let snapshot_owned = load_keys(&args.snapshot_keys)?;
            let timestamp_owned = load_keys(&args.timestamp_keys)?;
            let r_refs: Vec<&LocalSoftwareTufKey> = root_owned.iter().collect();
            let pr_refs: Vec<&LocalSoftwareTufKey> = prior_root_owned.iter().collect();
            let t_refs: Vec<&LocalSoftwareTufKey> = targets_owned.iter().collect();
            let s_refs: Vec<&LocalSoftwareTufKey> = snapshot_owned.iter().collect();
            let ts_refs: Vec<&LocalSoftwareTufKey> = timestamp_owned.iter().collect();

            let mut pre_signed = BTreeMap::new();
            for (role, opt) in [
                ("root", args.root_signed),
                ("targets", args.targets_signed),
                ("snapshot", args.snapshot_signed),
                ("timestamp", args.timestamp_signed),
            ] {
                if let Some(p) = opt {
                    pre_signed.insert(role.to_string(), read_tuf_json_file_bounded(&p, &limits)?);
                }
            }
            let summary: VendorPublishSummary = publish_vendor_tuf_repository(
                &args.repo_dir,
                &PublishRepoCredentials {
                    root_keys: &r_refs,
                    prior_root_keys: &pr_refs,
                    targets_keys: &t_refs,
                    snapshot_keys: &s_refs,
                    timestamp_keys: &ts_refs,
                    pre_signed_roles: pre_signed,
                    bump_versions: args.bump_versions,
                },
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        RepositorySubcommand::Verify(args) => {
            let bundle = if let Some(root_path) = &args.trusted_root {
                let root_raw = read_tuf_json_file_bounded(root_path, &limits)?;
                let clock = ManualTrustedTime::new(args.trusted_epoch_s);
                verify_offline_tuf_repository_with_trusted_root(
                    &root_raw,
                    &args.repo_dir,
                    &clock,
                    !args.skip_target_blobs,
                    &limits,
                )?
            } else if !args.skip_target_blobs {
                verify_published_vendor_tuf_repository(
                    &args.repo_dir,
                    args.trusted_epoch_s,
                    &limits,
                )?
            } else {
                let root_raw = read_tuf_json_file_bounded(
                    &args.repo_dir.join("metadata").join("1.root.json"),
                    &limits,
                )?;
                let clock = ManualTrustedTime::new(args.trusted_epoch_s);
                verify_offline_tuf_repository_with_trusted_root(
                    &root_raw,
                    &args.repo_dir,
                    &clock,
                    false,
                    &limits,
                )?
            };
            let targets: Vec<serde_json::Value> = bundle
                .list_all_targets()
                .into_iter()
                .map(|(path, role, desc)| {
                    serde_json::json!({
                        "target_path": path,
                        "signing_role": role,
                        "length": desc.length,
                        "hashes": desc.hashes,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": RepositoryOutcomeKind::Verified.as_str(),
                    "verified": true,
                    "root_version": bundle.root.version,
                    "targets_version": bundle.targets.version,
                    "snapshot_version": bundle.snapshot.version,
                    "timestamp_version": bundle.timestamp.version,
                    "consistent_snapshot": bundle.root.consistent_snapshot,
                    "update_start_epoch_s": bundle.update_start_clock.epoch_s,
                    "target_count": targets.len(),
                    "targets": targets,
                }))?
            );
            Ok(())
        }
    }
}
