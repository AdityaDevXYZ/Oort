//! `oort-cp`: Enterprise-side air-gapped control plane CLI for OORT (NSEP v0.1).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use nsep_core::assurance::{
    inspect_assurance_evidence_path, verify_assurance_evidence_path, AssuranceVerifyExpectations,
};
use nsep_core::capsule::{
    approve_capsule, approve_capsule_for_local_enclave_at_trust_store_path,
    ensure_existing_dir_nofollow, inspect_path_strict,
    verify_capsule_for_local_enclave_with_policy_at_trust_store_path, verify_capsule_with_policy,
    OfflineVerificationPolicy,
};
use nsep_core::control_plane::{
    assess_capsule_vulnerabilities_at_trust_store_path,
    configure_enclave_policy_mode_at_trust_store_path,
    deploy_for_local_enclave_with_options_at_trust_store_path,
    evaluate_capsule_against_enclave_policy_at_trust_store_path,
    export_assurance_evidence_at_trust_store_path,
    generate_signed_assurance_evidence_at_trust_store_path,
    import_capsule_to_local_enclave_with_options_at_trust_store_path,
    import_vulnerability_feed_at_trust_store_path, install_policy_bundle_at_trust_store_path,
    list_assurance_evidence_at_trust_store_path, list_installed_policies_at_trust_store_path,
    list_installed_vulnerability_feeds_at_trust_store_path,
    recover_local_enclave_runtime_and_orphans_at_trust_store_path,
    show_active_policy_at_trust_store_path,
    update_for_local_enclave_with_options_at_trust_store_path, ControlPlaneOptions,
};
use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::metering::{
    export_local_enclave_signed_receipt_at_trust_store_path, recover_local_enclave_metering,
    verify_signed_receipt, ReceiptVerifyOptions,
};
use nsep_core::oci_runtime::{
    HostCapabilityProbe, HostCapabilityStatus, OciCgroupManager, OciRuntimeAdapter,
    OciRuntimeAdapterConfig, OciRuntimeKind, OrphanRecoveryDisposition, ProbeConfig,
    RuntimeBinaryConfig,
};
use nsep_core::policy::{
    inspect_policy_bundle_path, pack_policy_bundle_to_path, verify_policy_bundle_path,
    PackPolicyBundleRequest, PolicyEnforcementMode,
};
use nsep_core::providers::{
    EnclaveIdentityProvider, EnclaveInstanceIdentity, KeyCustodyProvider,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
    LocalSoftwareRecipientKeyProvider, RecipientKeyProvider, SimulatedWorkloadRuntime,
    WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::tuf_repo::{
    bootstrap_trusted_root_at_trust_store_path, export_verified_tuf_target_at_trust_store_path,
    import_tuf_target_into_nsep_enclave_at_trust_store_path, inspect_offline_tuf_repository,
    inspect_trusted_enclave_tuf_state_at_trust_store_path, list_verified_tuf_targets,
    read_tuf_json_file_bounded, update_enclave_tuf_repository_at_trust_store_path,
    verify_enclave_tuf_source_at_trust_store_path, verify_offline_tuf_repository_with_trusted_root,
    ManualTrustedTime, RepositoryOutcomeKind,
};
use nsep_core::vulnerability::{
    inspect_vulnerability_feed_path, pack_vulnerability_feed_from_records_file,
    verify_vulnerability_feed_path, PackVulnFeedRequest,
};
use nsep_core::SIMULATED_MARKER;

#[derive(Debug, Parser)]
#[command(
    name = "oort-cp",
    version,
    about = "OORT Air-Gapped Enterprise Control Plane CLI (NSEP v0.1 / v0.2)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a local software Enterprise key (SIMULATED - NOT FOR PRODUCTION).
    Keygen(KeygenArgs),
    /// Manage the local OORT enclave instance cryptographic identity (SIMULATED - NOT FOR PRODUCTION).
    Identity(IdentityCommand),
    /// Inspect a Sealed Capsule directory or DSSE envelope as human-readable JSON.
    Inspect(InspectArgs),
    /// Verify a Sealed Capsule offline against a local TrustStore.
    Verify(VerifyArgs),
    /// Verify offline and import a Sealed Capsule into the local enclave directory.
    Import(ImportArgs),
    /// Sign an EnterpriseApproval authorization artifact for a verified capsule.
    Approve(ApproveArgs),
    /// Verify dual-authority approval + simulated attestation, deploy demo workload, and meter usage.
    Deploy(DeployArgs),
    /// Offline usage ledger and receipt export commands.
    Usage(UsageCommand),
    /// Offline receipt verification commands.
    Receipt(ReceiptCommand),
    /// Verify and activate a non-downgrade disconnected capsule update.
    Update(UpdateArgs),
    /// Host prerequisite probing and pinned OCI runtime verification commands (Phase 2-A).
    Runtime(RuntimeCommand),
    /// Manage Enterprise HPKE recipient decryption keys registered in TrustStore (Phase 2-B).
    Recipient(RecipientCommand),
    /// Offline Enterprise OPA/Rego policy bundle creation, verification, installation, and evaluation (Phase 2-D).
    Policy(PolicyCommand),
    /// Offline OSV vulnerability feed management and SBOM intelligence commands (Phase 2-D).
    Vulnerability(VulnerabilityCommand),
    /// Signed Enterprise Assurance Evidence Bundle generation, verification, inspection, and export (Phase 2-D).
    Assurance(AssuranceCommand),
    /// Standards-based offline TUF v1.0.37 repository trust bootstrap, verification, update, target export, and NSEP import (Phase 3-A).
    Repository(RepositoryCommand),
}

#[derive(Debug, Args)]
struct RepositoryCommand {
    #[command(subcommand)]
    action: RepositorySubcommand,
}

#[derive(Debug, Subcommand)]
enum RepositorySubcommand {
    /// Bootstrap initial out-of-band trusted TUF Root metadata into enclave storage.
    Trust(RepoTrustArgs),
    /// Inspect an unverified offline source TUF repository directory (`outcome: indeterminate`).
    Inspect(RepoSourceInspectArgs),
    /// Verify an offline source TUF repository against a trusted Root or bootstrapped enclave without mutating enclave state.
    Verify(RepoSourceVerifyArgs),
    /// Verify and WAL-commit offline TUF repository metadata updates into enclave storage.
    Update(RepoUpdateArgs),
    /// List targets currently verified and non-expired inside enclave TUF state.
    ListTargets(RepoListTargetsArgs),
    /// Verify and safely export a single TUF target artifact to disk without symlinks or partial writes.
    ExportTarget(RepoExportTargetArgs),
    /// Verify an offline TUF target capsule bundle and hand it off to NSEP import + Phase 2-B/C/D policy pipeline.
    Import(RepoImportTargetArgs),
    /// Inspect persisted enclave TUF metadata versions, trusted clock floor, and recover pending WAL if present.
    ShowState(RepoShowStateArgs),
}

#[derive(Debug, Args)]
struct RepoTrustArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Optional offline TrustStore JSON path for global lock consistency.
    #[arg(long)]
    trust_store: Option<PathBuf>,
    /// Logical repository identifier (safe filename segment).
    #[arg(long)]
    repo_id: String,
    /// Path to out-of-band trusted initial TUF Root JSON file (`1.root.json` or current root).
    #[arg(long)]
    root: PathBuf,
    /// Optional explicit SHA-256 hex digest pinning the exact trusted root bytes.
    #[arg(long)]
    expected_root_sha256: Option<String>,
}

#[derive(Debug, Args)]
struct RepoSourceInspectArgs {
    /// Offline vendor TUF transfer repository directory.
    source_repo: PathBuf,
    /// Optional out-of-band trusted Root JSON file to inspect with verification (`outcome: verified` / `expired` / `invalid`).
    #[arg(long)]
    trusted_root: Option<PathBuf>,
    /// Optional explicit offline trusted epoch seconds when verifying alongside `--trusted-root`.
    #[arg(long, requires = "trusted_root")]
    trusted_epoch_s: Option<u64>,
}

#[derive(Debug, Args)]
struct RepoSourceVerifyArgs {
    /// Offline vendor TUF transfer repository directory.
    #[arg(long)]
    source_repo: PathBuf,
    /// Out-of-band trusted Root JSON file (mutually exclusive with `--enclave-dir`).
    #[arg(
        long,
        conflicts_with = "enclave_dir",
        required_unless_present = "enclave_dir"
    )]
    trusted_root: Option<PathBuf>,
    /// Bootstrapped enterprise enclave state root (uses persisted trusted Root & rollback floors).
    #[arg(long, conflicts_with = "trusted_root", requires = "repo_id")]
    enclave_dir: Option<PathBuf>,
    /// Logical repository identifier inside `--enclave-dir`.
    #[arg(long)]
    repo_id: Option<String>,
    /// Optional offline TrustStore JSON path when locking enclave state.
    #[arg(long)]
    trust_store: Option<PathBuf>,
    /// Explicit offline trusted epoch seconds (omitting fails closed as `indeterminate`; zero OS wall-clock fallback).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
    /// Verify metadata chain only without streaming target blobs on disk.
    #[arg(long, default_value_t = false)]
    skip_target_blobs: bool,
}

#[derive(Debug, Args)]
struct RepoUpdateArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Optional offline TrustStore JSON path.
    #[arg(long)]
    trust_store: Option<PathBuf>,
    /// Logical repository identifier.
    #[arg(long)]
    repo_id: String,
    /// Offline vendor TUF transfer repository directory.
    #[arg(long)]
    source_repo: PathBuf,
    /// Explicit offline trusted epoch seconds (omitting fails closed as `indeterminate`).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
}

#[derive(Debug, Args)]
struct RepoListTargetsArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Logical repository identifier.
    #[arg(long)]
    repo_id: String,
    /// Explicit offline trusted epoch seconds (omitting fails closed as `indeterminate`).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
}

#[derive(Debug, Args)]
struct RepoExportTargetArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Logical repository identifier.
    #[arg(long)]
    repo_id: String,
    /// Offline vendor TUF transfer repository directory containing target payloads.
    #[arg(long)]
    source_repo: PathBuf,
    /// Normalized POSIX target path declared in TUF `targets` / delegated role metadata.
    #[arg(long)]
    target: String,
    /// Local destination regular file path for verified target output.
    #[arg(long)]
    out: PathBuf,
    /// Explicitly allow atomic replacement if `--out` already exists as a regular file.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
    /// Explicit offline trusted epoch seconds (omitting fails closed as `indeterminate`).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
}

#[derive(Debug, Args)]
struct RepoImportTargetArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Logical repository identifier.
    #[arg(long)]
    repo_id: String,
    /// Offline vendor TUF transfer repository directory.
    #[arg(long)]
    source_repo: PathBuf,
    /// Normalized POSIX target path wrapping an `oort-capsule-bundle/v1` archive.
    #[arg(long)]
    target: String,
    #[command(flatten)]
    policy: PolicyCliArgs,
    #[command(flatten)]
    phase2d: Phase2dExecCliArgs,
}

#[derive(Debug, Args)]
struct RepoShowStateArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Logical repository identifier.
    #[arg(long)]
    repo_id: String,
}

#[derive(Debug, Clone, Args, Default)]
struct Phase2dExecCliArgs {
    /// Explicit offline trusted epoch seconds for expiration / feed freshness checks (OS wall clock is never trusted implicitly).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
    /// Optional `EnterpriseAssurance` private key JSON to emit a durable signed Assurance Evidence Bundle.
    #[arg(long)]
    assurance_key: Option<PathBuf>,
    /// Optional evidence ID prefix when generating signed Assurance Evidence Bundles.
    #[arg(long)]
    evidence_id_prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PolicyModeArg {
    Disabled,
    Enforced,
    StrictRequired,
}

impl From<PolicyModeArg> for PolicyEnforcementMode {
    fn from(value: PolicyModeArg) -> Self {
        match value {
            PolicyModeArg::Disabled => Self::Disabled,
            PolicyModeArg::Enforced => Self::Enforced,
            PolicyModeArg::StrictRequired => Self::StrictRequired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PolicyStageArg {
    Import,
    Verify,
    Deploy,
    Update,
    Manual,
}

impl PolicyStageArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Verify => "verify",
            Self::Deploy => "deploy",
            Self::Update => "update",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PolicyRuntimeModeArg {
    None,
    Simulated,
    Oci,
}

impl PolicyRuntimeModeArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Simulated => "simulated",
            Self::Oci => "oci",
        }
    }
}

#[derive(Debug, Args)]
struct PolicyCommand {
    #[command(subcommand)]
    action: PolicySubcommand,
}

#[derive(Debug, Subcommand)]
enum PolicySubcommand {
    /// Compile, validate, and DSSE-sign a Rego v1 policy file into a canonical policy bundle.
    Pack(PolicyPackArgs),
    /// Strictly validate and verify a signed policy bundle against a TrustStore.
    Validate(PolicyVerifyArgs),
    /// Verify a signed policy bundle against a TrustStore (alias for `validate`).
    Verify(PolicyVerifyArgs),
    /// Install a verified signed policy bundle atomically into `<enclave-dir>/policy/`.
    Install(PolicyInstallArgs),
    /// Configure enclave policy enforcement mode (`disabled`, `enforced`, `strict-required`).
    Configure(PolicyConfigureArgs),
    /// Inspect an offline policy bundle DSSE JSON structure safely without execution.
    Inspect(InspectArgs),
    /// List archived policy bundles and monotonic policy rollback floor in `--enclave-dir`.
    List(PolicyEnclaveArgs),
    /// Show the active verified policy bundle and enforcement posture on `--enclave-dir`.
    ShowActive(PolicyEnclaveArgs),
    /// Deterministically evaluate a verified capsule against enclave or explicit Rego policy.
    Evaluate(PolicyEvaluateArgs),
}

#[derive(Debug, Args)]
struct PolicyPackArgs {
    /// Path to OPA/Rego v1 `.rego` source file.
    #[arg(long)]
    policy: PathBuf,
    /// Stable bundle identifier.
    #[arg(long)]
    bundle_id: String,
    /// Semantic policy version string (e.g., `1.0.0`).
    #[arg(long)]
    policy_version: String,
    /// Monotonic policy sequence number (`>= 1`).
    #[arg(long)]
    sequence: u64,
    /// Owning enterprise entity identifier matching `EnterprisePolicy` TrustStore entry.
    #[arg(long)]
    enterprise_id: String,
    /// Rego package path (e.g., `oort.policy.v1`).
    #[arg(long, default_value = "oort.policy.v1")]
    package: String,
    /// Required top-level input keys before Rego rules pass (repeatable; e.g., `--required-input sbom`).
    #[arg(long = "required-input")]
    required_inputs: Vec<String>,
    /// Optional policy expiration timestamp (Unix epoch seconds under trusted clock).
    #[arg(long)]
    not_after_epoch_s: Option<u64>,
    /// Optional max allowed OSV feed age in seconds under trusted clock (`metadata.max_feed_age_s`).
    #[arg(long)]
    max_feed_age_s: Option<u64>,
    /// Additional bounded `KEY=VAL` metadata entries (repeatable).
    #[arg(long = "metadata")]
    metadata: Vec<String>,
    /// Path to `EnterprisePolicy` private key JSON.
    #[arg(long)]
    key: PathBuf,
    /// Output DSSE `.json` policy bundle path.
    #[arg(long)]
    out: PathBuf,
    /// Allow atomic replacement if `--out` already exists as a regular non-symlink file.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct PolicyVerifyArgs {
    /// Path to signed policy bundle `.dsse.json`.
    bundle: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional expected enterprise entity identifier.
    #[arg(long)]
    enterprise_id: Option<String>,
}

#[derive(Debug, Args)]
struct PolicyInstallArgs {
    /// Path to signed policy bundle `.dsse.json`.
    bundle: PathBuf,
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    /// Optional policy posture update after install (`enforced` or `strict-required`).
    #[arg(long, value_enum)]
    mode: Option<PolicyModeArg>,
}

#[derive(Debug, Args)]
struct PolicyConfigureArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    /// Target enforcement mode (`disabled`, `enforced`, or `strict-required`).
    #[arg(long, value_enum)]
    mode: PolicyModeArg,
}

#[derive(Debug, Args)]
struct PolicyEnclaveArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
}

#[derive(Debug, Args)]
struct PolicyEvaluateArgs {
    /// Capsule directory to verify and evaluate against policy.
    capsule: PathBuf,
    /// Local enclave directory providing active installed policy and vulnerability feed.
    #[arg(long)]
    enclave_dir: Option<PathBuf>,
    /// Explicit signed policy bundle `.dsse.json` (dry-run alternative to enclave active policy).
    #[arg(long)]
    policy_bundle: Option<PathBuf>,
    /// Explicit signed vulnerability feed `.dsse.json` to combine with `--policy-bundle`.
    #[arg(long)]
    feed: Option<PathBuf>,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    /// Lifecycle stage reported in `input.stage`.
    #[arg(long, value_enum, default_value_t = PolicyStageArg::Manual)]
    stage: PolicyStageArg,
    /// Runtime posture reported in `input.runtime_mode`.
    #[arg(long, value_enum, default_value_t = PolicyRuntimeModeArg::None)]
    runtime_mode: PolicyRuntimeModeArg,
    #[command(flatten)]
    verification_policy: PolicyCliArgs,
    #[command(flatten)]
    phase2d: Phase2dExecCliArgs,
}

#[derive(Debug, Args)]
struct VulnerabilityCommand {
    #[command(subcommand)]
    action: VulnerabilitySubcommand,
}

#[derive(Debug, Subcommand)]
enum VulnerabilitySubcommand {
    /// Pack and DSSE-sign an offline OSV JSON records file as an Enterprise vulnerability feed.
    Pack(VulnPackArgs),
    /// Import a verified signed offline OSV feed atomically with anti-rollback enforcement.
    Import(VulnImportArgs),
    /// Strictly validate and verify a signed offline vulnerability feed bundle.
    Validate(VulnVerifyArgs),
    /// Verify a signed offline vulnerability feed bundle (alias for `validate`).
    Verify(VulnVerifyArgs),
    /// Inspect an offline vulnerability feed DSSE JSON safely.
    Inspect(InspectArgs),
    /// List archived offline vulnerability feeds in `--enclave-dir`.
    List(PolicyEnclaveArgs),
    /// Show the currently active offline vulnerability feed in `--enclave-dir`.
    ShowActive(PolicyEnclaveArgs),
    /// Scan a capsule's verified SBOM against an active enclave feed or explicit `--feed`.
    Scan(VulnScanArgs),
}

#[derive(Debug, Args)]
struct VulnPackArgs {
    /// Path to JSON array file containing bounded OSV `OsvRecord` entries.
    #[arg(long)]
    records_json: PathBuf,
    /// Logical vulnerability feed identifier.
    #[arg(long)]
    feed_id: String,
    /// Monotonic feed release sequence (`>= 1`).
    #[arg(long)]
    sequence: u64,
    /// Owning enterprise entity identifier matching `EnterpriseVulnerabilityFeed` key.
    #[arg(long)]
    enterprise_id: String,
    /// Upstream origin URI or offline mirror descriptor (kept honest and distinct from enterprise signature).
    #[arg(long)]
    source_origin: String,
    /// Assert upstream publisher signatures were independently verified prior to packaging (defaults to false).
    #[arg(long, default_value_t = false)]
    upstream_verified: bool,
    /// Optional upstream publisher verification note.
    #[arg(long)]
    source_authenticity_note: Option<String>,
    /// Optional RFC 3339 timestamp string.
    #[arg(long)]
    created_at: Option<String>,
    /// Optional trusted creation Unix epoch seconds for offline freshness comparison.
    #[arg(long)]
    created_epoch_s: Option<u64>,
    /// Path to `EnterpriseVulnerabilityFeed` private key JSON.
    #[arg(long)]
    key: PathBuf,
    /// Output DSSE `.json` feed path.
    #[arg(long)]
    out: PathBuf,
    /// Allow atomic replacement if `--out` already exists as a regular non-symlink file.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct VulnImportArgs {
    /// Path to signed offline OSV feed `.dsse.json`.
    feed: PathBuf,
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
}

#[derive(Debug, Args)]
struct VulnVerifyArgs {
    /// Path to signed offline vulnerability feed `.dsse.json`.
    feed: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional expected enterprise entity identifier.
    #[arg(long)]
    enterprise_id: Option<String>,
}

#[derive(Debug, Args)]
struct VulnScanArgs {
    /// Capsule directory to verify and scan via verified `supply_chain/sbom.json`.
    capsule: PathBuf,
    /// Local enclave directory whose active feed should be used when `--feed` is omitted.
    #[arg(long)]
    enclave_dir: Option<PathBuf>,
    /// Explicit signed OSV feed `.dsse.json` path.
    #[arg(long)]
    feed: Option<PathBuf>,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    /// Explicit offline trusted epoch seconds for freshness comparison (never OS wall clock).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
    /// Maximum allowed feed age in seconds against `--trusted-epoch-s`.
    #[arg(long)]
    max_feed_age_s: Option<u64>,
}

#[derive(Debug, Args)]
struct AssuranceCommand {
    #[command(subcommand)]
    action: AssuranceSubcommand,
}

#[derive(Debug, Subcommand)]
enum AssuranceSubcommand {
    /// Evaluate a capsule against the enclave's active policy and record signed Enterprise Assurance Evidence.
    Generate(AssuranceGenerateArgs),
    /// Strictly verify a signed Enterprise Assurance Evidence Bundle offline against a TrustStore.
    Verify(AssuranceVerifyArgs),
    /// Inspect an offline Assurance Evidence DSSE JSON safely without modifying state.
    Inspect(InspectArgs),
    /// Verify and atomically export a signed Assurance Evidence Bundle without clobbering existing targets unless `--overwrite`.
    Export(AssuranceExportArgs),
    /// List and verify stored Assurance Evidence Bundles inside `--enclave-dir`.
    List(PolicyEnclaveArgs),
}

#[derive(Debug, Args)]
struct AssuranceGenerateArgs {
    /// Capsule directory to verify and evidence.
    capsule: PathBuf,
    /// Enterprise enclave state root directory (must have active policy installed).
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check matching initialized local enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    /// Path to `EnterpriseAssurance` private key JSON.
    #[arg(long)]
    key: PathBuf,
    /// Lifecycle stage recorded in the evidence bundle.
    #[arg(long, value_enum, default_value_t = PolicyStageArg::Manual)]
    stage: PolicyStageArg,
    /// Runtime posture recorded in the evidence bundle.
    #[arg(long, value_enum, default_value_t = PolicyRuntimeModeArg::None)]
    runtime_mode: PolicyRuntimeModeArg,
    /// Optional evidence ID prefix.
    #[arg(long)]
    evidence_id_prefix: Option<String>,
    /// Explicit offline trusted epoch seconds (OS wall clock never trusted implicitly).
    #[arg(long)]
    trusted_epoch_s: Option<u64>,
    /// Optional public export destination for the generated signed evidence bundle.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Allow atomic replacement of `--out` when already a regular non-symlink file.
    #[arg(long, requires = "out", default_value_t = false)]
    overwrite: bool,
    #[command(flatten)]
    verification_policy: PolicyCliArgs,
}

#[derive(Debug, Args)]
struct AssuranceVerifyArgs {
    /// Path to signed `EnterpriseAssuranceEvidenceV1` `.dsse.json` bundle.
    evidence: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional expected enterprise entity identifier.
    #[arg(long)]
    enterprise_id: Option<String>,
    /// Optional expected subject `"sha256:<hex>"` capsule digest.
    #[arg(long)]
    capsule_digest: Option<String>,
    /// Optional expected active policy `"sha256:<hex>"` digest.
    #[arg(long)]
    policy_digest: Option<String>,
    /// Optional expected active vulnerability feed `"sha256:<hex>"` digest.
    #[arg(long)]
    feed_digest: Option<String>,
}

#[derive(Debug, Args)]
struct AssuranceExportArgs {
    /// Source signed `EnterpriseAssuranceEvidenceV1` `.dsse.json` path (inside enclave `assurance/` or exported file).
    evidence: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional enclave state root to cross-check enterprise identity binding during export.
    #[arg(long)]
    enclave_dir: Option<PathBuf>,
    /// Destination regular file path for safe non-clobbering atomic export.
    #[arg(long)]
    out: PathBuf,
    /// Explicitly allow atomic replacement of existing regular destination file.
    #[arg(long, default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct RecipientCommand {
    #[command(subcommand)]
    action: RecipientSubcommand,
}

#[derive(Debug, Subcommand)]
enum RecipientSubcommand {
    /// List enterprise recipient encryption keys and revocation states from TrustStore.
    List(RecipientListArgs),
    /// Revoke an active enterprise recipient public key in TrustStore under exclusive lock.
    Revoke(RecipientRevokeArgs),
}

#[derive(Debug, Args)]
struct RecipientListArgs {
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional Enterprise entity identifier filter.
    #[arg(long)]
    enterprise_id: Option<String>,
}

#[derive(Debug, Args)]
struct RecipientRevokeArgs {
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Recipient `key_id` to revoke fail-closed.
    #[arg(long)]
    key_id: String,
    /// Operator audit reason stored in the TrustStore revocation record.
    #[arg(long, default_value = "Enterprise recipient key rotated or revoked")]
    reason: String,
}

#[derive(Debug, Clone, Args)]
struct PolicyCliArgs {
    /// Require confidentiality-sealed `nsep/v0.2` capsule (rejects plaintext capsules).
    #[arg(long, default_value_t = false)]
    require_sealed: bool,
    /// Require attached valid `supply_chain/sbom.json`.
    #[arg(long, default_value_t = false)]
    require_sbom: bool,
    /// Require attached SBOM to declare `vendor_attested` completeness (rejects local file inventories).
    #[arg(long, default_value_t = false)]
    require_vendor_attested_sbom: bool,
    /// Require DSSE-signed SLSA/in-toto provenance (`signatures/provenance.dsse.json`).
    #[arg(long, default_value_t = false)]
    require_provenance: bool,
    /// Permit `VendorRelease` keys to authenticate provenance when `VendorProvenance` is absent.
    #[arg(long, default_value_t = false)]
    allow_vendor_release_provenance: bool,
    /// Path to local software Enterprise X25519 recipient private key JSON for sealed capsule unwrapping.
    #[arg(long)]
    recipient_key: Option<PathBuf>,
}

impl PolicyCliArgs {
    fn to_verification_policy(
        &self,
        require_approval: bool,
        require_unwrap: bool,
    ) -> OfflineVerificationPolicy {
        OfflineVerificationPolicy {
            require_approval,
            require_sealed: self.require_sealed,
            require_sbom: self.require_sbom,
            require_vendor_attested_sbom: self.require_vendor_attested_sbom,
            require_provenance: self.require_provenance,
            allow_vendor_release_key_for_provenance: self.allow_vendor_release_provenance,
            require_recipient_unwrap: require_unwrap,
        }
    }
}

#[derive(Debug, Args)]
struct RuntimeCommand {
    #[command(subcommand)]
    action: RuntimeSubcommand,
}

#[derive(Debug, Subcommand)]
enum RuntimeSubcommand {
    /// Inspect host prerequisites and optionally verify an explicitly pinned OCI runtime binary.
    Check(RuntimeCheckArgs),
    /// Reap orphaned OCI execution transactions/containers, clean stale staging/temps, and optionally reconcile `CompletionUnknown`.
    Cleanup(RuntimeCleanupArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RuntimeModeArg {
    /// Simulated Phase 1 local demonstration runner (`SimulatedWorkloadRuntime`). Rejected on v3/ProhibitSimulated capsules.
    Simulated,
    /// Real rootless OCI engine (`crun` or `runc`) with fail-closed kernel enforcement (`OciRuntimeAdapter`).
    Oci,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CgroupManagerArg {
    Auto,
    Systemd,
    Cgroupfs,
}

impl From<CgroupManagerArg> for OciCgroupManager {
    fn from(value: CgroupManagerArg) -> Self {
        match value {
            CgroupManagerArg::Auto => OciCgroupManager::Auto,
            CgroupManagerArg::Systemd => OciCgroupManager::Systemd,
            CgroupManagerArg::Cgroupfs => OciCgroupManager::Cgroupfs,
        }
    }
}

#[derive(Debug, Clone, Args)]
struct OciExecutionCliArgs {
    /// Workload execution backend (`simulated` or `oci`). Never falls back silently from `oci` to `simulated`.
    #[arg(long, value_enum)]
    runtime: Option<RuntimeModeArg>,
    /// Explicit absolute path to pinned OCI runtime binary (`crun` or `runc`; never uses `$PATH`). Implies `--runtime oci`.
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Expected enterprise-pinned lowercase hex SHA-256 digest (`64` hex chars) of `--runtime-bin`.
    #[arg(long)]
    runtime_sha256: Option<String>,
    /// Expected OCI runtime engine (`crun` or `runc`).
    #[arg(long, value_enum)]
    runtime_kind: Option<RuntimeKindArg>,
    /// Optional private OCI state root directory (`0700`, non-symlink; defaults to `<enclave-dir>/oci-state`).
    #[arg(long)]
    oci_state_dir: Option<PathBuf>,
    /// OCI cgroup manager selection (`auto`, `systemd`, `cgroupfs`).
    #[arg(long, value_enum)]
    cgroup_manager: Option<CgroupManagerArg>,
    /// Optional argument forwarded explicitly to the containerized workload entrypoint (repeatable).
    #[arg(long = "arg")]
    workload_args: Vec<String>,
}

#[derive(Debug, Args)]
struct RuntimeCleanupArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional vendor identifier limiting cleanup to one `(vendor, app)` scope.
    #[arg(long, requires = "app_id")]
    vendor_id: Option<String>,
    /// Optional application identifier limiting cleanup to one `(vendor, app)` scope.
    #[arg(long, requires = "vendor_id")]
    app_id: Option<String>,
    /// Optional explicit OCI runtime binary path override (must match journal digest pin).
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Required lowercase hex SHA-256 digest when `--runtime-bin` override is provided.
    #[arg(long, requires = "runtime_bin")]
    runtime_sha256: Option<String>,
    /// Expected OCI runtime engine (`crun` or `runc`) when `--runtime-bin` is specified.
    #[arg(long, value_enum, requires = "runtime_bin")]
    runtime_kind: Option<RuntimeKindArg>,
    /// OCI cgroup manager flag used if container state query/cleanup invokes runtime.
    #[arg(long, value_enum, default_value_t = CgroupManagerArg::Auto)]
    cgroup_manager: CgroupManagerArg,
    /// Acknowledge any interrupted `CompletionUnknown` execution journal and clear the retry barrier.
    #[arg(long, default_value_t = false)]
    reconcile: bool,
    /// Emit structured JSON output instead of human-readable diagnostics.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RuntimeKindArg {
    Crun,
    Runc,
}

impl From<RuntimeKindArg> for OciRuntimeKind {
    fn from(value: RuntimeKindArg) -> Self {
        match value {
            RuntimeKindArg::Crun => OciRuntimeKind::Crun,
            RuntimeKindArg::Runc => OciRuntimeKind::Runc,
        }
    }
}

#[derive(Debug, Args)]
struct RuntimeCheckArgs {
    /// Explicit absolute path to an OCI runtime binary (`crun` or `runc`; never uses `$PATH`).
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Expected enterprise-pinned lowercase hex SHA-256 digest (`64` hex chars) of `--runtime-bin`.
    #[arg(long, requires = "runtime_bin")]
    runtime_sha256: Option<String>,
    /// Expected OCI runtime engine (`crun` or `runc`).
    #[arg(long, value_enum, requires = "runtime_bin")]
    runtime_kind: Option<RuntimeKindArg>,
    /// Optional private runtime state directory (`0700`, non-symlink) to inspect read-only.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Test creating and immediately cleaning a transient child cgroup under the process cgroup.
    #[arg(long, default_value_t = false)]
    active_cgroup_probe: bool,
    /// Fail with a nonzero exit code unless all host prerequisites, pinned binary, and state dir pass.
    #[arg(long, default_value_t = false)]
    strict: bool,
    /// Emit structured JSON output instead of human-readable diagnostics.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EnterpriseKeyRoleArg {
    Approval,
    Metering,
    /// Enterprise X25519 HPKE recipient key used to unwrap sealed capsule DEKs.
    Recipient,
    /// Enterprise offline Rego policy bundle signing key.
    Policy,
    /// Enterprise offline Assurance Evidence signing key.
    Assurance,
    /// Enterprise offline OSV vulnerability feed signing key.
    VulnFeed,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Key identifier written into DSSE hints and TrustStore.
    #[arg(long)]
    key_id: String,
    /// Enterprise entity identifier bound to this key.
    #[arg(long)]
    enterprise_id: String,
    /// Authorization role for the Enterprise key.
    #[arg(long, value_enum)]
    role: EnterpriseKeyRoleArg,
    /// Output path for the local key JSON file.
    #[arg(long)]
    out: PathBuf,
    /// Optional TrustStore JSON file to create or update with this public key.
    #[arg(long)]
    trust_store: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Path to a Sealed Capsule directory or .dsse.json file.
    path: PathBuf,
}

#[derive(Debug, Args)]
struct IdentityCommand {
    #[command(subcommand)]
    action: IdentitySubcommand,
}

#[derive(Debug, Subcommand)]
enum IdentitySubcommand {
    /// Initialize a persistent software enclave instance identity under `--enclave-dir`.
    Init(IdentityInitArgs),
    /// Show (and optionally export) the public enclave instance identity (never prints private key).
    Show(IdentityShowArgs),
    /// Rotate enclave instance identity to the next generation (`EnterpriseApproval` authenticated).
    Rotate(IdentityRotateArgs),
    /// Recover or roll forward an interrupted enclave identity rotation authenticated by TrustStore.
    Recover(IdentityRecoverArgs),
}

#[derive(Debug, Args)]
struct IdentityInitArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Owning enterprise identifier matching `EnterpriseApproval` TrustStore entity_id.
    #[arg(long)]
    enterprise_id: String,
    /// Human-readable enclave instance identifier.
    #[arg(long)]
    enclave_id: String,
}

#[derive(Debug, Args)]
struct IdentityShowArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Optional TrustStore JSON file to authenticate/recover an interrupted pending rotation.
    #[arg(long)]
    trust_store: Option<PathBuf>,
    /// Optional output path to write the public EnclaveInstanceIdentity JSON (zero secrets).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Explicitly allow atomic replacement if `--out` already exists as a regular file.
    #[arg(long, requires = "out", default_value_t = false)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct IdentityRecoverArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file used to verify the pending rotation DSSE statement.
    #[arg(long)]
    trust_store: PathBuf,
}

#[derive(Debug, Args)]
struct IdentityRotateArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Path to EnterpriseApproval private key JSON authorizing rotation.
    #[arg(long)]
    key: PathBuf,
    /// Operator audit reason included in the signed rotation statement.
    #[arg(
        long,
        default_value = "Enterprise-authorized enclave identity rotation"
    )]
    reason: String,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Capsule directory to verify offline.
    capsule: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Require at least one valid enclave-bound Enterprise approval in approvals/.
    #[arg(long, default_value_t = false)]
    require_approval: bool,
    /// Optional local enclave state root to validate enclave-bound approvals against.
    #[arg(long, conflicts_with = "target_identity")]
    enclave_dir: Option<PathBuf>,
    /// Optional exported public EnclaveInstanceIdentity JSON to validate approvals against.
    #[arg(long, conflicts_with = "enclave_dir")]
    target_identity: Option<PathBuf>,
    #[command(flatten)]
    policy: PolicyCliArgs,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct ApprovalTargetArgs {
    /// Local enclave state root whose persisted identity should be authorized.
    #[arg(long)]
    enclave_dir: Option<PathBuf>,
    /// Exported public EnclaveInstanceIdentity JSON identifying the target enclave instance.
    #[arg(long)]
    target_identity: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ImportArgs {
    /// Source Sealed Capsule directory to verify and import.
    capsule: PathBuf,
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    #[command(flatten)]
    policy: PolicyCliArgs,
    #[command(flatten)]
    phase2d: Phase2dExecCliArgs,
}

#[derive(Debug, Args)]
struct ApproveArgs {
    /// Sealed Capsule directory (typically inside enclave store or transfer staging).
    capsule: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Path to EnterpriseApproval private key JSON.
    #[arg(long)]
    key: PathBuf,
    #[command(flatten)]
    target: ApprovalTargetArgs,
    /// Operator audit note included in the signed EnterpriseApproval.
    #[arg(long, default_value = "Approved for local Phase 1 demonstration")]
    note: String,
}

#[derive(Debug, Args)]
struct DeployArgs {
    /// Imported capsule digest (`sha256:<hex>`) to deploy from `--enclave-dir`.
    capsule_digest: String,
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check; rejected if it differs from the initialized enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    #[command(flatten)]
    oci: OciExecutionCliArgs,
    #[command(flatten)]
    policy: PolicyCliArgs,
    #[command(flatten)]
    phase2d: Phase2dExecCliArgs,
}

#[derive(Debug, Args)]
struct UsageCommand {
    #[command(subcommand)]
    action: UsageSubcommand,
}

#[derive(Debug, Subcommand)]
enum UsageSubcommand {
    /// Export unexported synthetic usage events into a strictly allowlisted signed receipt.
    Export(UsageExportArgs),
    /// Inspect and deterministically recover interrupted metering or receipt-export transactions.
    Recover(UsageRecoverArgs),
}

#[derive(Debug, Args)]
struct UsageRecoverArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Vendor identifier for the scoped metering ledger.
    #[arg(long)]
    vendor_id: String,
    /// Application identifier for the scoped metering ledger.
    #[arg(long)]
    app_id: String,
}

#[derive(Debug, Args)]
struct UsageExportArgs {
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Optional TrustStore JSON file to authenticate any pending identity rotation during export.
    #[arg(long)]
    trust_store: Option<PathBuf>,
    /// Vendor identifier for the usage events being exported.
    #[arg(long)]
    vendor_id: String,
    /// Application identifier for the usage events being exported.
    #[arg(long)]
    app_id: String,
    /// Optional enclave identifier assertion (must match persisted enclave identity if provided).
    #[arg(long)]
    enclave_id: Option<String>,
    /// Path to EnterpriseMetering private key JSON.
    #[arg(long)]
    key: PathBuf,
    /// Output path for the signed receipt (.dsse.json).
    #[arg(long)]
    out: PathBuf,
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
    /// Minimum allowed seq_start for continuity verification.
    #[arg(long)]
    min_seq_start: Option<u64>,
}

#[derive(Debug, Args)]
struct UpdateArgs {
    /// Candidate update Sealed Capsule directory (must carry valid Enterprise approval).
    capsule: PathBuf,
    /// Enterprise enclave state root directory.
    #[arg(long)]
    enclave_dir: PathBuf,
    /// Path to offline TrustStore JSON file.
    #[arg(long)]
    trust_store: PathBuf,
    /// Optional assertion check; rejected if it differs from the initialized enclave identity.
    #[arg(long)]
    enclave_id: Option<String>,
    #[command(flatten)]
    oci: OciExecutionCliArgs,
    #[command(flatten)]
    policy: PolicyCliArgs,
    #[command(flatten)]
    phase2d: Phase2dExecCliArgs,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for(&err);
            eprintln!("oort-cp error: {err}");
            if let Some(outcome) = tuf_error_outcome(&err) {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "outcome": outcome.as_str(),
                        "error": err.to_string(),
                    })
                );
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
        Commands::Keygen(args) => match args.role {
            EnterpriseKeyRoleArg::Approval
            | EnterpriseKeyRoleArg::Metering
            | EnterpriseKeyRoleArg::Policy
            | EnterpriseKeyRoleArg::Assurance
            | EnterpriseKeyRoleArg::VulnFeed => {
                let role = match args.role {
                    EnterpriseKeyRoleArg::Approval => KeyRole::EnterpriseApproval,
                    EnterpriseKeyRoleArg::Metering => KeyRole::EnterpriseMetering,
                    EnterpriseKeyRoleArg::Policy => KeyRole::EnterprisePolicy,
                    EnterpriseKeyRoleArg::Assurance => KeyRole::EnterpriseAssurance,
                    EnterpriseKeyRoleArg::VulnFeed => KeyRole::EnterpriseVulnerabilityFeed,
                    EnterpriseKeyRoleArg::Recipient => unreachable!(),
                };
                eprintln!(
                    "[{SIMULATED_MARKER}] Generating local software Enterprise key (no HSM)."
                );
                let _key = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
                    &args.key_id,
                    TrustDomain::Enterprise,
                    role,
                    &args.enterprise_id,
                    &args.out,
                    args.trust_store.as_deref(),
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "key_id": args.key_id,
                        "domain": "enterprise",
                        "role": role,
                        "enterprise_id": args.enterprise_id,
                        "key_file": args.out,
                        "trust_store_updated": args.trust_store,
                    }))?
                );
                Ok(())
            }
            EnterpriseKeyRoleArg::Recipient => {
                eprintln!(
                    "[{SIMULATED_MARKER}] Generating local software Enterprise X25519 recipient key (no HSM/TEE)."
                );
                let rcpt = LocalSoftwareRecipientKeyProvider::generate_to_path_with_trust_store(
                    &args.key_id,
                    &args.enterprise_id,
                    &args.out,
                    args.trust_store.as_deref(),
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "key_id": rcpt.key_id(),
                        "domain": "enterprise",
                        "role": "recipient",
                        "enterprise_id": rcpt.entity_id(),
                        "public_key_sha256": rcpt.public_key_sha256(),
                        "assurance": rcpt.assurance(),
                        "key_file": args.out,
                        "trust_store_updated": args.trust_store,
                    }))?
                );
                Ok(())
            }
        },
        Commands::Identity(cmd) => match cmd.action {
            IdentitySubcommand::Init(args) => {
                eprintln!(
                    "[{SIMULATED_MARKER}] Initializing local software enclave instance identity (vulnerable to host storage cloning)."
                );
                let provider = LocalSoftwareEnclaveIdentityProvider::initialize(
                    &args.enclave_dir,
                    &args.enterprise_id,
                    &args.enclave_id,
                )?;
                let identity = provider.instance_identity()?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "initialized": true,
                        "identity": identity,
                    }))?
                );
                Ok(())
            }
            IdentitySubcommand::Show(args) => {
                let identity =
                    LocalSoftwareEnclaveIdentityProvider::load_and_export_public_identity_at_trust_store_path(
                        &args.enclave_dir,
                        args.trust_store.as_deref(),
                        args.out.as_deref(),
                        args.overwrite,
                    )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "identity": identity,
                        "exported_public_file": args.out,
                    }))?
                );
                Ok(())
            }
            IdentitySubcommand::Rotate(args) => {
                eprintln!(
                    "[{SIMULATED_MARKER}] Rotating software enclave instance identity with EnterpriseApproval authorization."
                );
                let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
                let provider =
                    LocalSoftwareEnclaveIdentityProvider::rotate_identity_at_trust_store_path(
                        &args.enclave_dir,
                        &args.trust_store,
                        &key,
                        &args.reason,
                    )?;
                let identity = provider.instance_identity()?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "rotated": true,
                        "identity": identity,
                    }))?
                );
                Ok(())
            }
            IdentitySubcommand::Recover(args) => {
                eprintln!(
                    "[{SIMULATED_MARKER}] Reconciling pending enclave identity rotation against TrustStore."
                );
                let report =
                    LocalSoftwareEnclaveIdentityProvider::recover_identity_at_trust_store_path(
                        &args.enclave_dir,
                        &args.trust_store,
                    )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "recovery": report,
                    }))?
                );
                Ok(())
            }
        },
        Commands::Inspect(args) => {
            let inspected = inspect_path_strict(&args.path)?;
            println!("{}", serde_json::to_string_pretty(&inspected)?);
            Ok(())
        }
        Commands::Verify(args) => {
            let recipient_prov = args
                .policy
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let verify_policy = args
                .policy
                .to_verification_policy(args.require_approval, recipient_prov.is_some());
            let verified = if let Some(enclave_dir) = &args.enclave_dir {
                verify_capsule_for_local_enclave_with_policy_at_trust_store_path(
                    &args.capsule,
                    enclave_dir,
                    &args.trust_store,
                    recipient_prov
                        .as_ref()
                        .map(|p| p as &dyn RecipientKeyProvider),
                    &verify_policy,
                    &ResourceLimits::default(),
                )?
            } else if let Some(id_path) = &args.target_identity {
                let locked_store = TrustStore::open_locked(&args.trust_store)?;
                let target_id = EnclaveInstanceIdentity::load_public_from_path(id_path)?;
                verify_capsule_with_policy(
                    &args.capsule,
                    locked_store.store(),
                    Some(&target_id),
                    recipient_prov
                        .as_ref()
                        .map(|p| p as &dyn RecipientKeyProvider),
                    &verify_policy,
                    &ResourceLimits::default(),
                )?
            } else if args.require_approval {
                return Err(NsepError::ApprovalRequired(
                    "oort-cp verify --require-approval requires --enclave-dir or --target-identity to verify local enclave binding"
                        .to_string(),
                ));
            } else {
                let locked_store = TrustStore::open_locked(&args.trust_store)?;
                verify_capsule_with_policy(
                    &args.capsule,
                    locked_store.store(),
                    None,
                    recipient_prov
                        .as_ref()
                        .map(|p| p as &dyn RecipientKeyProvider),
                    &verify_policy,
                    &ResourceLimits::default(),
                )?
            };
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
                    "enterprise_approvals": verified.verified_approvals.len(),
                    "legacy_unbound_approvals": verified.legacy_unbound_approvals.len(),
                    "verification_report": verified.verification_report,
                }))?
            );
            Ok(())
        }
        Commands::Import(args) => {
            eprintln!("[{SIMULATED_MARKER}] Using FileAntiRollbackStore to verify against active release floor (import does not advance floor).");
            if std::fs::symlink_metadata(&args.enclave_dir).is_ok() {
                ensure_existing_dir_nofollow(&args.enclave_dir)?;
            }
            let recipient_prov = args
                .policy
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let assurance_key = args
                .phase2d
                .assurance_key
                .as_ref()
                .map(|p| LocalSoftwareKeyProvider::load_from_path(p))
                .transpose()?;
            let opts = ControlPlaneOptions {
                policy: args
                    .policy
                    .to_verification_policy(false, recipient_prov.is_some()),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
                trusted_epoch_s: args.phase2d.trusted_epoch_s,
                assurance_signer: assurance_key.as_ref().map(|k| k as &dyn KeyCustodyProvider),
                evidence_id_prefix: args.phase2d.evidence_id_prefix.as_deref(),
            };
            let summary = import_capsule_to_local_enclave_with_options_at_trust_store_path(
                &args.capsule,
                &args.enclave_dir,
                &args.trust_store,
                &opts,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::Approve(args) => {
            let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
            let (approval_path, target_identity) =
                if let Some(enclave_dir) = &args.target.enclave_dir {
                    approve_capsule_for_local_enclave_at_trust_store_path(
                        &args.capsule,
                        enclave_dir,
                        &args.trust_store,
                        &key,
                        &args.note,
                    )?
                } else if let Some(id_path) = &args.target.target_identity {
                    let locked_store = TrustStore::open_locked(&args.trust_store)?;
                    let target_identity = EnclaveInstanceIdentity::load_public_from_path(id_path)?;
                    let approval_path = approve_capsule(
                        &args.capsule,
                        locked_store.store(),
                        &key,
                        &target_identity,
                        &args.note,
                    )?;
                    (approval_path, target_identity)
                } else {
                    return Err(NsepError::ApprovalRequired(
                        "approve requires --enclave-dir or --target-identity".to_string(),
                    ));
                };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "approved": true,
                    "approval_file": approval_path,
                    "approved_by_key_id": nsep_core::providers::KeyCustodyProvider::key_id(&key),
                    "enterprise_id": target_identity.enterprise_id,
                    "enclave_id": target_identity.enclave_id,
                    "enclave_identity_key_id": target_identity.identity_key_id,
                    "enclave_identity_public_key_sha256": target_identity.identity_public_key_sha256,
                    "enclave_identity_generation": target_identity.identity_generation,
                }))?
            );
            Ok(())
        }
        Commands::Deploy(args) => {
            let runtime = build_selected_runtime(&args.enclave_dir, &args.oci)?;
            let recipient_prov = args
                .policy
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let assurance_key = args
                .phase2d
                .assurance_key
                .as_ref()
                .map(|p| LocalSoftwareKeyProvider::load_from_path(p))
                .transpose()?;
            let opts = ControlPlaneOptions {
                policy: args.policy.to_verification_policy(true, false),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
                trusted_epoch_s: args.phase2d.trusted_epoch_s,
                assurance_signer: assurance_key.as_ref().map(|k| k as &dyn KeyCustodyProvider),
                evidence_id_prefix: args.phase2d.evidence_id_prefix.as_deref(),
            };
            let summary = deploy_for_local_enclave_with_options_at_trust_store_path(
                &args.capsule_digest,
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
                runtime.as_ref(),
                &opts,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::Usage(cmd) => match cmd.action {
            UsageSubcommand::Export(args) => {
                eprintln!(
                    "[{SIMULATED_MARKER}] Exporting synthetic usage receipt backed by FileAntiRollbackStore."
                );
                let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
                let receipt = export_local_enclave_signed_receipt_at_trust_store_path(
                    &args.enclave_dir,
                    args.trust_store.as_deref(),
                    &key,
                    args.enclave_id.as_deref(),
                    &args.vendor_id,
                    &args.app_id,
                    &args.out,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "receipt_file": args.out,
                        "receipt": receipt,
                    }))?
                );
                Ok(())
            }
            UsageSubcommand::Recover(args) => {
                eprintln!(
                    "[{SIMULATED_MARKER}] Running deterministic metering crash recovery backed by FileAntiRollbackStore."
                );
                let report = recover_local_enclave_metering(
                    &args.enclave_dir,
                    &args.vendor_id,
                    &args.app_id,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "notice": SIMULATED_MARKER,
                        "recovery": report,
                    }))?
                );
                Ok(())
            }
        },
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
        Commands::Update(args) => {
            let runtime = build_selected_runtime(&args.enclave_dir, &args.oci)?;
            let recipient_prov = args
                .policy
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let assurance_key = args
                .phase2d
                .assurance_key
                .as_ref()
                .map(|p| LocalSoftwareKeyProvider::load_from_path(p))
                .transpose()?;
            let opts = ControlPlaneOptions {
                policy: args.policy.to_verification_policy(true, false),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
                trusted_epoch_s: args.phase2d.trusted_epoch_s,
                assurance_signer: assurance_key.as_ref().map(|k| k as &dyn KeyCustodyProvider),
                evidence_id_prefix: args.phase2d.evidence_id_prefix.as_deref(),
            };
            let summary = update_for_local_enclave_with_options_at_trust_store_path(
                &args.capsule,
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
                runtime.as_ref(),
                &opts,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::Runtime(cmd) => match cmd.action {
            RuntimeSubcommand::Check(args) => run_runtime_check(args),
            RuntimeSubcommand::Cleanup(args) => run_runtime_cleanup(args),
        },
        Commands::Recipient(cmd) => match cmd.action {
            RecipientSubcommand::List(args) => {
                let locked_store = TrustStore::open_locked(&args.trust_store)?;
                let recs: Vec<_> = locked_store
                    .store()
                    .recipients
                    .iter()
                    .filter(|r| {
                        args.enterprise_id
                            .as_deref()
                            .is_none_or(|ent| r.entity_id == ent)
                    })
                    .cloned()
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "format_version": locked_store.store().format_version,
                        "recipient_count": recs.len(),
                        "recipients": recs,
                    }))?
                );
                Ok(())
            }
            RecipientSubcommand::Revoke(args) => {
                let mut revoked_rec = None;
                let updated = TrustStore::update_at_path(&args.trust_store, |store| {
                    revoked_rec = Some(store.revoke_recipient(&args.key_id, &args.reason)?);
                    Ok(())
                })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "revoked": true,
                        "format_version": updated.format_version,
                        "recipient": revoked_rec,
                    }))?
                );
                Ok(())
            }
        },
        Commands::Policy(cmd) => run_policy_command(cmd),
        Commands::Vulnerability(cmd) => run_vulnerability_command(cmd),
        Commands::Assurance(cmd) => run_assurance_command(cmd),
        Commands::Repository(cmd) => run_repository_command(cmd),
    }
}

fn run_repository_command(cmd: RepositoryCommand) -> nsep_core::error::Result<()> {
    let limits = ResourceLimits::default();
    match cmd.action {
        RepositorySubcommand::Trust(args) => {
            let summary = bootstrap_trusted_root_at_trust_store_path(
                &args.enclave_dir,
                args.trust_store.as_deref(),
                &args.repo_id,
                &args.root,
                args.expected_root_sha256.as_deref(),
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        RepositorySubcommand::Inspect(args) => {
            let report = inspect_offline_tuf_repository(
                &args.source_repo,
                args.trusted_root.as_deref(),
                args.trusted_epoch_s,
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RepositorySubcommand::Verify(args) => {
            let clock = ManualTrustedTime::new(args.trusted_epoch_s);
            let bundle = if let Some(root_path) = &args.trusted_root {
                let root_raw = read_tuf_json_file_bounded(root_path, &limits)?;
                verify_offline_tuf_repository_with_trusted_root(
                    &root_raw,
                    &args.source_repo,
                    &clock,
                    !args.skip_target_blobs,
                    &limits,
                )?
            } else if let (Some(enclave_dir), Some(repo_id)) = (&args.enclave_dir, &args.repo_id) {
                verify_enclave_tuf_source_at_trust_store_path(
                    enclave_dir,
                    args.trust_store.as_deref(),
                    repo_id,
                    &args.source_repo,
                    &clock,
                    !args.skip_target_blobs,
                    &limits,
                )?
            } else {
                return Err(NsepError::TufInvalid(
                    "repository verify requires `--trusted-root` or `--enclave-dir --repo-id`"
                        .to_string(),
                ));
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
        RepositorySubcommand::Update(args) => {
            let clock = ManualTrustedTime::new(args.trusted_epoch_s);
            let report = update_enclave_tuf_repository_at_trust_store_path(
                &args.enclave_dir,
                args.trust_store.as_deref(),
                &args.repo_id,
                &args.source_repo,
                &clock,
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RepositorySubcommand::ListTargets(args) => {
            let clock = ManualTrustedTime::new(args.trusted_epoch_s);
            let entries =
                list_verified_tuf_targets(&args.enclave_dir, &args.repo_id, &clock, &limits)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": RepositoryOutcomeKind::Verified.as_str(),
                    "repository_id": args.repo_id,
                    "target_count": entries.len(),
                    "targets": entries,
                }))?
            );
            Ok(())
        }
        RepositorySubcommand::ExportTarget(args) => {
            let clock = ManualTrustedTime::new(args.trusted_epoch_s);
            let report = export_verified_tuf_target_at_trust_store_path(
                &args.enclave_dir,
                &args.repo_id,
                &args.source_repo,
                &args.target,
                &args.out,
                args.overwrite,
                &clock,
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        RepositorySubcommand::Import(args) => {
            let recipient_prov = args
                .policy
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let assurance_key = args
                .phase2d
                .assurance_key
                .as_ref()
                .map(|p| LocalSoftwareKeyProvider::load_from_path(p))
                .transpose()?;
            let opts = ControlPlaneOptions {
                policy: args
                    .policy
                    .to_verification_policy(false, recipient_prov.is_some()),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
                trusted_epoch_s: args.phase2d.trusted_epoch_s,
                assurance_signer: assurance_key.as_ref().map(|k| k as &dyn KeyCustodyProvider),
                evidence_id_prefix: args.phase2d.evidence_id_prefix.as_deref(),
            };
            let clock = ManualTrustedTime::new(args.phase2d.trusted_epoch_s);
            let summary = import_tuf_target_into_nsep_enclave_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                &args.repo_id,
                &args.source_repo,
                &args.target,
                &clock,
                &opts,
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        RepositorySubcommand::ShowState(args) => {
            let state = inspect_trusted_enclave_tuf_state_at_trust_store_path(
                &args.enclave_dir,
                &args.repo_id,
                &limits,
            )?;
            println!("{}", serde_json::to_string_pretty(&state)?);
            Ok(())
        }
    }
}

fn parse_metadata_kv(entries: &[String]) -> nsep_core::error::Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for entry in entries {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(NsepError::PolicyError(format!(
                "invalid `--metadata` entry `{entry}`: expected `KEY=VAL`"
            )));
        };
        if k.trim().is_empty() {
            return Err(NsepError::PolicyError(
                "invalid `--metadata` entry with empty key".to_string(),
            ));
        }
        if out.insert(k.to_string(), v.to_string()).is_some() {
            return Err(NsepError::PolicyError(format!(
                "duplicate `--metadata` key `{k}`"
            )));
        }
    }
    Ok(out)
}

fn run_policy_command(cmd: PolicyCommand) -> nsep_core::error::Result<()> {
    let limits = ResourceLimits::default();
    match cmd.action {
        PolicySubcommand::Pack(args) => {
            let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
            let mut metadata = parse_metadata_kv(&args.metadata)?;
            if let Some(age) = args.max_feed_age_s {
                metadata.insert("max_feed_age_s".to_string(), age.to_string());
            }
            let req = PackPolicyBundleRequest {
                bundle_id: args.bundle_id,
                policy_version: args.policy_version,
                policy_sequence: args.sequence,
                enterprise_id: args.enterprise_id,
                package_name: args.package,
                required_inputs: args.required_inputs,
                not_after_epoch_s: args.not_after_epoch_s,
                metadata,
            };
            let verified = pack_policy_bundle_to_path(
                &req,
                &args.policy,
                &key,
                &args.out,
                args.overwrite,
                &limits,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "packed": true,
                    "out": args.out,
                    "bundle_id": verified.bundle.bundle_id,
                    "policy_version": verified.bundle.policy_version,
                    "policy_sequence": verified.bundle.policy_sequence,
                    "policy_digest": verified.policy_digest,
                    "enterprise_id": verified.bundle.enterprise_id,
                    "signer_key_id": verified.signer_key_id,
                }))?
            );
            Ok(())
        }
        PolicySubcommand::Validate(args) | PolicySubcommand::Verify(args) => {
            let locked_ts = TrustStore::open_locked(&args.trust_store)?;
            let verified = verify_policy_bundle_path(
                &args.bundle,
                locked_ts.store(),
                args.enterprise_id.as_deref(),
                &limits,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "bundle_id": verified.bundle.bundle_id,
                    "policy_version": verified.bundle.policy_version,
                    "policy_sequence": verified.bundle.policy_sequence,
                    "policy_digest": verified.policy_digest,
                    "policy_engine": verified.bundle.policy_engine,
                    "policy_engine_version": verified.bundle.policy_engine_version,
                    "enterprise_id": verified.bundle.enterprise_id,
                    "signer_key_id": verified.signer_key_id,
                }))?
            );
            Ok(())
        }
        PolicySubcommand::Inspect(args) => {
            let val = inspect_policy_bundle_path(&args.path, &limits)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
            Ok(())
        }
        PolicySubcommand::Install(args) => {
            let summary = install_policy_bundle_at_trust_store_path(
                &args.bundle,
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
                args.mode.map(Into::into),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        PolicySubcommand::Configure(args) => {
            let cfg = configure_enclave_policy_mode_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
                args.mode.into(),
            )?;
            println!("{}", serde_json::to_string_pretty(&cfg)?);
            Ok(())
        }
        PolicySubcommand::List(args) => {
            let (mode, floor, bundles) = list_installed_policies_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "enforcement_mode": mode,
                    "policy_floor": floor,
                    "installed_count": bundles.len(),
                    "bundles": bundles,
                }))?
            );
            Ok(())
        }
        PolicySubcommand::ShowActive(args) => {
            let (mode, active) = show_active_policy_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "enforcement_mode": mode,
                    "active_policy": active.map(|v| serde_json::json!({
                        "bundle_id": v.bundle.bundle_id,
                        "policy_version": v.bundle.policy_version,
                        "policy_sequence": v.bundle.policy_sequence,
                        "policy_digest": v.policy_digest,
                        "policy_engine": v.bundle.policy_engine,
                        "policy_engine_version": v.bundle.policy_engine_version,
                        "enterprise_id": v.bundle.enterprise_id,
                        "signer_key_id": v.signer_key_id,
                        "required_inputs": v.bundle.required_inputs,
                        "not_after_epoch_s": v.bundle.not_after_epoch_s,
                    })),
                }))?
            );
            Ok(())
        }
        PolicySubcommand::Evaluate(args) => {
            let recipient_prov = args
                .verification_policy
                .recipient_key
                .as_ref()
                .map(|p| LocalSoftwareRecipientKeyProvider::load_from_path(p))
                .transpose()?;
            let assurance_key = args
                .phase2d
                .assurance_key
                .as_ref()
                .map(|p| LocalSoftwareKeyProvider::load_from_path(p))
                .transpose()?;
            let opts = ControlPlaneOptions {
                policy: args
                    .verification_policy
                    .to_verification_policy(false, recipient_prov.is_some()),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
                trusted_epoch_s: args.phase2d.trusted_epoch_s,
                assurance_signer: assurance_key.as_ref().map(|k| k as &dyn KeyCustodyProvider),
                evidence_id_prefix: args.phase2d.evidence_id_prefix.as_deref(),
            };
            let report = evaluate_capsule_against_enclave_policy_at_trust_store_path(
                &args.capsule,
                args.enclave_dir.as_deref(),
                args.policy_bundle.as_deref(),
                args.feed.as_deref(),
                &args.trust_store,
                args.enclave_id.as_deref(),
                args.stage.as_str(),
                args.runtime_mode.as_str(),
                None,
                &opts,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}

fn run_vulnerability_command(cmd: VulnerabilityCommand) -> nsep_core::error::Result<()> {
    let limits = ResourceLimits::default();
    match cmd.action {
        VulnerabilitySubcommand::Pack(args) => {
            let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
            let req = PackVulnFeedRequest {
                feed_id: args.feed_id,
                feed_sequence: args.sequence,
                enterprise_id: args.enterprise_id,
                source_origin: args.source_origin,
                upstream_source_verified: args.upstream_verified,
                source_authenticity_note: args.source_authenticity_note,
                created_at_rfc3339: args.created_at,
                created_epoch_s: args.created_epoch_s,
            };
            let verified = pack_vulnerability_feed_from_records_file(
                &req,
                &args.records_json,
                &key,
                &args.out,
                args.overwrite,
                &limits,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "packed": true,
                    "out": args.out,
                    "feed_id": verified.bundle.feed_id,
                    "feed_sequence": verified.bundle.feed_sequence,
                    "feed_digest": verified.feed_digest,
                    "enterprise_id": verified.bundle.enterprise_id,
                    "enterprise_signer_key_id": verified.enterprise_signer_key_id,
                    "source_origin": verified.bundle.source_origin,
                    "upstream_source_verified": verified.bundle.upstream_source_verified,
                    "record_count": verified.bundle.records.len(),
                }))?
            );
            Ok(())
        }
        VulnerabilitySubcommand::Import(args) => {
            let summary = import_vulnerability_feed_at_trust_store_path(
                &args.feed,
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        VulnerabilitySubcommand::Validate(args) | VulnerabilitySubcommand::Verify(args) => {
            let locked_ts = TrustStore::open_locked(&args.trust_store)?;
            let verified = verify_vulnerability_feed_path(
                &args.feed,
                locked_ts.store(),
                args.enterprise_id.as_deref(),
                &limits,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "feed_id": verified.bundle.feed_id,
                    "feed_sequence": verified.bundle.feed_sequence,
                    "feed_digest": verified.feed_digest,
                    "enterprise_id": verified.bundle.enterprise_id,
                    "enterprise_signer_key_id": verified.enterprise_signer_key_id,
                    "source_origin": verified.bundle.source_origin,
                    "upstream_source_verified": verified.bundle.upstream_source_verified,
                    "record_count": verified.bundle.records.len(),
                }))?
            );
            Ok(())
        }
        VulnerabilitySubcommand::Inspect(args) => {
            let val = inspect_vulnerability_feed_path(&args.path, &limits)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
            Ok(())
        }
        VulnerabilitySubcommand::List(args) => {
            let (active, all) = list_installed_vulnerability_feeds_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "active_feed": active,
                    "archived_count": all.len(),
                    "feeds": all,
                }))?
            );
            Ok(())
        }
        VulnerabilitySubcommand::ShowActive(args) => {
            let (active, _) = list_installed_vulnerability_feeds_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "active_feed": active,
                }))?
            );
            Ok(())
        }
        VulnerabilitySubcommand::Scan(args) => {
            let report = assess_capsule_vulnerabilities_at_trust_store_path(
                &args.capsule,
                args.enclave_dir.as_deref(),
                args.feed.as_deref(),
                &args.trust_store,
                args.enclave_id.as_deref(),
                args.trusted_epoch_s,
                args.max_feed_age_s,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
    }
}

fn run_assurance_command(cmd: AssuranceCommand) -> nsep_core::error::Result<()> {
    let limits = ResourceLimits::default();
    match cmd.action {
        AssuranceSubcommand::Generate(args) => {
            let key = LocalSoftwareKeyProvider::load_from_path(&args.key)?;
            let policy_opts = args
                .verification_policy
                .to_verification_policy(false, false);
            let (bundle_path, verified) = generate_signed_assurance_evidence_at_trust_store_path(
                &args.capsule,
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
                args.stage.as_str(),
                args.runtime_mode.as_str(),
                &key,
                args.evidence_id_prefix.as_deref(),
                args.trusted_epoch_s,
                &policy_opts,
            )?;
            if let Some(out_path) = &args.out {
                let _exported = export_assurance_evidence_at_trust_store_path(
                    &bundle_path,
                    out_path,
                    &args.trust_store,
                    Some(&args.enclave_dir),
                    args.overwrite,
                )?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "generated": true,
                    "bundle_path": bundle_path,
                    "exported_path": args.out,
                    "evidence_digest": verified.evidence_digest,
                    "signer_key_id": verified.signer_key_id,
                    "evidence": verified.evidence,
                }))?
            );
            Ok(())
        }
        AssuranceSubcommand::Verify(args) => {
            let locked_ts = TrustStore::open_locked(&args.trust_store)?;
            let expectations = AssuranceVerifyExpectations {
                expected_enterprise_id: args.enterprise_id.as_deref(),
                expected_capsule_digest: args.capsule_digest.as_deref(),
                expected_policy_digest: args.policy_digest.as_deref(),
                expected_vuln_feed_digest: args.feed_digest.as_deref(),
            };
            let verified = verify_assurance_evidence_path(
                &args.evidence,
                locked_ts.store(),
                &expectations,
                &limits,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "evidence_digest": verified.evidence_digest,
                    "signer_key_id": verified.signer_key_id,
                    "evidence": verified.evidence,
                }))?
            );
            Ok(())
        }
        AssuranceSubcommand::Inspect(args) => {
            let val = inspect_assurance_evidence_path(&args.path, &limits)?;
            println!("{}", serde_json::to_string_pretty(&val)?);
            Ok(())
        }
        AssuranceSubcommand::Export(args) => {
            let verified = export_assurance_evidence_at_trust_store_path(
                &args.evidence,
                &args.out,
                &args.trust_store,
                args.enclave_dir.as_deref(),
                args.overwrite,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "exported": true,
                    "out": args.out,
                    "evidence_digest": verified.evidence_digest,
                    "signer_key_id": verified.signer_key_id,
                    "evaluation_sequence": verified.evidence.evaluation_sequence,
                    "decision": verified.evidence.decision,
                }))?
            );
            Ok(())
        }
        AssuranceSubcommand::List(args) => {
            let items = list_assurance_evidence_at_trust_store_path(
                &args.enclave_dir,
                &args.trust_store,
                args.enclave_id.as_deref(),
            )?;
            let mapped: Vec<serde_json::Value> = items
                .into_iter()
                .map(|(path, ev)| {
                    serde_json::json!({
                        "path": path,
                        "evidence_digest": ev.evidence_digest,
                        "signer_key_id": ev.signer_key_id,
                        "evidence_id": ev.evidence.evidence_id,
                        "evaluation_sequence": ev.evidence.evaluation_sequence,
                        "stage": ev.evidence.stage,
                        "decision": ev.evidence.decision,
                        "capsule_digest": ev.evidence.capsule_digest,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "evidence_count": mapped.len(),
                    "bundles": mapped,
                }))?
            );
            Ok(())
        }
    }
}

fn format_cap_status(status: HostCapabilityStatus) -> &'static str {
    match status {
        HostCapabilityStatus::Unsupported => "UNSUPPORTED",
        HostCapabilityStatus::Unavailable => "UNAVAILABLE",
        HostCapabilityStatus::ConfiguredUnverified => "CONFIGURED_UNVERIFIED",
        HostCapabilityStatus::Verified => "VERIFIED",
    }
}

fn run_runtime_check(args: RuntimeCheckArgs) -> nsep_core::error::Result<()> {
    let runtime_binary = args.runtime_bin.map(|path| RuntimeBinaryConfig {
        path,
        expected_sha256: args.runtime_sha256,
        expected_kind: args.runtime_kind.map(Into::into),
        version_timeout_ms: 2_000,
    });
    let cfg = ProbeConfig {
        runtime_binary,
        state_dir: args.state_dir,
        allow_active_cgroup_probe: args.active_cgroup_probe,
    };

    let report = HostCapabilityProbe::probe(&cfg)?;
    let kernel_ok = report.host_kernel_prerequisites_met();
    let all_ok = report.host_prerequisites_satisfied();

    if args.json {
        let payload = serde_json::json!({
            "host_kernel_prerequisites_met": kernel_ok,
            "host_prerequisites_satisfied": all_ok,
            "report": report,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("OORT OCI Runtime Host Prerequisite Check (P2A-M1)");
        println!("Summary: {}", report.summary_status);
        println!(
            "Execution Qualification Pending: {}",
            report.execution_qualification_pending
        );
        println!("Host Kernel Prerequisites Met: {kernel_ok}");
        println!("Host Prerequisites Satisfied: {all_ok}");
        println!(
            "Platform: {} — os={} arch={} android_or_termux={} kernel={} ({})",
            format_cap_status(report.platform.status),
            report.platform_evidence.os,
            report.platform_evidence.arch,
            report.platform_evidence.is_android_or_termux,
            report
                .platform_evidence
                .kernel_release
                .as_deref()
                .unwrap_or("unknown"),
            report.platform.reason
        );
        for cap in [
            &report.user_namespaces,
            &report.cgroups_v2,
            &report.network_namespaces,
            &report.seccomp,
        ] {
            println!(
                "{}: {} — {}",
                cap.name,
                format_cap_status(cap.status),
                cap.reason
            );
        }
        match &report.runtime_state_dir {
            Some(cap) => println!(
                "runtime_state_dir: {} — {}",
                format_cap_status(cap.status),
                cap.reason
            ),
            None => println!(
                "runtime_state_dir: CONFIGURED_UNVERIFIED — no --state-dir provided to inspect"
            ),
        }
        println!(
            "runtime_binary: {} — {}",
            format_cap_status(report.runtime_binary.status),
            report.runtime_binary.reason
        );
        println!("TOCTOU Note: {}", report.runtime_binary.toctou_note);
    }

    if report.runtime_binary.status == HostCapabilityStatus::Unavailable {
        return Err(NsepError::RuntimeError(report.runtime_binary.reason));
    }
    if let Some(state_cap) = &report.runtime_state_dir {
        if matches!(
            state_cap.status,
            HostCapabilityStatus::Unavailable | HostCapabilityStatus::Unsupported
        ) {
            return Err(NsepError::RuntimeError(state_cap.reason.clone()));
        }
    }
    if args.strict && !all_ok {
        return Err(NsepError::RuntimeError(format!(
            "strict host prerequisite check failed: {}",
            report.summary_status
        )));
    }

    Ok(())
}

fn build_selected_runtime(
    enclave_dir: &Path,
    oci_args: &OciExecutionCliArgs,
) -> nsep_core::error::Result<Box<dyn WorkloadRuntime>> {
    let want_oci = match oci_args.runtime {
        Some(RuntimeModeArg::Oci) => true,
        Some(RuntimeModeArg::Simulated) => {
            if oci_args.runtime_bin.is_some()
                || oci_args.runtime_sha256.is_some()
                || oci_args.runtime_kind.is_some()
                || oci_args.oci_state_dir.is_some()
                || oci_args.cgroup_manager.is_some()
                || !oci_args.workload_args.is_empty()
            {
                return Err(NsepError::RuntimeError(
                    "OCI-only flags (`--runtime-bin`, `--runtime-sha256`, `--runtime-kind`, `--oci-state-dir`, `--cgroup-manager`, `--arg`) cannot be combined with `--runtime simulated`"
                        .to_string(),
                ));
            }
            false
        }
        None => oci_args.runtime_bin.is_some(),
    };

    if !want_oci {
        if oci_args.runtime_sha256.is_some()
            || oci_args.runtime_kind.is_some()
            || oci_args.oci_state_dir.is_some()
            || oci_args.cgroup_manager.is_some()
            || !oci_args.workload_args.is_empty()
        {
            return Err(NsepError::RuntimeError(
                "OCI flags require `--runtime oci` together with explicit `--runtime-bin` and `--runtime-sha256`"
                    .to_string(),
            ));
        }
        eprintln!(
            "[{SIMULATED_MARKER}] Using LocalSoftwareEnclaveIdentityProvider, SimulatedAttestationProvider, FileAntiRollbackStore, and SimulatedWorkloadRuntime."
        );
        return Ok(Box::new(SimulatedWorkloadRuntime));
    }

    // Fail closed with zero fallback to SimulatedWorkloadRuntime.
    let bin_path = oci_args.runtime_bin.clone().ok_or_else(|| {
        NsepError::RuntimeError(
            "OCI runtime mode requires explicit `--runtime-bin <abs_path>` (ambient `$PATH` discovery is forbidden; zero fallback to simulation)"
                .to_string(),
        )
    })?;
    let expected_sha256 = oci_args.runtime_sha256.clone().ok_or_else(|| {
        NsepError::RuntimeError(
            "OCI runtime mode requires explicit enterprise-pinned `--runtime-sha256 <64-hex>` (refusing unpinned runtime execution)"
                .to_string(),
        )
    })?;

    let mut cfg = OciRuntimeAdapterConfig::new(
        enclave_dir.to_path_buf(),
        RuntimeBinaryConfig {
            path: bin_path,
            expected_sha256: Some(expected_sha256),
            expected_kind: oci_args.runtime_kind.map(Into::into),
            version_timeout_ms: 2_000,
        },
    );
    cfg.oci_state_root = oci_args.oci_state_dir.clone();
    if let Some(mgr) = oci_args.cgroup_manager {
        cfg.cgroup_manager = mgr.into();
    }
    cfg.workload_args = oci_args.workload_args.clone();

    let adapter = OciRuntimeAdapter::new(cfg)?;
    adapter.ensure_admission_ready()?;
    eprintln!(
        "[OORT-OCI] Using non-simulated rootless OciRuntimeAdapter (local identity, attestation, and FileAntiRollbackStore remain Phase 1/2-A software primitives until Phase 3 hardware attestation)."
    );
    Ok(Box::new(adapter))
}

fn run_runtime_cleanup(args: RuntimeCleanupArgs) -> nsep_core::error::Result<()> {
    let runtime_override = match (args.runtime_bin, args.runtime_sha256) {
        (Some(path), Some(sha)) => Some(RuntimeBinaryConfig {
            path,
            expected_sha256: Some(sha),
            expected_kind: args.runtime_kind.map(Into::into),
            version_timeout_ms: 2_000,
        }),
        (Some(_), None) => {
            return Err(NsepError::RuntimeError(
                "`runtime cleanup --runtime-bin` requires explicit `--runtime-sha256`".to_string(),
            ));
        }
        (None, _) => None,
    };

    let scope = match (&args.vendor_id, &args.app_id) {
        (Some(v), Some(a)) => Some((v.as_str(), a.as_str())),
        _ => None,
    };

    let report = recover_local_enclave_runtime_and_orphans_at_trust_store_path(
        &args.enclave_dir,
        &args.trust_store,
        scope,
        runtime_override.as_ref(),
        args.cgroup_manager.into(),
        args.reconcile,
    )?;

    let reconcile_required = report.execution_recoveries.iter().any(|r| {
        matches!(
            r.disposition,
            OrphanRecoveryDisposition::KilledLiveOrphanRequiresReconciliation
                | OrphanRecoveryDisposition::CleanedStoppedOrphanRequiresReconciliation
        )
    });

    if args.json {
        let payload = serde_json::json!({
            "reconcile_required": reconcile_required,
            "report": report,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("OORT OCI Runtime Recovery & Orphan Cleanup (P2A-M4/M6)");
        println!(
            "Cleaned orphaned staging dirs: {}; anti-rollback temp files: {}",
            report.cleaned_staging_dirs, report.cleaned_anti_rollback_temps
        );
        if report.execution_recoveries.is_empty() {
            println!("Execution journals inspected: 0 (clean)");
        } else {
            for rec in &report.execution_recoveries {
                println!(
                    "Scope {} -> {:?} (container={:?}, killed_live={}, deleted_state={}, removed_bundle={}, id_gen_mismatch={})",
                    rec.scope_id,
                    rec.disposition,
                    rec.container_id,
                    rec.killed_live_container,
                    rec.deleted_runtime_state,
                    rec.removed_bundle_dir,
                    rec.identity_generation_mismatch,
                );
            }
        }
        if reconcile_required {
            println!(
                "Reconciliation barrier active: rerun with `--reconcile` after operator verification to allow new deployments."
            );
        }
    }

    Ok(())
}
