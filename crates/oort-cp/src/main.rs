//! `oort-cp`: Enterprise-side air-gapped control plane CLI for OORT (NSEP v0.1).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use nsep_core::capsule::{
    approve_capsule, approve_capsule_for_local_enclave_at_trust_store_path,
    ensure_existing_dir_nofollow, inspect_path_strict,
    verify_capsule_for_local_enclave_with_policy_at_trust_store_path, verify_capsule_with_policy,
    OfflineVerificationPolicy,
};
use nsep_core::control_plane::{
    deploy_for_local_enclave_with_options_at_trust_store_path,
    import_capsule_to_local_enclave_with_options_at_trust_store_path,
    recover_local_enclave_runtime_and_orphans_at_trust_store_path,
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
use nsep_core::providers::{
    EnclaveIdentityProvider, EnclaveInstanceIdentity, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider, LocalSoftwareRecipientKeyProvider, RecipientKeyProvider,
    SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for(&err);
            eprintln!("oort-cp error: {err}");
            ExitCode::from(code)
        }
    }
}

fn exit_code_for(err: &NsepError) -> u8 {
    err.cli_exit_code()
}

fn run(cli: Cli) -> nsep_core::error::Result<()> {
    match cli.command {
        Commands::Keygen(args) => match args.role {
            EnterpriseKeyRoleArg::Approval | EnterpriseKeyRoleArg::Metering => {
                let role = match args.role {
                    EnterpriseKeyRoleArg::Approval => KeyRole::EnterpriseApproval,
                    EnterpriseKeyRoleArg::Metering => KeyRole::EnterpriseMetering,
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
            let opts = ControlPlaneOptions {
                policy: args
                    .policy
                    .to_verification_policy(false, recipient_prov.is_some()),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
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
            let opts = ControlPlaneOptions {
                policy: args.policy.to_verification_policy(true, false),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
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
            let opts = ControlPlaneOptions {
                policy: args.policy.to_verification_policy(true, false),
                recipient_provider: recipient_prov
                    .as_ref()
                    .map(|p| p as &dyn RecipientKeyProvider),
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
