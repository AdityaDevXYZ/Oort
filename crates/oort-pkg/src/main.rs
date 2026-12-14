//! `oort-pkg`: Vendor-side packaging, signing, inspection, and verification CLI for OORT (NSEP v0.1).

#![forbid(unsafe_code)]

use std::path::PathBuf;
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
            eprintln!("oort-pkg error: {err}");
            ExitCode::from(code)
        }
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
    }
}
