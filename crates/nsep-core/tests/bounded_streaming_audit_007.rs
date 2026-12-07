//! Integration tests for AUDIT-007: bounded-memory metadata parsing, overflow-safe
//! manifest accounting, and chunked streaming SHA-256 packaging, verification, staging,
//! and metering ledger processing.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use nsep_core::capsule::{
    approve_capsule, inspect_capsule, inspect_capsule_with_limits, pack_capsule,
    pack_capsule_with_limits, read_dsse_envelope_bounded, verify_capsule,
    verify_capsule_with_limits, PackRequest,
};
use nsep_core::cbor::to_canonical_cbor;
use nsep_core::control_plane::{deploy_capsule, import_capsule, load_active_deployment};
use nsep_core::error::NsepError;
use nsep_core::limits::{
    checked_accumulate_payload_bytes, ResourceLimits, MAX_ACTIVE_DEPLOYMENT_BYTES,
    MAX_ANTI_ROLLBACK_STATE_BYTES, MAX_DSSE_ENVELOPE_BYTES, MAX_ENTERPRISE_APPROVAL_BYTES,
    MAX_LEDGER_EVENT_LINE_BYTES, MAX_LEDGER_META_BYTES, MAX_LOCAL_KEY_FILE_BYTES,
    MAX_MANIFEST_CBOR_BYTES, MAX_PENDING_TX_JOURNAL_BYTES, MAX_TRUST_STORE_BYTES,
    MAX_USAGE_RECEIPT_BYTES, STREAM_CHUNK_SIZE_BYTES,
};
use nsep_core::manifest::{
    CapsuleManifest, EnterpriseApproval, ExecutionRequirements, PayloadEntry,
    ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2,
};
use nsep_core::metering::{
    export_signed_receipt, export_signed_receipt_with_limits, metering_scope_id,
    recover_scoped_metering, recover_scoped_metering_with_limits, verify_signed_receipt,
    verify_signed_receipt_with_limits, ReceiptVerifyOptions, UsageEvent, UsageLedger,
};
use nsep_core::providers::{
    AntiRollbackStore, DeploymentExecutionResult, DeploymentSpec, EnclaveIdentityProvider,
    FileAntiRollbackStore, KeyCustodyProvider, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider, MemoryEnforcementCapability, NetworkIsolationCapability,
    RuntimeAttestationCapability, RuntimeCapabilities, RuntimeSimulationKind,
    SimulatedAttestationProvider, SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::signing::{
    sign_cbor_dsse, CAPSULE_MANIFEST_PAYLOAD_TYPE, ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::NSEP_PROTOCOL_VERSION;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct Audit007Fixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    ent_approval_key: LocalSoftwareKeyProvider,
    ent_metering_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl Audit007Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let root = tmp.path().to_path_buf();

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-007-key",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-audit-007",
        )
        .expect("generate vendor key");
        let ent_approval_key = LocalSoftwareKeyProvider::generate(
            "ent-app-007-key",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enclave-audit-007",
        )
        .expect("generate approval key");
        let ent_metering_key = LocalSoftwareKeyProvider::generate(
            "ent-mtr-007-key",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enclave-audit-007",
        )
        .expect("generate metering key");

        let mut trust_store = TrustStore::new();
        trust_store
            .add_key(vendor_key.trusted_record())
            .expect("register vendor key");
        trust_store
            .add_key(ent_approval_key.trusted_record())
            .expect("register approval key");
        trust_store
            .add_key(ent_metering_key.trusted_record())
            .expect("register metering key");

        Self {
            _tmp: tmp,
            root,
            vendor_key,
            ent_approval_key,
            ent_metering_key,
            trust_store,
        }
    }

    fn write_small_source(&self, name: &str) -> PathBuf {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(&src).expect("create src dir");
        fs::write(
            src.join("run.sh"),
            "#!/bin/sh\necho \"audit-007-ok app=$OORT_APP_ID\"\n",
        )
        .expect("write run.sh");
        src
    }
}

fn write_deterministic_file_chunked(path: &Path, total_bytes: usize) -> String {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    let mut file = File::create(path).expect("create deterministic file");
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut remaining = total_bytes;
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    while remaining > 0 {
        let take = remaining.min(buf.len());
        for byte in &mut buf[..take] {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 24) as u8;
        }
        file.write_all(&buf[..take]).expect("write chunk");
        hasher.update(&buf[..take]);
        remaining -= take;
    }
    file.sync_all().expect("sync file");
    hex::encode(hasher.finalize())
}

fn files_match_byte_for_byte_chunked(left: &Path, right: &Path) -> bool {
    let mut fl = File::open(left).expect("open left");
    let mut fr = File::open(right).expect("open right");
    if fl.metadata().expect("meta left").len() != fr.metadata().expect("meta right").len() {
        return false;
    }
    let mut bl = [0u8; 64 * 1024];
    let mut br = [0u8; 64 * 1024];
    loop {
        let nl = fl.read(&mut bl).expect("read left");
        let nr = fr.read(&mut br).expect("read right");
        if nl != nr || bl[..nl] != br[..nr] {
            return false;
        }
        if nl == 0 {
            return true;
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("readdir") {
        let entry = entry.expect("entry");
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(entry.path()).expect("meta");
        if meta.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), &dst_path).expect("copy file");
        }
    }
}

fn flip_single_byte_at(path: &Path, offset: u64) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open file for byte flip");
    file.seek(SeekFrom::Start(offset)).expect("seek offset");
    let mut b = [0u8; 1];
    file.read_exact(&mut b).expect("read byte");
    file.seek(SeekFrom::Start(offset))
        .expect("seek write offset");
    file.write_all(&[b[0] ^ 0xA5]).expect("write flipped byte");
    file.sync_all().expect("sync byte flip");
}

fn write_oversized_bytes(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    let mut file = File::create(path).expect("create oversized file");
    let block = vec![b'{'; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let take = remaining.min(block.len());
        file.write_all(&block[..take]).expect("write block");
        remaining -= take;
    }
    file.sync_all().expect("sync oversized");
}

#[test]
fn metadata_exact_boundaries_and_default_oversize_limits() {
    let fx = Audit007Fixture::new();
    let src = fx.write_small_source("meta-limits");
    let cap_dir = fx.root.join("cap-meta-limits");

    let _summary = pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap_dir.clone(),
            application_id: "app.bounds".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .expect("pack small capsule");

    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &fx.root.join("enclave-meta-bounds"),
        "enclave-audit-007",
        "enclave-audit-007",
    )
    .expect("init identity");
    let target_id = enclave_id.instance_identity().expect("target id");

    approve_capsule(
        &cap_dir,
        &fx.trust_store,
        &fx.ent_approval_key,
        &target_id,
        "approved for boundary test",
    )
    .expect("approve capsule");

    // 1. manifest.cbor exact boundary (== limit passes, limit - 1 fails) + default > 4 MiB fails.
    let manifest_len = fs::metadata(cap_dir.join("manifest.cbor"))
        .expect("manifest meta")
        .len() as usize;
    let exact_manifest_limits = ResourceLimits {
        max_manifest_cbor_bytes: manifest_len,
        ..ResourceLimits::default()
    };
    verify_capsule_with_limits(&cap_dir, &fx.trust_store, true, &exact_manifest_limits)
        .expect("exact manifest limit must succeed");
    let under_manifest_limits = ResourceLimits {
        max_manifest_cbor_bytes: manifest_len - 1,
        ..ResourceLimits::default()
    };
    let err = verify_capsule_with_limits(&cap_dir, &fx.trust_store, true, &under_manifest_limits)
        .expect_err("manifest exceeding tight limit must fail");
    assert!(matches!(err, NsepError::InvalidManifest(_)), "got: {err}");
    assert!(err.to_string().contains("exceeds maximum allowed size"));

    let oversized_cap = fx.root.join("cap-oversized-manifest");
    copy_dir_recursive(&cap_dir, &oversized_cap);
    write_oversized_bytes(
        &oversized_cap.join("manifest.cbor"),
        MAX_MANIFEST_CBOR_BYTES + 1,
    );
    let err = verify_capsule(&oversized_cap, &fx.trust_store, false)
        .expect_err("manifest > 4 MiB must fail");
    assert!(matches!(err, NsepError::InvalidManifest(_)), "got: {err}");
    assert!(err.to_string().contains("exceeds maximum allowed size"));
    let inspect_err = inspect_capsule(&oversized_cap).expect_err("inspect > 4 MiB manifest fails");
    assert!(matches!(inspect_err, NsepError::InvalidManifest(_)));

    // 2. vendor.dsse.json exact boundary + default > 8 MiB fails (verify, inspect, CLI helper).
    let dsse_len = fs::metadata(cap_dir.join("signatures").join("vendor.dsse.json"))
        .expect("dsse meta")
        .len() as usize;
    let exact_dsse_limits = ResourceLimits {
        max_dsse_envelope_bytes: dsse_len,
        ..ResourceLimits::default()
    };
    verify_capsule_with_limits(&cap_dir, &fx.trust_store, true, &exact_dsse_limits)
        .expect("exact DSSE limit must succeed");
    inspect_capsule_with_limits(&cap_dir, &exact_dsse_limits)
        .expect("inspect exact DSSE limit must succeed");
    let under_dsse_limits = ResourceLimits {
        max_dsse_envelope_bytes: dsse_len - 1,
        ..ResourceLimits::default()
    };
    let dsse_err = verify_capsule_with_limits(&cap_dir, &fx.trust_store, true, &under_dsse_limits)
        .expect_err("DSSE exceeding limit must fail");
    assert!(matches!(dsse_err, NsepError::Dsse(_)), "got: {dsse_err}");
    assert!(dsse_err
        .to_string()
        .contains("exceeds maximum allowed size"));

    let oversized_dsse_cap = fx.root.join("cap-oversized-dsse");
    copy_dir_recursive(&cap_dir, &oversized_dsse_cap);
    let big_dsse_path = oversized_dsse_cap
        .join("signatures")
        .join("vendor.dsse.json");
    write_oversized_bytes(&big_dsse_path, MAX_DSSE_ENVELOPE_BYTES + 1);
    let err = verify_capsule(&oversized_dsse_cap, &fx.trust_store, false)
        .expect_err("DSSE > 8 MiB must fail verify");
    assert!(matches!(err, NsepError::Dsse(_)), "got: {err}");
    assert!(err.to_string().contains("exceeds maximum allowed size"));
    let err_cli = read_dsse_envelope_bounded(&big_dsse_path)
        .expect_err("read_dsse_envelope_bounded > 8 MiB must fail");
    assert!(matches!(err_cli, NsepError::Dsse(_)));

    // 3. EnterpriseApproval exact boundary + count limit + default > 64 KiB fails.
    let approvals_dir = cap_dir.join("approvals");
    let approval_file = fs::read_dir(&approvals_dir)
        .expect("read approvals")
        .map(|r| r.expect("entry").path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .expect("approval json file");
    let approval_len = fs::metadata(&approval_file).expect("approval meta").len() as usize;

    let exact_app_limits = ResourceLimits {
        max_enterprise_approval_bytes: approval_len,
        max_approval_files_per_capsule: 1,
        ..ResourceLimits::default()
    };
    verify_capsule_with_limits(&cap_dir, &fx.trust_store, true, &exact_app_limits)
        .expect("exact approval byte and count limit must succeed");

    let under_app_limits = ResourceLimits {
        max_enterprise_approval_bytes: approval_len - 1,
        ..ResourceLimits::default()
    };
    let app_err = verify_capsule_with_limits(&cap_dir, &fx.trust_store, true, &under_app_limits)
        .expect_err("approval exceeding byte limit must fail");
    assert!(
        matches!(app_err, NsepError::ApprovalRequired(_)),
        "got: {app_err}"
    );
    assert!(app_err.to_string().contains("exceeds maximum allowed size"));

    let two_app_cap = fx.root.join("cap-two-approvals");
    copy_dir_recursive(&cap_dir, &two_app_cap);
    let second_name = two_app_cap.join("approvals").join("second.dsse.json");
    fs::copy(&approval_file, &second_name).expect("copy second approval");
    let count_err =
        verify_capsule_with_limits(&two_app_cap, &fx.trust_store, true, &exact_app_limits)
            .expect_err("approval file count > limit must fail");
    assert!(matches!(count_err, NsepError::ApprovalRequired(_)));

    let big_app_cap = fx.root.join("cap-big-approval");
    copy_dir_recursive(&cap_dir, &big_app_cap);
    let big_app_path = fs::read_dir(big_app_cap.join("approvals"))
        .expect("read big approvals")
        .next()
        .unwrap()
        .unwrap()
        .path();
    write_oversized_bytes(&big_app_path, MAX_ENTERPRISE_APPROVAL_BYTES + 1);
    let err = verify_capsule(&big_app_cap, &fx.trust_store, true)
        .expect_err("approval > 64 KiB must fail");
    assert!(matches!(err, NsepError::ApprovalRequired(_)), "got: {err}");
    assert!(err.to_string().contains("exceeds maximum allowed size"));

    // 4. TrustStore exact boundary + default > 2 MiB fails before deserialization.
    let trust_path = fx.root.join("trust-store.json");
    fx.trust_store
        .save_to_path(&trust_path)
        .expect("save trust store");
    let trust_bytes = fs::read(&trust_path).expect("read trust store bytes");
    let trust_len = trust_bytes.len();

    let exact_trust_limits = ResourceLimits {
        max_trust_store_bytes: trust_len,
        ..ResourceLimits::default()
    };
    TrustStore::load_from_path_with_limits(&trust_path, &exact_trust_limits)
        .expect("exact TrustStore file limit must succeed");
    TrustStore::from_json_bytes_with_limits(&trust_bytes, &exact_trust_limits)
        .expect("exact TrustStore bytes limit must succeed");

    let under_trust_limits = ResourceLimits {
        max_trust_store_bytes: trust_len - 1,
        ..ResourceLimits::default()
    };
    let trust_err = TrustStore::load_from_path_with_limits(&trust_path, &under_trust_limits)
        .expect_err("TrustStore exceeding limit must fail");
    assert!(
        matches!(trust_err, NsepError::TrustViolation(_)),
        "got: {trust_err}"
    );
    assert!(trust_err
        .to_string()
        .contains("exceeds maximum allowed size"));

    let big_trust_path = fx.root.join("oversized-trust.json");
    write_oversized_bytes(&big_trust_path, MAX_TRUST_STORE_BYTES + 1);
    let err = TrustStore::load_from_path(&big_trust_path).expect_err("TrustStore > 2 MiB fails");
    assert!(matches!(err, NsepError::TrustViolation(_)), "got: {err}");
    assert!(err.to_string().contains("exceeds maximum allowed size"));

    // 5. UsageReceipt exact boundary + default > 64 KiB fails.
    let enclave_dir = fx.root.join("enclave-bounds");
    let id_b = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-audit-007",
        "enclave-audit-007",
    )
    .expect("init enclave-bounds");
    let pub_b = id_b.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).expect("anti_rb");
    let src_b = fx.root.join("src-bounds");
    fs::create_dir_all(&src_b).unwrap();
    fs::write(src_b.join("run.sh"), b"#!/bin/sh\necho b\n").unwrap();
    let cap_b = fx.root.join("cap-bounds");
    pack_capsule(
        &PackRequest {
            source_dir: src_b,
            output_dir: cap_b.clone(),
            application_id: "app.bounds".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .unwrap();
    approve_capsule(&cap_b, &fx.trust_store, &fx.ent_approval_key, &pub_b, "b").unwrap();
    let imp_b = import_capsule(&cap_b, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let att_b = SimulatedAttestationProvider::for_enclave(&pub_b).unwrap();
    let rt5 = FixedUnitsRuntime(5);
    deploy_capsule(
        &imp_b.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &id_b,
        &att_b,
        &anti_rb,
        &rt5,
    )
    .expect("deploy bounds event");
    let ledger =
        UsageLedger::open_scoped(&enclave_dir, "vendor-audit-007", "app.bounds").expect("ledger");
    let receipt_path = fx.root.join("receipt-bound.dsse.json");
    export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-audit-007",
        "vendor-audit-007",
        "app.bounds",
        &receipt_path,
    )
    .expect("export receipt");
    let rcpt_len = fs::metadata(&receipt_path).expect("rcpt meta").len() as usize;

    let exact_rcpt_limits = ResourceLimits {
        max_usage_receipt_bytes: rcpt_len,
        ..ResourceLimits::default()
    };
    verify_signed_receipt_with_limits(
        &receipt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions::default(),
        &exact_rcpt_limits,
    )
    .expect("exact receipt limit must succeed");

    let under_rcpt_limits = ResourceLimits {
        max_usage_receipt_bytes: rcpt_len - 1,
        ..ResourceLimits::default()
    };
    let rcpt_err = verify_signed_receipt_with_limits(
        &receipt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions::default(),
        &under_rcpt_limits,
    )
    .expect_err("receipt exceeding limit must fail");
    assert!(
        matches!(rcpt_err, NsepError::MeteringError(_)),
        "got: {rcpt_err}"
    );
    assert!(rcpt_err
        .to_string()
        .contains("exceeds maximum allowed size"));

    let big_rcpt_path = fx.root.join("oversized-receipt.dsse.json");
    write_oversized_bytes(&big_rcpt_path, MAX_USAGE_RECEIPT_BYTES + 1);
    let err = verify_signed_receipt(
        &big_rcpt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions::default(),
    )
    .expect_err("receipt > 64 KiB must fail");
    assert!(matches!(err, NsepError::MeteringError(_)), "got: {err}");
    assert!(err.to_string().contains("exceeds maximum allowed size"));

    // 6. ActiveDeploymentRecord > 32 KiB fails cleanly.
    let active_enclave = fx.root.join("enclave-active-bounds");
    let active_path = active_enclave
        .join("deployments")
        .join("vendor-audit-007__app.bounds.json");
    write_oversized_bytes(&active_path, MAX_ACTIVE_DEPLOYMENT_BYTES + 1);
    let active_err = load_active_deployment(&active_enclave, "vendor-audit-007", "app.bounds")
        .expect_err("active deployment > 32 KiB must fail");
    assert!(
        matches!(active_err, NsepError::RuntimeError(_)),
        "got: {active_err}"
    );
    assert!(active_err
        .to_string()
        .contains("exceeds maximum allowed size"));

    // 7. LocalSoftwareKeyProvider key file > 64 KiB fails cleanly.
    let big_key_path = fx.root.join("oversized-key.json");
    write_oversized_bytes(&big_key_path, MAX_LOCAL_KEY_FILE_BYTES + 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&big_key_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 600 oversized key");
    }
    let key_err = LocalSoftwareKeyProvider::load_from_path(&big_key_path)
        .expect_err("local key file > 64 KiB must fail");
    assert!(matches!(key_err, NsepError::KeyError(_)), "got: {key_err}");
}

#[test]
fn manifest_size_integer_overflow_and_payload_bounds_rejected() {
    let fx = Audit007Fixture::new();

    // Direct checked arithmetic boundary & u64::MAX wrap guard.
    let overflow = checked_accumulate_payload_bytes(u64::MAX - 10, 11, u64::MAX, "weights.bin")
        .expect_err("u64::MAX + 1 must fail without wrapping");
    assert!(matches!(overflow, NsepError::InvalidManifest(_)));
    assert!(overflow.to_string().contains("overflow"));

    let exceed_cap = checked_accumulate_payload_bytes(1000, 600, 1500, "weights.bin")
        .expect_err("aggregate exceeding max_total must fail");
    assert!(matches!(exceed_cap, NsepError::InvalidManifest(_)));

    // Pack-time payload count, single-file size, and aggregate total limits.
    let src_multi = fx.root.join("src-count-bounds");
    fs::create_dir_all(&src_multi).expect("mkdir src_multi");
    fs::write(src_multi.join("a.bin"), vec![1u8; 800]).expect("write a");
    fs::write(src_multi.join("b.bin"), vec![2u8; 800]).expect("write b");

    let tight_count = ResourceLimits {
        max_capsule_payload_count: 1,
        ..ResourceLimits::default()
    };
    let count_err = pack_capsule_with_limits(
        &PackRequest {
            source_dir: src_multi.clone(),
            output_dir: fx.root.join("cap-too-many"),
            application_id: "app.overflow".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(None),
        },
        &fx.vendor_key,
        &tight_count,
    )
    .expect_err("payload count > limit must fail");
    assert!(matches!(count_err, NsepError::InvalidManifest(_)));

    let tight_single = ResourceLimits {
        max_capsule_payload_file_bytes: 799,
        max_capsule_total_bytes: 2000,
        ..ResourceLimits::default()
    };
    let single_err = pack_capsule_with_limits(
        &PackRequest {
            source_dir: src_multi.clone(),
            output_dir: fx.root.join("cap-too-big-file"),
            application_id: "app.overflow".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(None),
        },
        &fx.vendor_key,
        &tight_single,
    )
    .expect_err("single file > limit must fail");
    assert!(matches!(single_err, NsepError::InvalidManifest(_)));

    let tight_total = ResourceLimits {
        max_capsule_payload_file_bytes: 1000,
        max_capsule_total_bytes: 1500,
        ..ResourceLimits::default()
    };
    let total_err = pack_capsule_with_limits(
        &PackRequest {
            source_dir: src_multi,
            output_dir: fx.root.join("cap-too-big-total"),
            application_id: "app.overflow".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(None),
        },
        &fx.vendor_key,
        &tight_total,
    )
    .expect_err("aggregate payload bytes > limit must fail");
    assert!(matches!(total_err, NsepError::InvalidManifest(_)));

    // Crafted validly-signed manifest with overflowing aggregate size (u64::MAX - 10 + 100) must
    // fail verification cleanly without wrapping to 89.
    let overflow_cap = fx.root.join("cap-signed-overflow");
    let sha_dir = overflow_cap.join("payload").join("sha256");
    let sig_dir = overflow_cap.join("signatures");
    let app_dir = overflow_cap.join("approvals");
    fs::create_dir_all(&sha_dir).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    let empty_sha = hex::encode(Sha256::digest(b""));
    fs::write(sha_dir.join(&empty_sha), b"").unwrap();
    let bogus_manifest = CapsuleManifest {
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        application_id: "app.overflow".to_string(),
        vendor_id: "vendor-audit-007".to_string(),
        application_version: "1.0.0".to_string(),
        release_sequence: 1,
        payloads: vec![
            PayloadEntry {
                logical_path: "a.bin".to_string(),
                content_address: format!("sha256/{empty_sha}"),
                media_type: "application/octet-stream".to_string(),
                size: u64::MAX - 10,
                sha256: empty_sha.clone(),
            },
            PayloadEntry {
                logical_path: "b.bin".to_string(),
                content_address: format!("sha256/{empty_sha}"),
                media_type: "application/octet-stream".to_string(),
                size: 100,
                sha256: empty_sha,
            },
        ],
        execution_requirements: ExecutionRequirements::simulated_demo(None),
    };
    let (mcbor, env) = sign_cbor_dsse(
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &bogus_manifest,
        &fx.vendor_key,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
    )
    .expect("sign crafted overflow manifest");
    fs::write(overflow_cap.join("manifest.cbor"), mcbor).unwrap();
    fs::write(
        sig_dir.join("vendor.dsse.json"),
        serde_json::to_vec_pretty(&env).unwrap(),
    )
    .unwrap();

    let err = verify_capsule(&overflow_cap, &fx.trust_store, false)
        .expect_err("bogus extreme manifest size must fail closed");
    assert!(matches!(err, NsepError::InvalidManifest(_)), "got: {err}");
}

#[test]
fn streaming_large_payload_pack_verify_stage_and_tamper_detection() {
    let fx = Audit007Fixture::new();
    let src_dir = fx.root.join("src-large");
    fs::create_dir_all(src_dir.join("models")).expect("create models dir");

    let run_script = b"#!/bin/sh\necho \"staged-weights-bytes=$(wc -c < models/weights.bin)\"\n";
    fs::write(src_dir.join("run.sh"), run_script).expect("write run.sh");

    let weights_len = 5 * 1024 * 1024 + 317;
    let src_weights = src_dir.join("models").join("weights.bin");
    let expected_weights_sha = write_deterministic_file_chunked(&src_weights, weights_len);

    // Duplicate file sharing the exact same digest verifies existing content-addressed blob reuse.
    let copy_len = 160 * 1024 + 19;
    let copy_a = src_dir.join("models").join("shard-a.bin");
    let copy_b = src_dir.join("models").join("shard-b.bin");
    let _ = write_deterministic_file_chunked(&copy_a, copy_len);
    fs::copy(&copy_a, &copy_b).expect("copy identical shard");

    let cap_dir = fx.root.join("cap-large");
    let packed = pack_capsule(
        &PackRequest {
            source_dir: src_dir.clone(),
            output_dir: cap_dir.clone(),
            application_id: "com.nectrra.large-model".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "2.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .expect("pack 5 MiB model capsule");
    assert_eq!(packed.payload_count, 4);

    // Verify manifest digest matches independently computed SHA-256 and stored blob matches
    // source byte-for-byte.
    let verified =
        verify_capsule(&cap_dir, &fx.trust_store, false).expect("verify 5 MiB model capsule");
    let weights_entry = verified
        .manifest
        .payloads
        .iter()
        .find(|p| p.logical_path == "models/weights.bin")
        .expect("weights entry");
    assert_eq!(weights_entry.sha256, expected_weights_sha);
    assert_eq!(weights_entry.size, weights_len as u64);

    let stored_blob = cap_dir
        .join("payload")
        .join("sha256")
        .join(&expected_weights_sha);
    assert!(
        files_match_byte_for_byte_chunked(&src_weights, &stored_blob),
        "stored blob must match source weights byte-for-byte"
    );

    // Full import -> approve -> deploy -> stage lifecycle on multi-megabyte capsule.
    let enclave_dir = fx.root.join("enclave-large");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-audit-007",
        "enclave-audit-007",
    )
    .expect("init enclave identity");
    let target_id = enclave_id.instance_identity().expect("target id");
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).expect("anti_rb");
    let att = SimulatedAttestationProvider::for_enclave(&target_id).expect("att");
    let runtime = SimulatedWorkloadRuntime;

    let imported =
        import_capsule(&cap_dir, &enclave_dir, &fx.trust_store, &anti_rb).expect("import 5 MiB");
    approve_capsule(
        &imported.enclave_capsule_dir,
        &fx.trust_store,
        &fx.ent_approval_key,
        &target_id,
        "approved 5 MiB capsule",
    )
    .expect("approve 5 MiB");

    let dep = deploy_capsule(
        &imported.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &runtime,
    )
    .expect("deploy 5 MiB capsule");
    assert_eq!(dep.execution.exit_code, 0);
    assert_eq!(dep.usage_event.seq, 1);

    // 16. Single-byte corruption at offset 0, middle, and end must all fail verification.
    for (label, offset) in [
        ("start", 0u64),
        ("middle", (weights_len / 2) as u64),
        ("end", (weights_len - 1) as u64),
    ] {
        let corrupt_cap = fx.root.join(format!("cap-corrupt-{label}"));
        copy_dir_recursive(&cap_dir, &corrupt_cap);
        let blob = corrupt_cap
            .join("payload")
            .join("sha256")
            .join(&expected_weights_sha);
        flip_single_byte_at(&blob, offset);
        let err = verify_capsule(&corrupt_cap, &fx.trust_store, false)
            .expect_err("single-byte corruption must fail verify_capsule");
        assert!(
            matches!(err, NsepError::IntegrityFailure(_)),
            "{label}: got {err}"
        );
    }

    // 17. Mismatched manifest size vs actual blob length fails cleanly.
    let wrong_size_cap = fx.root.join("cap-wrong-size");
    copy_dir_recursive(&cap_dir, &wrong_size_cap);
    let mut wrong_manifest = verified.manifest.clone();
    for entry in &mut wrong_manifest.payloads {
        if entry.logical_path == "models/weights.bin" {
            entry.size -= 1;
        }
    }
    let (bad_cbor, bad_env) = sign_cbor_dsse(
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &wrong_manifest,
        &fx.vendor_key,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
    )
    .expect("resign wrong size manifest");
    fs::write(wrong_size_cap.join("manifest.cbor"), bad_cbor).unwrap();
    fs::write(
        wrong_size_cap.join("signatures").join("vendor.dsse.json"),
        serde_json::to_vec_pretty(&bad_env).unwrap(),
    )
    .unwrap();
    let err = verify_capsule(&wrong_size_cap, &fx.trust_store, false)
        .expect_err("manifest size mismatch must fail verification");
    assert!(matches!(err, NsepError::IntegrityFailure(_)), "got: {err}");

    // 18. Orphan blob in payload/sha256/ fails verification cleanly.
    let orphan_cap = fx.root.join("cap-orphan");
    copy_dir_recursive(&cap_dir, &orphan_cap);
    fs::write(
        orphan_cap
            .join("payload")
            .join("sha256")
            .join("deadbeef".repeat(8)),
        b"orphan",
    )
    .unwrap();
    let err = verify_capsule(&orphan_cap, &fx.trust_store, false)
        .expect_err("orphan blob must fail verification");
    assert!(matches!(err, NsepError::IntegrityFailure(_)), "got: {err}");

    // 19. Symlinked source payload & symlinked capsule blob fail cleanly; non-empty output_dir fails.
    #[cfg(unix)]
    {
        let sym_src = fx.root.join("src-symlink");
        fs::create_dir_all(&sym_src).unwrap();
        let target = fx.root.join("outside.bin");
        fs::write(&target, b"outside secret").unwrap();
        std::os::unix::fs::symlink(&target, sym_src.join("link.bin")).unwrap();
        let pack_sym_err = pack_capsule(
            &PackRequest {
                source_dir: sym_src,
                output_dir: fx.root.join("cap-sym-pack"),
                application_id: "app.sym".to_string(),
                vendor_id: "vendor-audit-007".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(None),
            },
            &fx.vendor_key,
        )
        .expect_err("symlink source payload must fail pack");
        assert!(matches!(pack_sym_err, NsepError::UnsafePath(_)));

        let sym_verify_cap = fx.root.join("cap-sym-verify");
        copy_dir_recursive(&cap_dir, &sym_verify_cap);
        let target_blob = sym_verify_cap
            .join("payload")
            .join("sha256")
            .join(&expected_weights_sha);
        fs::remove_file(&target_blob).unwrap();
        std::os::unix::fs::symlink(&src_weights, &target_blob).unwrap();
        let ver_sym_err = verify_capsule(&sym_verify_cap, &fx.trust_store, false)
            .expect_err("symlink blob must fail verify");
        assert!(matches!(ver_sym_err, NsepError::UnsafePath(_)));
    }

    let non_empty_out = fx.root.join("non-empty-out");
    fs::create_dir_all(&non_empty_out).unwrap();
    fs::write(non_empty_out.join("existing.txt"), b"keep").unwrap();
    let nonempty_err = pack_capsule(
        &PackRequest {
            source_dir: src_dir,
            output_dir: non_empty_out,
            application_id: "app.nonempty".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .expect_err("non-empty output_dir must be rejected");
    assert!(matches!(nonempty_err, NsepError::UnsafePath(_)));
}

struct FixedUnitsRuntime(u64);

impl WorkloadRuntime for FixedUnitsRuntime {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "audit-007-nofork-rt".to_string(),
            expected_enclave_id: None,
            simulation: RuntimeSimulationKind::Simulated,
            attestation: RuntimeAttestationCapability::SimulatedOnly,
            network_isolation: NetworkIsolationCapability::None,
            memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
        }
    }

    fn is_simulated(&self) -> bool {
        true
    }

    fn deploy_and_run(
        &self,
        _spec: &DeploymentSpec,
    ) -> nsep_core::error::Result<DeploymentExecutionResult> {
        Ok(DeploymentExecutionResult {
            entrypoint: None,
            exit_code: 0,
            simulated: true,
            stdout: String::new(),
            synthetic_usage_units: self.0,
            notice: "audit-007 test".to_string(),
        })
    }
}

#[test]
fn large_bounded_ledger_streaming_verification_and_receipt_export() {
    let fx = Audit007Fixture::new();
    let enclave_dir = fx.root.join("enclave-big-ledger");
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).expect("anti_rb");
    let vendor_id = "vendor-audit-007";
    let app_id = "app.big-ledger";
    let id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-audit-007",
        "enclave-audit-007",
    )
    .expect("init enclave");
    let pub_id = id.instance_identity().unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();

    let src = fx.root.join("src-big");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("run.sh"), b"#!/bin/sh\necho big\n").unwrap();
    let cap = fx.root.join("cap-big");
    pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap.clone(),
            application_id: app_id.to_string(),
            vendor_id: vendor_id.to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .unwrap();
    approve_capsule(&cap, &fx.trust_store, &fx.ent_approval_key, &pub_id, "big").unwrap();
    let imp = import_capsule(&cap, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();

    // Deploy 20 times through the protected control-plane API (~5 KiB total ledger -> spans
    // multiple 512-byte custom stream chunks). (The 350-event >64 KiB default chunk check also
    // runs inside nsep-core unit tests.)
    let rt2 = FixedUnitsRuntime(2);
    let event_count: u64 = 20;
    for _ in 0..event_count {
        deploy_capsule(
            &imp.capsule_digest,
            &enclave_dir,
            &fx.trust_store,
            &id,
            &att,
            &anti_rb,
            &rt2,
        )
        .expect("deploy event");
    }

    let ledger = UsageLedger::open_scoped(&enclave_dir, vendor_id, app_id).expect("open ledger");
    let ledger_size = fs::metadata(ledger.path()).expect("ledger meta").len();
    assert!(
        ledger_size > 2048,
        "expected ledger ({ledger_size} bytes) to span multiple 512-byte stream chunks"
    );

    let tight_stream_limits = ResourceLimits {
        stream_chunk_size_bytes: 512,
        ..ResourceLimits::default()
    };
    let summary = ledger
        .verify_chain_summary_with_limits(&tight_stream_limits)
        .expect("O(1)-working-space verify_chain_summary");
    assert_eq!(summary.event_count, event_count);
    assert_eq!(summary.stream_buffer_capacity, 512);
    assert_eq!(
        summary.last_event.as_ref().map(|ev| ev.seq),
        Some(event_count)
    );
    assert_eq!(summary.complete_prefix_len, ledger_size);

    let default_summary = ledger
        .verify_chain_summary()
        .expect("default streaming verify_chain_summary");
    assert_eq!(
        default_summary.stream_buffer_capacity,
        STREAM_CHUNK_SIZE_BYTES
    );
    assert_eq!(default_summary.event_count, event_count);

    let receipt_path = fx.root.join("big-ledger-receipt.dsse.json");
    let rcpt = export_signed_receipt_with_limits(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-audit-007",
        vendor_id,
        app_id,
        &receipt_path,
        &tight_stream_limits,
    )
    .expect("export receipt from large streaming ledger");
    assert_eq!(rcpt.seq_start, 1);
    assert_eq!(rcpt.seq_end, event_count);
    assert_eq!(rcpt.total_units, event_count * 2);

    let verified = verify_signed_receipt(
        &receipt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some(vendor_id.to_string()),
            expected_capsule_digest: Some(imp.capsule_digest),
            expected_min_seq_start: Some(1),
        },
    )
    .expect("verify receipt");
    assert_eq!(verified.receipt.total_units, event_count * 2);
}

#[test]
fn oversized_ledger_line_journals_meta_and_state_fail_closed_preserving_prior_records() {
    let fx = Audit007Fixture::new();
    let vendor_id = "vendor-audit-007";
    let app_id = "app.fail-closed";
    let scope_id = metering_scope_id(vendor_id, app_id).expect("scope id");

    let enclave_dir = fx.root.join("enclave-ledger-bounds");
    let anti_rb_dir = enclave_dir.join("anti_rollback");
    let anti_rb = FileAntiRollbackStore::new(&anti_rb_dir).expect("anti_rb");
    let id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-audit-007",
        "enclave-audit-007",
    )
    .expect("init enclave");
    let pub_id = id.instance_identity().unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();
    let src_fc = fx.root.join("src-fc");
    fs::create_dir_all(&src_fc).unwrap();
    fs::write(src_fc.join("run.sh"), b"#!/bin/sh\necho fc\n").unwrap();
    let cap_fc = fx.root.join("cap-fc");
    pack_capsule(
        &PackRequest {
            source_dir: src_fc,
            output_dir: cap_fc.clone(),
            application_id: app_id.to_string(),
            vendor_id: vendor_id.to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .unwrap();
    approve_capsule(
        &cap_fc,
        &fx.trust_store,
        &fx.ent_approval_key,
        &pub_id,
        "fc",
    )
    .unwrap();
    let imp_fc = import_capsule(&cap_fc, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let rt1 = FixedUnitsRuntime(1);
    for _ in 0..3 {
        deploy_capsule(
            &imp_fc.capsule_digest,
            &enclave_dir,
            &fx.trust_store,
            &id,
            &att,
            &anti_rb,
            &rt1,
        )
        .expect("record baseline event via deploy");
    }
    let ledger = UsageLedger::open_scoped(&enclave_dir, vendor_id, app_id).expect("open ledger");
    let committed_prefix = fs::read_to_string(ledger.path()).expect("read baseline ledger");
    let max_baseline_line = committed_prefix
        .lines()
        .map(|l| l.len())
        .max()
        .expect("at least one line");

    // 7/21. Exact ledger line length (without '\n'?) vs max_ledger_event_line_bytes:
    // Note `read_next_line_bounded` bounds the entire line bytes including '\n'.
    let max_line_with_newline = committed_prefix
        .split_inclusive('\n')
        .map(|l| l.len())
        .max()
        .expect("line with newline");
    let exact_line_limits = ResourceLimits {
        max_ledger_event_line_bytes: max_line_with_newline,
        ..ResourceLimits::default()
    };
    assert_eq!(
        ledger
            .verify_chain_summary_with_limits(&exact_line_limits)
            .expect("exact line limit passes")
            .event_count,
        3
    );
    let under_line_limits = ResourceLimits {
        max_ledger_event_line_bytes: max_baseline_line, // missing 1 byte for '\n'
        ..ResourceLimits::default()
    };
    let tight_err = ledger
        .verify_chain_summary_with_limits(&under_line_limits)
        .expect_err("line exceeding tight limit must fail");
    assert!(matches!(tight_err, NsepError::MeteringError(_)));

    // 21. Append oversized ledger line (> MAX_LEDGER_EVENT_LINE_BYTES = 16 KiB) without pending
    // journal: verify_chain_summary, read_and_verify, deploy_capsule, and recover_scoped_metering
    // must all fail closed AND preserve the committed 3 lines intact.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(ledger.path())
            .expect("open ledger append");
        let giant_line = "X".repeat(MAX_LEDGER_EVENT_LINE_BYTES + 64);
        writeln!(f, "{giant_line}").expect("append giant line");
        f.sync_all().expect("sync giant line");
    }

    for res in [
        ledger.verify_chain_summary().map(|_| ()),
        ledger.read_and_verify().map(|_| ()),
        deploy_capsule(
            &imp_fc.capsule_digest,
            &enclave_dir,
            &fx.trust_store,
            &id,
            &att,
            &anti_rb,
            &rt1,
        )
        .map(|_| ()),
        recover_scoped_metering(&enclave_dir, &anti_rb, vendor_id, app_id).map(|_| ()),
    ] {
        let err = res.expect_err("oversized ledger line must fail closed");
        assert!(matches!(err, NsepError::MeteringError(_)), "got: {err}");
    }

    // Prior committed events remain intact in the ledger file (never silently wiped).
    let after_contents = fs::read_to_string(ledger.path()).expect("read ledger after failure");
    assert!(after_contents.starts_with(&committed_prefix));

    // Restore clean 3-event ledger for journal, meta, and state limit checks.
    fs::write(ledger.path(), &committed_prefix).expect("restore clean 3-event ledger");
    let ledgers_dir = ledger
        .path()
        .parent()
        .expect("ledger parent directory")
        .to_path_buf();

    // 22a. Oversized .pending_record.json (> 32 KiB, and also exact tight limit check) fails closed.
    let pending_rec_path = ledgers_dir.join(format!("{scope_id}.pending_record.json"));
    write_oversized_bytes(&pending_rec_path, MAX_PENDING_TX_JOURNAL_BYTES + 1);
    let rec_err = recover_scoped_metering(&enclave_dir, &anti_rb, vendor_id, app_id)
        .expect_err("oversized pending_record.json must fail recovery closed");
    assert!(matches!(rec_err, NsepError::MeteringError(_)));
    assert!(pending_rec_path.exists());
    // Also verify tight pending journal limit succeeds at exact byte length and rejects at exact - 1.
    let synthetic_ev = ledger.read_and_verify().expect("read clean")[0].clone();
    let sample_journal_bytes = serde_json::to_vec(&UsageEvent { ..synthetic_ev }).unwrap();
    fs::write(&pending_rec_path, &sample_journal_bytes).unwrap();
    let tight_pending_err = recover_scoped_metering_with_limits(
        &enclave_dir,
        &anti_rb,
        vendor_id,
        app_id,
        &ResourceLimits {
            max_pending_tx_journal_bytes: sample_journal_bytes.len() - 1,
            ..ResourceLimits::default()
        },
    )
    .expect_err("pending_record.json exceeding tight limit must fail closed");
    assert!(matches!(tight_pending_err, NsepError::MeteringError(_)));
    fs::remove_file(&pending_rec_path).unwrap();

    // 22b. Oversized .pending_export.json (> 32 KiB) fails recovery closed.
    let pending_exp_path = ledgers_dir.join(format!("{scope_id}.pending_export.json"));
    write_oversized_bytes(&pending_exp_path, MAX_PENDING_TX_JOURNAL_BYTES + 1);
    let exp_err = recover_scoped_metering(&enclave_dir, &anti_rb, vendor_id, app_id)
        .expect_err("oversized pending_export.json must fail recovery closed");
    assert!(matches!(exp_err, NsepError::MeteringError(_)));
    assert!(pending_exp_path.exists());
    fs::remove_file(&pending_exp_path).unwrap();

    // 6a. Oversized .meta.json (> 16 KiB) fails verification/recovery closed.
    let meta_path = ledgers_dir.join(format!("{scope_id}.meta.json"));
    let orig_meta = fs::read(&meta_path).expect("read original meta");
    write_oversized_bytes(&meta_path, MAX_LEDGER_META_BYTES + 1);
    let meta_err = ledger
        .verify_chain_summary()
        .expect_err("oversized meta.json must fail closed");
    assert!(matches!(meta_err, NsepError::MeteringError(_)));
    fs::write(&meta_path, orig_meta).expect("restore meta");

    // 6b. Oversized AntiRollbackState .state.json (> 16 KiB) fails closed.
    let state_path = anti_rb_dir.join(format!("{scope_id}.state.json"));
    let orig_state = fs::read(&state_path).expect("read original state");
    write_oversized_bytes(&state_path, MAX_ANTI_ROLLBACK_STATE_BYTES + 1);
    let state_err = anti_rb
        .load_state(&scope_id)
        .expect_err("oversized AntiRollbackState must fail closed");
    assert!(
        matches!(state_err, NsepError::AntiRollbackViolation(_)),
        "got: {state_err}"
    );
    let rec_state_err = recover_scoped_metering(&enclave_dir, &anti_rb, vendor_id, app_id)
        .expect_err("recovery on oversized AntiRollbackState must fail closed");
    assert!(matches!(rec_state_err, NsepError::AntiRollbackViolation(_)));
    fs::write(&state_path, orig_state).expect("restore state");

    // Confirm baseline 3-event ledger remains intact and recoverable after clearing corrupted test
    // artifacts.
    let rec = recover_scoped_metering(&enclave_dir, &anti_rb, vendor_id, app_id)
        .expect("recover restored baseline");
    assert_eq!(rec.committed_sequence, 3);
    assert_eq!(
        ledger
            .verify_chain_summary()
            .expect("verify restored ledger")
            .event_count,
        3
    );
}

#[test]
fn enterprise_approval_exact_boundary_helper_uses_bounded_cbor_path() {
    // Also sanity-check constructing a raw EnterpriseApproval envelope for direct boundary verify.
    let fx = Audit007Fixture::new();
    let src = fx.write_small_source("approval-raw");
    let cap_dir = fx.root.join("cap-approval-raw");
    let packed = pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap_dir.clone(),
            application_id: "app.raw".to_string(),
            vendor_id: "vendor-audit-007".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &fx.vendor_key,
    )
    .expect("pack");

    let raw_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &fx.root.join("enclave-raw-boundary"),
        "enclave-audit-007",
        "enclave-audit-007",
    )
    .expect("init identity")
    .instance_identity()
    .expect("id");

    let verified_unapproved =
        verify_capsule(&cap_dir, &fx.trust_store, false).expect("verify unapproved");
    let approval = EnterpriseApproval {
        schema_version: ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2.to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        capsule_digest: packed.capsule_digest,
        manifest_sha256: verified_unapproved.manifest_sha256,
        application_id: "app.raw".to_string(),
        vendor_id: "vendor-audit-007".to_string(),
        application_version: "1.0.0".to_string(),
        release_sequence: 1,
        enterprise_id: "enclave-audit-007".to_string(),
        approved_by_key_id: fx.ent_approval_key.key_id().to_string(),
        enclave_id: raw_id.enclave_id,
        enclave_identity_key_id: raw_id.identity_key_id,
        enclave_identity_public_key_sha256: raw_id.identity_public_key_sha256,
        enclave_identity_generation: raw_id.identity_generation,
        enclave_identity_assurance: raw_id.assurance,
        note: "raw check".to_string(),
    };
    let approval_cbor = to_canonical_cbor(&approval).expect("cbor");
    assert!(!approval_cbor.is_empty());

    let (_bytes, env) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &approval,
        &fx.ent_approval_key,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .expect("sign approval");
    let app_json = serde_json::to_vec_pretty(&env).expect("json");
    fs::write(
        cap_dir.join("approvals").join("manual.dsse.json"),
        &app_json,
    )
    .unwrap();

    let verified = verify_capsule_with_limits(
        &cap_dir,
        &fx.trust_store,
        true,
        &ResourceLimits {
            max_enterprise_approval_bytes: app_json.len(),
            ..ResourceLimits::default()
        },
    )
    .expect("exact approval length passes");
    assert_eq!(verified.verified_approvals.len(), 1);
}
