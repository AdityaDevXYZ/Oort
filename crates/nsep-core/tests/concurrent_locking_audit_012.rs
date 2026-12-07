//! Deterministic multi-process OS advisory locking tests for AUDIT-012.
//!
//! Spawns genuine separate OS child processes (`std::env::current_exe()` invoking the env-gated
//! `__audit012_worker_dispatch` worker entrypoint) synchronized deterministically via OS pipes
//! (`stdin` / `stdout` `@OORT_W@:` handshake lines) and `SIGKILL` / normal exit / unwind
//! termination — avoiding timing assumptions or thread-only tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use nsep_core::capsule::{approve_capsule, pack_capsule, PackRequest};
use nsep_core::control_plane::{
    deploy_capsule, deploy_for_local_enclave_at_trust_store_path, import_capsule,
    list_imported_capsules, load_active_deployment_for_enclave, load_imported_capsule,
    recover_active_deployment, recover_imported_capsules, update_capsule,
};
use nsep_core::error::NsepError;
use nsep_core::lock::{
    acquire_enclave_lock, acquire_scoped_metering_locks, LockMode, LockWait, ENV_LOCK_TIMEOUT_MS,
};
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::metering::{
    export_local_enclave_signed_receipt_at_trust_store_path, export_signed_receipt,
    metering_scope_id, recover_scoped_metering, verify_signed_receipt, ReceiptVerifyOptions,
    UsageLedger,
};
use nsep_core::providers::{
    AntiRollbackStore, DeploymentExecutionResult, DeploymentSpec, EnclaveIdentityProvider,
    EnclaveInstanceIdentity, FileAntiRollbackStore, KeyCustodyProvider,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, MemoryEnforcementCapability,
    NetworkIsolationCapability, RuntimeAttestationCapability, RuntimeCapabilities,
    RuntimeSimulationKind, SimulatedAttestationProvider, SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use tempfile::TempDir;

const WORKER_MARKER: &str = "@OORT_W@:";

struct WorkerProc {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl WorkerProc {
    fn spawn(mode: &str, envs: &[(&str, &str)]) -> Self {
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.arg("--exact")
            .arg("__audit012_worker_dispatch")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env("OORT_AUDIT012_WORKER", "1")
            .env("OORT_W_MODE", mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn worker process");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("stdout pipe"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn read_msg(&mut self) -> String {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line).expect("read worker line");
            if n == 0 {
                let stderr = if let Some(mut e) = self.child.stderr.take() {
                    let mut s = String::new();
                    let _ = std::io::Read::read_to_string(&mut e, &mut s);
                    s
                } else {
                    String::new()
                };
                panic!("worker exited unexpectedly before sending message; stderr: {stderr}");
            }
            let trimmed = line.trim();
            if let Some((_, rest)) = trimmed.split_once(WORKER_MARKER) {
                return rest.to_string();
            }
        }
    }

    fn send_line(&mut self, msg: &str) {
        if let Some(stdin) = self.stdin.as_mut() {
            writeln!(stdin, "{msg}").expect("write stdin to worker");
            stdin.flush().expect("flush stdin");
        }
    }

    fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn wait_exit(mut self) {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait worker");
        assert!(status.success(), "worker exited with {status}");
    }
}

impl Drop for WorkerProc {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn read_stdin_line() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().to_string()
}

fn emit_worker(msg: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n{WORKER_MARKER}{msg}").expect("emit worker msg");
    out.flush().expect("flush stdout");
}

fn env_req(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("missing env `{k}`"))
}

fn parse_lock_mode(s: &str) -> LockMode {
    match s {
        "shared" => LockMode::Shared,
        "excl" | "exclusive" => LockMode::Exclusive,
        other => panic!("unknown lock mode `{other}`"),
    }
}

fn parse_wait_mode(s: &str) -> LockWait {
    if s == "block" {
        LockWait::Blocking
    } else if s == "nonblock" {
        LockWait::NonBlocking
    } else if let Some(ms) = s.strip_prefix("timeout:") {
        LockWait::Timeout(Duration::from_millis(ms.parse().expect("ms")))
    } else {
        panic!("unknown wait mode `{s}`");
    }
}

fn error_tag(err: &NsepError) -> &'static str {
    match err {
        NsepError::LockError(_) => "LOCK",
        NsepError::UnsafePath(_) => "UNSAFE",
        NsepError::TrustViolation(_) => "TRUST",
        NsepError::AntiRollbackViolation(_) => "ARB",
        NsepError::MeteringError(_) => "METER",
        NsepError::UpdateRejected(_) => "UPDATE",
        NsepError::KeyError(_) => "KEY",
        NsepError::IntegrityFailure(_) => "INTEGRITY",
        NsepError::ApprovalRequired(_) => "APPROVAL",
        _ => "OTHER",
    }
}

#[test]
fn __audit012_worker_dispatch() {
    if std::env::var_os("OORT_AUDIT012_WORKER").is_none() {
        return;
    }

    let mode = env_req("OORT_W_MODE");
    match mode.as_str() {
        "hold_enclave_lock" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let lmode = parse_lock_mode(&env_req("OORT_W_LMODE"));
            let lwait = parse_wait_mode(&env_req("OORT_W_WAIT"));
            let action = env_req("OORT_W_ACTION");
            match acquire_enclave_lock(&enclave, lmode, lwait) {
                Ok(guard) => {
                    emit_worker(&format!("LOCKED:{}", std::process::id()));
                    match action.as_str() {
                        "stdin_gate" => {
                            let _ = read_stdin_line();
                            drop(guard);
                            emit_worker("RELEASED");
                        }
                        "error_return" => {
                            fn return_err_with_guard(
                                _held: nsep_core::lock::EnclaveLockGuard,
                            ) -> nsep_core::error::Result<()> {
                                Err(NsepError::RuntimeError("simulated failure".to_string()))
                            }
                            assert!(return_err_with_guard(guard).is_err());
                            emit_worker("RELEASED_ERR");
                        }
                        "panic_unwind" => {
                            let _ =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                    let _held = guard;
                                    panic!("simulated unwind");
                                }));
                            emit_worker("RELEASED_UNWIND");
                        }
                        other => panic!("unknown action `{other}`"),
                    }
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "wait_enclave_lock" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let lmode = parse_lock_mode(&env_req("OORT_W_LMODE"));
            let lwait = parse_wait_mode(&env_req("OORT_W_WAIT"));
            emit_worker("WAITING");
            match acquire_enclave_lock(&enclave, lmode, lwait) {
                Ok(guard) => {
                    emit_worker("ACQUIRED");
                    if std::env::var("OORT_W_GATE").is_ok() {
                        let _ = read_stdin_line();
                    }
                    drop(guard);
                    emit_worker("DONE");
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "cold_init_lock" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            emit_worker("READY");
            let _ = read_stdin_line();
            match acquire_enclave_lock(
                &enclave,
                LockMode::Exclusive,
                LockWait::Timeout(Duration::from_secs(10)),
            ) {
                Ok(_guard) => {
                    #[cfg(unix)]
                    let ino = {
                        use std::os::unix::fs::MetadataExt;
                        fs::symlink_metadata(enclave.join(".locks").join("enclave.lock"))
                            .expect("lock stat")
                            .ino()
                    };
                    #[cfg(not(unix))]
                    let ino = 0u64;
                    emit_worker(&format!("OK:{ino}"));
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "metering_record" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let digest = env_req("OORT_W_DIGEST");
            let count: usize = env_req("OORT_W_COUNT").parse().expect("count");
            let units: u64 = env_req("OORT_W_UNITS").parse().expect("units");
            struct NoForkRt(u64);
            impl WorkloadRuntime for NoForkRt {
                fn capabilities(&self) -> RuntimeCapabilities {
                    RuntimeCapabilities {
                        runtime_id: "audit-012-nofork-rt".to_string(),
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
                        notice: "audit-012 worker".to_string(),
                    })
                }
            }
            let rt = NoForkRt(units);
            emit_worker("READY");
            let _ = read_stdin_line();
            let mut seqs = Vec::new();
            for _ in 0..count {
                match deploy_for_local_enclave_at_trust_store_path(
                    &digest, &enclave, &ts_path, None, &rt,
                ) {
                    Ok(sum) => seqs.push(sum.usage_event.seq.to_string()),
                    Err(e) => {
                        emit_worker(&format!("ERR:{}:{e}", error_tag(&e)));
                        return;
                    }
                }
            }
            emit_worker(&format!("OK:{}", seqs.join(",")));
        }
        "ts_update_dummy" => {
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let key_id = env_req("OORT_W_KEY_ID");
            let k = LocalSoftwareKeyProvider::generate(
                &key_id,
                TrustDomain::Enterprise,
                KeyRole::EnterpriseMetering,
                "enc-012",
            )
            .expect("gen");
            let rec = k.trusted_record();
            emit_worker("READY");
            let _ = read_stdin_line();
            match TrustStore::update_at_path(&ts_path, |ts| ts.add_key(rec.clone())) {
                Ok(_) => emit_worker("OK"),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "export_local_ts" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let vendor = env_req("OORT_W_VENDOR");
            let app = env_req("OORT_W_APP");
            let key_path = PathBuf::from(env_req("OORT_W_KEY"));
            let out_path = PathBuf::from(env_req("OORT_W_OUT"));
            let key = LocalSoftwareKeyProvider::load_from_path(&key_path).expect("key");
            emit_worker("READY");
            let _ = read_stdin_line();
            match export_local_enclave_signed_receipt_at_trust_store_path(
                &enclave,
                Some(&ts_path),
                &key,
                None,
                &vendor,
                &app,
                &out_path,
            ) {
                Ok(rcpt) => emit_worker(&format!("OK:{}-{}", rcpt.seq_start, rcpt.seq_end)),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "hold_scope_lock" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let scope_id = env_req("OORT_W_SCOPE");
            match acquire_scoped_metering_locks(
                &enclave,
                &scope_id,
                LockMode::Exclusive,
                LockWait::Timeout(Duration::from_secs(10)),
            ) {
                Ok(_guard) => {
                    emit_worker("LOCKED");
                    let _ = read_stdin_line();
                    emit_worker("RELEASED");
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "metering_export" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let vendor = env_req("OORT_W_VENDOR");
            let app = env_req("OORT_W_APP");
            let key_path = PathBuf::from(env_req("OORT_W_KEY"));
            let out_path = PathBuf::from(env_req("OORT_W_OUT"));
            let key = LocalSoftwareKeyProvider::load_from_path(&key_path).expect("load key");
            let enclave_id = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave)
                .expect("id")
                .instance_identity()
                .expect("pub")
                .enclave_id;
            let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).expect("arb");
            let ledger = UsageLedger::open_scoped(&enclave, &vendor, &app).expect("ledger");
            emit_worker("READY");
            let _ = read_stdin_line();
            match export_signed_receipt(
                &ledger,
                &anti_rb,
                &key,
                &enclave_id,
                &vendor,
                &app,
                &out_path,
            ) {
                Ok(rcpt) => emit_worker(&format!("OK:{}-{}", rcpt.seq_start, rcpt.seq_end)),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "metering_recover" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let vendor = env_req("OORT_W_VENDOR");
            let app = env_req("OORT_W_APP");
            emit_worker("READY");
            let _ = read_stdin_line();
            let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).expect("arb");
            match recover_scoped_metering(&enclave, &anti_rb, &vendor, &app) {
                Ok(rep) => emit_worker(&format!("OK:{}", rep.committed_sequence)),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "deploy_capsule" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let digest = env_req("OORT_W_DIGEST");
            let store = TrustStore::load_from_path(&ts_path).expect("ts");
            let id_prov =
                LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave).expect("id");
            let pub_id = id_prov.instance_identity().expect("pub");
            let att = SimulatedAttestationProvider::for_enclave(&pub_id).expect("att");
            let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).expect("arb");
            let rt = SimulatedWorkloadRuntime;
            emit_worker("READY");
            let _ = read_stdin_line();
            match deploy_capsule(&digest, &enclave, &store, &id_prov, &att, &anti_rb, &rt) {
                Ok(sum) => emit_worker(&format!(
                    "OK:{}:{}",
                    sum.deployment.release_sequence, sum.deployment.capsule_digest
                )),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "recover_active" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let vendor = env_req("OORT_W_VENDOR");
            let app = env_req("OORT_W_APP");
            let store = TrustStore::load_from_path(&ts_path).expect("ts");
            let id_prov =
                LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave).expect("id");
            let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).expect("arb");
            emit_worker("READY");
            let _ = read_stdin_line();
            match recover_active_deployment(&enclave, &store, &id_prov, &anti_rb, &vendor, &app) {
                Ok(rep) => {
                    let dig = rep
                        .active_deployment
                        .map_or_else(|| "none".to_string(), |d| d.capsule_digest);
                    emit_worker(&format!("OK:{}:{dig}", rep.active_release_floor));
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "import_capsule" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let src_cap = PathBuf::from(env_req("OORT_W_CAP"));
            let store = TrustStore::load_from_path(&ts_path).expect("ts");
            let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).expect("arb");
            emit_worker("READY");
            let _ = read_stdin_line();
            match import_capsule(&src_cap, &enclave, &store, &anti_rb) {
                Ok(sum) => emit_worker(&format!("OK:{}", sum.capsule_digest)),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "recover_imports" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let store = TrustStore::load_from_path(&ts_path).expect("ts");
            emit_worker("READY");
            let _ = read_stdin_line();
            match recover_imported_capsules(&enclave, &store) {
                Ok(rep) => emit_worker(&format!("OK:{}", rep.verified_capsules)),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "identity_init" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            emit_worker("READY");
            let _ = read_stdin_line();
            match LocalSoftwareEnclaveIdentityProvider::initialize(
                &enclave,
                "ent-012",
                "enc-race-012",
            ) {
                Ok(p) => {
                    let id = p.instance_identity().expect("pub");
                    emit_worker(&format!("OK:{}", id.identity_key_id));
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "identity_rotate" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let key_path = PathBuf::from(env_req("OORT_W_KEY"));
            let store = TrustStore::load_from_path(&ts_path).expect("ts");
            let key = LocalSoftwareKeyProvider::load_from_path(&key_path).expect("key");
            emit_worker("READY");
            let _ = read_stdin_line();
            match LocalSoftwareEnclaveIdentityProvider::rotate_identity(
                &enclave,
                &store,
                &key,
                "concurrent rotation check",
            ) {
                Ok(p) => {
                    let id = p.instance_identity().expect("pub");
                    emit_worker(&format!(
                        "OK:{}:{}",
                        id.identity_generation, id.identity_key_id
                    ));
                }
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        "identity_read" => {
            let enclave = PathBuf::from(env_req("OORT_W_ENCLAVE"));
            let iters: usize = env_req("OORT_W_ITERS").parse().expect("iters");
            emit_worker("READY");
            let _ = read_stdin_line();
            for _ in 0..iters {
                match LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave) {
                    Ok(p) => {
                        let id = p.instance_identity().expect("pub");
                        assert!(id.identity_generation >= 1);
                    }
                    Err(e) => {
                        emit_worker(&format!("ERR:{}:{e}", error_tag(&e)));
                        return;
                    }
                }
            }
            emit_worker(&format!("OK:{iters}"));
        }
        "keygen_trust_store" => {
            let ts_path = PathBuf::from(env_req("OORT_W_TS"));
            let out_key = PathBuf::from(env_req("OORT_W_OUT"));
            let key_id = env_req("OORT_W_KEYID");
            emit_worker("READY");
            let _ = read_stdin_line();
            match LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
                &key_id,
                TrustDomain::Vendor,
                KeyRole::VendorRelease,
                "vendor-012",
                &out_key,
                Some(&ts_path),
            ) {
                Ok(k) => emit_worker(&format!("OK:{}", KeyCustodyProvider::key_id(&k))),
                Err(e) => emit_worker(&format!("ERR:{}:{e}", error_tag(&e))),
            }
        }
        other => panic!("unknown worker mode `{other}`"),
    }
}

struct Audit012Fixture {
    _tmp: TempDir,
    root: PathBuf,
    enclave: PathBuf,
    ts_path: PathBuf,
    trust_store: TrustStore,
    vendor_key: LocalSoftwareKeyProvider,
    ent_approval_key: LocalSoftwareKeyProvider,
    ent_meter_key_path: PathBuf,
    ent_approval_key_path: PathBuf,
    enclave_identity: EnclaveInstanceIdentity,
}

impl Audit012Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let enclave = root.join("enclave");

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-key-012",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-012",
        )
        .expect("vendor key");
        let ent_approval_key_path = root.join("ent-approval-012.key.json");
        let ent_approval_key = LocalSoftwareKeyProvider::generate(
            "ent-app-012",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-012",
        )
        .expect("approval key");
        ent_approval_key
            .save_to_path(&ent_approval_key_path)
            .expect("save approval key");

        let ent_meter_key_path = root.join("ent-meter-012.key.json");
        let ent_meter_key = LocalSoftwareKeyProvider::generate(
            "ent-meter-012",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "ent-012",
        )
        .expect("meter key");
        ent_meter_key
            .save_to_path(&ent_meter_key_path)
            .expect("save meter key");

        let mut store = TrustStore::new();
        store.add_key(vendor_key.trusted_record()).unwrap();
        store.add_key(ent_approval_key.trusted_record()).unwrap();
        store.add_key(ent_meter_key.trusted_record()).unwrap();
        let ts_path = root.join("trust_store.json");
        store.save_to_path(&ts_path).expect("save ts");

        let id_prov =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-012", "enc-012")
                .expect("init enclave identity");
        let enclave_identity = id_prov.instance_identity().expect("pub id");

        Self {
            _tmp: tmp,
            root,
            enclave,
            ts_path,
            trust_store: store,
            vendor_key,
            ent_approval_key,
            ent_meter_key_path,
            ent_approval_key_path,
            enclave_identity,
        }
    }

    fn build_approved_capsule(
        &self,
        dir_name: &str,
        app_id: &str,
        version: &str,
        seq: u64,
        tag: &str,
    ) -> (PathBuf, String) {
        let src = self.root.join(format!("src-{dir_name}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("payload.txt"),
            format!("#!/bin/sh\necho payload-{tag}-v{seq}\n"),
        )
        .unwrap();

        let cap = self.root.join(dir_name);
        let packed = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: app_id.to_string(),
                vendor_id: "vendor-012".to_string(),
                application_version: version.to_string(),
                release_sequence: seq,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "payload.txt".to_string(),
                )),
            },
            &self.vendor_key,
        )
        .expect("pack capsule");
        approve_capsule(
            &cap,
            &self.trust_store,
            &self.ent_approval_key,
            &self.enclave_identity,
            "approved for audit-012",
        )
        .expect("approve capsule");
        (cap, packed.capsule_digest)
    }
}

fn spawn_all_ready_then_go(workers: &mut [WorkerProc]) {
    for w in workers.iter_mut() {
        assert_eq!(w.read_msg(), "READY");
    }
    for w in workers.iter_mut() {
        w.send_line("GO");
    }
}

#[test]
fn lock_primitives_cross_process_exclusivity_shared_crash_and_safety() {
    let tmp = TempDir::new().unwrap();
    let enclave = tmp.path().join("enclave-prim");
    fs::create_dir_all(&enclave).unwrap();
    let enc_str = enclave.to_string_lossy().into_owned();

    // A: Exclusive lock prevents concurrent NonBlocking acquisition from another OS process.
    let mut holder = WorkerProc::spawn(
        "hold_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
            ("OORT_W_ACTION", "stdin_gate"),
        ],
    );
    assert!(holder.read_msg().starts_with("LOCKED:"));

    let mut challenger = WorkerProc::spawn(
        "wait_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
        ],
    );
    assert_eq!(challenger.read_msg(), "WAITING");
    assert!(challenger.read_msg().starts_with("ERR:LOCK:"));
    challenger.wait_exit();

    // Also bounded timeout fails cleanly before returning.
    let mut timed = WorkerProc::spawn(
        "wait_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "timeout:40"),
        ],
    );
    assert_eq!(timed.read_msg(), "WAITING");
    assert!(timed.read_msg().starts_with("ERR:LOCK:"));
    timed.wait_exit();

    // Release holder normally (D) -> next process immediately acquires.
    holder.send_line("GO");
    assert_eq!(holder.read_msg(), "RELEASED");
    holder.wait_exit();

    let mut after_exit = WorkerProc::spawn(
        "wait_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
        ],
    );
    assert_eq!(after_exit.read_msg(), "WAITING");
    assert_eq!(after_exit.read_msg(), "ACQUIRED");
    after_exit.wait_exit();

    // B & C: Two processes simultaneously hold Shared locks, while Exclusive fails NonBlocking;
    // when both Shared holders finish, Exclusive succeeds.
    let mut s1 = WorkerProc::spawn(
        "hold_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "shared"),
            ("OORT_W_WAIT", "nonblock"),
            ("OORT_W_ACTION", "stdin_gate"),
        ],
    );
    assert!(s1.read_msg().starts_with("LOCKED:"));

    let mut s2 = WorkerProc::spawn(
        "hold_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "shared"),
            ("OORT_W_WAIT", "nonblock"),
            ("OORT_W_ACTION", "stdin_gate"),
        ],
    );
    assert!(s2.read_msg().starts_with("LOCKED:"));

    let mut blocked_writer = WorkerProc::spawn(
        "wait_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
        ],
    );
    assert_eq!(blocked_writer.read_msg(), "WAITING");
    assert!(blocked_writer.read_msg().starts_with("ERR:LOCK:"));
    blocked_writer.wait_exit();

    s1.send_line("GO");
    assert_eq!(s1.read_msg(), "RELEASED");
    s1.wait_exit();
    // s2 still holds Shared -> writer still blocked.
    let mut still_blocked = WorkerProc::spawn(
        "wait_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
        ],
    );
    assert_eq!(still_blocked.read_msg(), "WAITING");
    assert!(still_blocked.read_msg().starts_with("ERR:LOCK:"));
    still_blocked.wait_exit();

    s2.send_line("GO");
    assert_eq!(s2.read_msg(), "RELEASED");
    s2.wait_exit();

    // F: Guards release cleanly on both error propagation and panic unwinding.
    for action in ["error_return", "panic_unwind"] {
        let mut h = WorkerProc::spawn(
            "hold_enclave_lock",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_LMODE", "excl"),
                ("OORT_W_WAIT", "nonblock"),
                ("OORT_W_ACTION", action),
            ],
        );
        assert!(h.read_msg().starts_with("LOCKED:"));
        assert!(h.read_msg().starts_with("RELEASED_"));
        h.wait_exit();

        let g = acquire_enclave_lock(&enclave, LockMode::Exclusive, LockWait::NonBlocking)
            .expect("lock must be free after unwind/error return");
        drop(g);
    }

    // E & H: SIGKILL forcible termination automatically releases kernel lock, while persistent
    // lock file remains present on disk with the exact same inode and stays reusable.
    let lock_file_path = enclave.join(".locks").join("enclave.lock");
    #[cfg(unix)]
    let orig_ino = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(&lock_file_path).unwrap().ino()
    };

    let mut doomed = WorkerProc::spawn(
        "hold_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
            ("OORT_W_ACTION", "stdin_gate"),
        ],
    );
    assert!(doomed.read_msg().starts_with("LOCKED:"));

    let mut waiter = WorkerProc::spawn(
        "wait_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "block"),
        ],
    );
    assert_eq!(waiter.read_msg(), "WAITING");
    // Forcibly kill holder process via SIGKILL.
    doomed.kill_and_wait();
    assert_eq!(waiter.read_msg(), "ACQUIRED");
    assert_eq!(waiter.read_msg(), "DONE");
    waiter.wait_exit();

    assert!(lock_file_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::symlink_metadata(&lock_file_path).unwrap().ino(),
            orig_ino
        );
    }

    // H2: Concurrent first-time lock file initialization across 8 OS processes locks ONE inode.
    let cold_enclave = tmp.path().join("cold-enclave");
    fs::create_dir_all(&cold_enclave).unwrap();
    let cold_str = cold_enclave.to_string_lossy().into_owned();
    let mut cold_workers: Vec<WorkerProc> = (0..8)
        .map(|_| WorkerProc::spawn("cold_init_lock", &[("OORT_W_ENCLAVE", &cold_str)]))
        .collect();
    spawn_all_ready_then_go(&mut cold_workers);
    let mut seen_inos = BTreeSet::new();
    for mut w in cold_workers {
        let msg = w.read_msg();
        assert!(msg.starts_with("OK:"), "cold init failed: {msg}");
        seen_inos.insert(msg);
        w.wait_exit();
    }
    assert_eq!(seen_inos.len(), 1, "all 8 processes must lock same inode");

    // Non-reentrancy + intra-process thread mutual exclusion check (Phase 2.11 & Phase 4.4).
    let g_main =
        acquire_enclave_lock(&enclave, LockMode::Exclusive, LockWait::NonBlocking).unwrap();
    let reentrant_err =
        acquire_enclave_lock(&enclave, LockMode::Exclusive, LockWait::NonBlocking).unwrap_err();
    assert!(matches!(reentrant_err, NsepError::LockError(_)));
    let thread_blocked = {
        let enc_c = enclave.clone();
        thread::spawn(move || {
            acquire_enclave_lock(&enc_c, LockMode::Exclusive, LockWait::NonBlocking)
        })
        .join()
        .unwrap()
    };
    assert!(matches!(thread_blocked, Err(NsepError::LockError(_))));
    drop(g_main);

    // G: Symlinks, directories, Unix sockets, and overly permissive lock files are refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // 1. Overly permissive lock file (0o644) -> UnsafePath.
        let bad_perm_enc = tmp.path().join("bad-perm-lock");
        fs::create_dir_all(bad_perm_enc.join(".locks")).unwrap();
        fs::set_permissions(
            bad_perm_enc.join(".locks"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let bad_lock = bad_perm_enc.join(".locks").join("enclave.lock");
        fs::write(&bad_lock, b"").unwrap();
        fs::set_permissions(&bad_lock, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            acquire_enclave_lock(&bad_perm_enc, LockMode::Exclusive, LockWait::NonBlocking)
                .unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        // 2. Symlink at lock file -> UnsafePath (does not modify target).
        let sym_enc = tmp.path().join("sym-lock");
        fs::create_dir_all(sym_enc.join(".locks")).unwrap();
        fs::set_permissions(sym_enc.join(".locks"), fs::Permissions::from_mode(0o700)).unwrap();
        let target = tmp.path().join("victim.txt");
        fs::write(&target, b"preserve").unwrap();
        std::os::unix::fs::symlink(&target, sym_enc.join(".locks").join("enclave.lock")).unwrap();
        assert!(matches!(
            acquire_enclave_lock(&sym_enc, LockMode::Exclusive, LockWait::NonBlocking).unwrap_err(),
            NsepError::UnsafePath(_)
        ));
        assert_eq!(fs::read(&target).unwrap(), b"preserve");

        // 3. Directory at lock file -> UnsafePath.
        let dir_enc = tmp.path().join("dir-lock");
        fs::create_dir_all(dir_enc.join(".locks").join("enclave.lock")).unwrap();
        fs::set_permissions(dir_enc.join(".locks"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            acquire_enclave_lock(&dir_enc, LockMode::Exclusive, LockWait::NonBlocking).unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        // 4. Non-regular socket at lock file -> UnsafePath.
        let sock_enc = tmp.path().join("sock-lock");
        fs::create_dir_all(sock_enc.join(".locks")).unwrap();
        fs::set_permissions(sock_enc.join(".locks"), fs::Permissions::from_mode(0o700)).unwrap();
        let _listener =
            std::os::unix::net::UnixListener::bind(sock_enc.join(".locks").join("enclave.lock"))
                .unwrap();
        assert!(matches!(
            acquire_enclave_lock(&sock_enc, LockMode::Exclusive, LockWait::NonBlocking)
                .unwrap_err(),
            NsepError::UnsafePath(_)
        ));
    }
}

#[test]
fn concurrent_multiprocess_metering_export_recovery_and_scope_isolation() {
    let fx = Audit012Fixture::new();
    let (cap_a, dig_a) = fx.build_approved_capsule("cap-a", "app-a", "1.0.0", 1, "a");
    let (cap_b, dig_b) = fx.build_approved_capsule("cap-b", "app-b", "1.0.0", 1, "b");
    let anti_rb = FileAntiRollbackStore::new(fx.enclave.join("anti_rollback")).unwrap();
    import_capsule(&cap_a, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();
    import_capsule(&cap_b, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();
    let enc_str = fx.enclave.to_string_lossy().into_owned();
    let ts_str = fx.ts_path.to_string_lossy().into_owned();
    let meter_key_str = fx.ent_meter_key_path.to_string_lossy().into_owned();

    // I & J: 6 OS processes concurrently deploy/record 5 events each (30 total) into ONE scope.
    let mut rec_workers: Vec<WorkerProc> = (0..6)
        .map(|_| {
            WorkerProc::spawn(
                "metering_record",
                &[
                    ("OORT_W_ENCLAVE", &enc_str),
                    ("OORT_W_TS", &ts_str),
                    ("OORT_W_DIGEST", &dig_a),
                    ("OORT_W_COUNT", "5"),
                    ("OORT_W_UNITS", "3"),
                ],
            )
        })
        .collect();
    spawn_all_ready_then_go(&mut rec_workers);

    let mut committed_seqs = BTreeSet::new();
    for mut w in rec_workers {
        let msg = w.read_msg();
        assert!(msg.starts_with("OK:"), "record failed: {msg}");
        for s in msg.strip_prefix("OK:").unwrap().split(',') {
            assert!(committed_seqs.insert(s.parse::<u64>().unwrap()));
        }
        w.wait_exit();
    }
    assert_eq!(committed_seqs.len(), 30);
    assert_eq!(*committed_seqs.iter().min().unwrap(), 1);
    assert_eq!(*committed_seqs.iter().max().unwrap(), 30);

    let ledger_a = UsageLedger::open_scoped(&fx.enclave, "vendor-012", "app-a").unwrap();
    let verified_events = ledger_a.read_and_verify().unwrap();
    assert_eq!(verified_events.len(), 30);
    assert_eq!(verified_events.last().unwrap().seq, 30);

    let anti_rb = FileAntiRollbackStore::new(fx.enclave.join("anti_rollback")).unwrap();
    let scope_a = metering_scope_id("vendor-012", "app-a").unwrap();
    let arb_state = anti_rb.load_state(&scope_a).unwrap().unwrap();
    assert_eq!(arb_state.last_sequence, 30);
    assert_eq!(
        arb_state.tail_hash,
        verified_events.last().unwrap().event_hash
    );

    // K: Record a second capsule group (say seq 31..=32 under same app/cap? Wait: seq 1..=30 is ONE
    // group, plus append a different unit_kind or digest so two groups exist) + 4 parallel exporters
    // compete safely: at most ONE wins per export group with zero duplicate/skipped ranges!
    let (cap_a2, dig_a2) = fx.build_approved_capsule("cap-a2", "app-a", "2.0.0", 2, "a2");
    import_capsule(&cap_a2, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();
    let rt_7 = SimulatedWorkloadRuntime;
    let id_p = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&fx.enclave).unwrap();
    let att_p =
        SimulatedAttestationProvider::for_enclave(&id_p.instance_identity().unwrap()).unwrap();
    let dep_31 = deploy_capsule(
        &dig_a2,
        &fx.enclave,
        &fx.trust_store,
        &id_p,
        &att_p,
        &anti_rb,
        &rt_7,
    )
    .unwrap();
    assert_eq!(dep_31.usage_event.seq, 31);

    let exp_out_dir = fx.root.join("concurrent-exports");
    fs::create_dir_all(&exp_out_dir).unwrap();
    let mut exp_workers: Vec<(PathBuf, WorkerProc)> = (0..4)
        .map(|i| {
            let out_file = exp_out_dir.join(format!("rcpt-{i}.dsse.json"));
            let w = WorkerProc::spawn(
                "metering_export",
                &[
                    ("OORT_W_ENCLAVE", &enc_str),
                    ("OORT_W_VENDOR", "vendor-012"),
                    ("OORT_W_APP", "app-a"),
                    ("OORT_W_KEY", &meter_key_str),
                    ("OORT_W_OUT", &out_file.to_string_lossy()),
                ],
            );
            (out_file, w)
        })
        .collect();
    for (_, w) in exp_workers.iter_mut() {
        assert_eq!(w.read_msg(), "READY");
    }
    for (_, w) in exp_workers.iter_mut() {
        w.send_line("GO");
    }

    let mut exported_ranges = Vec::new();
    for (out_file, mut w) in exp_workers {
        let msg = w.read_msg();
        if let Some(range) = msg.strip_prefix("OK:") {
            let verified =
                verify_signed_receipt(&out_file, &fx.trust_store, &ReceiptVerifyOptions::default())
                    .unwrap();
            exported_ranges.push((
                range.to_string(),
                verified.receipt.seq_start,
                verified.receipt.seq_end,
            ));
        } else {
            assert!(msg.starts_with("ERR:ARB:"), "unexpected export err: {msg}");
            assert!(!out_file.exists());
        }
        w.wait_exit();
    }
    exported_ranges.sort_by_key(|r| r.1);
    assert_eq!(exported_ranges.len(), 2);
    assert_eq!((exported_ranges[0].1, exported_ranges[0].2), (1, 30));
    assert_eq!((exported_ranges[1].1, exported_ranges[1].2), (31, 31));
    assert_eq!(
        anti_rb
            .load_state(&scope_a)
            .unwrap()
            .unwrap()
            .last_exported_sequence,
        31
    );

    // L: Concurrent recovery attempts across 4 OS processes remain consistent.
    let mut recover_workers: Vec<WorkerProc> = (0..4)
        .map(|_| {
            WorkerProc::spawn(
                "metering_recover",
                &[
                    ("OORT_W_ENCLAVE", &enc_str),
                    ("OORT_W_VENDOR", "vendor-012"),
                    ("OORT_W_APP", "app-a"),
                ],
            )
        })
        .collect();
    spawn_all_ready_then_go(&mut recover_workers);
    for mut w in recover_workers {
        assert_eq!(w.read_msg(), "OK:31");
        w.wait_exit();
    }

    // M: Concurrent operations on separate metering scopes do NOT block on `scope_a` lock:
    // hold `scope_a` exclusive lock in a child process while another child locks `scope_b`
    // exclusively and verifies `scope_b` completely unblocked! (Direct parallel L1-Shared record_event
    // writes also run across OS processes inside nsep-core tests.)
    let mut hold_a = WorkerProc::spawn(
        "hold_scope_lock",
        &[("OORT_W_ENCLAVE", &enc_str), ("OORT_W_SCOPE", &scope_a)],
    );
    assert_eq!(hold_a.read_msg(), "LOCKED");

    let scope_b = metering_scope_id("vendor-012", "app-b").unwrap();
    let mut hold_b = WorkerProc::spawn(
        "hold_scope_lock",
        &[("OORT_W_ENCLAVE", &enc_str), ("OORT_W_SCOPE", &scope_b)],
    );
    assert_eq!(hold_b.read_msg(), "LOCKED");
    hold_b.send_line("GO");
    assert_eq!(hold_b.read_msg(), "RELEASED");
    hold_b.wait_exit();

    hold_a.send_line("GO");
    assert_eq!(hold_a.read_msg(), "RELEASED");
    hold_a.wait_exit();

    // Deploy app-b once cleanly and verify both scopes remained isolated.
    let _ = deploy_for_local_enclave_at_trust_store_path(
        &dig_b,
        &fx.enclave,
        &fx.ts_path,
        None,
        &SimulatedWorkloadRuntime,
    )
    .unwrap();
    let ledger_b = UsageLedger::open_scoped(&fx.enclave, "vendor-012", "app-b").unwrap();
    assert_eq!(ledger_b.read_and_verify().unwrap().len(), 1);
    assert_eq!(ledger_a.read_and_verify().unwrap().len(), 31);
}

#[test]
fn concurrent_multiprocess_activation_floor_recovery_and_idempotency() {
    let fx = Audit012Fixture::new();
    let enc_str = fx.enclave.to_string_lossy().into_owned();
    let ts_str = fx.ts_path.to_string_lossy().into_owned();
    let anti_rb = FileAntiRollbackStore::new(fx.enclave.join("anti_rollback")).unwrap();
    let id_prov = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&fx.enclave).unwrap();

    // Import v1_a, conflicting v1_b (same seq 1), and v2 (seq 2).
    let (cap_v1_a, dig_v1_a) = fx.build_approved_capsule("act-v1a", "app-act", "1.0.0", 1, "1a");
    let (cap_v1_b, dig_v1_b) = fx.build_approved_capsule("act-v1b", "app-act", "1.0.0-b", 1, "1b");
    let (cap_v2, dig_v2) = fx.build_approved_capsule("act-v2", "app-act", "2.0.0", 2, "2");

    import_capsule(&cap_v1_a, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();
    import_capsule(&cap_v1_b, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();
    import_capsule(&cap_v2, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();

    // Q & R: 4 parallel workers deploy conflicting digests at seq=1 (2x v1_a, 2x v1_b).
    // Exactly one winning digest is committed (both of its workers succeed idempotently);
    // both workers for the conflicting digest fail cleanly with AntiRollbackViolation.
    let mut seq1_workers = vec![
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", &dig_v1_a),
            ],
        ),
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", &dig_v1_b),
            ],
        ),
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", &dig_v1_a),
            ],
        ),
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", &dig_v1_b),
            ],
        ),
    ];
    spawn_all_ready_then_go(&mut seq1_workers);
    let mut seq1_ok = BTreeSet::new();
    let mut ok_count = 0usize;
    let mut arb_err_count = 0usize;
    for mut w in seq1_workers {
        let msg = w.read_msg();
        if let Some(ok) = msg.strip_prefix("OK:") {
            ok_count += 1;
            seq1_ok.insert(ok.to_string());
        } else {
            assert!(msg.starts_with("ERR:ARB:"), "unexpected seq1 err: {msg}");
            arb_err_count += 1;
        }
        w.wait_exit();
    }
    assert_eq!(seq1_ok.len(), 1, "only one seq=1 digest may win");
    assert_eq!(
        ok_count, 2,
        "both identical deployments of winning digest succeed idempotently"
    );
    assert_eq!(
        arb_err_count, 2,
        "both conflicting digest deployments reject cleanly"
    );

    let active_1 = load_active_deployment_for_enclave(
        &fx.enclave,
        &fx.trust_store,
        &id_prov,
        "vendor-012",
        "app-act",
    )
    .unwrap()
    .unwrap();
    assert_eq!(active_1.release_sequence, 1);

    // N & O: Concurrent v2 deploy vs conflicting stale v1 deploy across OS processes never bypasses floor
    // and leaves ActiveDeploymentRecord consistent with AntiRollbackStore.
    let losing_v1 = if active_1.capsule_digest == dig_v1_a {
        &dig_v1_b
    } else {
        &dig_v1_a
    };
    let mut race_workers = vec![
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", &dig_v2),
            ],
        ),
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", losing_v1),
            ],
        ),
        WorkerProc::spawn(
            "deploy_capsule",
            &[
                ("OORT_W_ENCLAVE", &enc_str),
                ("OORT_W_TS", &ts_str),
                ("OORT_W_DIGEST", &dig_v2),
            ],
        ),
    ];
    spawn_all_ready_then_go(&mut race_workers);
    let mut v2_ok = 0usize;
    for mut w in race_workers {
        let msg = w.read_msg();
        if msg == format!("OK:2:{dig_v2}") {
            v2_ok += 1;
        } else {
            assert!(msg.starts_with("ERR:ARB:"), "unexpected race msg: {msg}");
        }
        w.wait_exit();
    }
    assert_eq!(v2_ok, 2);
    // Previously active v1 digest must also now be rejected as downgrade once v2 is active.
    let att_v1 = SimulatedAttestationProvider::for_enclave(&fx.enclave_identity).unwrap();
    let arb_v1 = FileAntiRollbackStore::new(fx.enclave.join("anti_rollback")).unwrap();
    assert!(matches!(
        deploy_capsule(
            &active_1.capsule_digest,
            &fx.enclave,
            &fx.trust_store,
            &id_prov,
            &att_v1,
            &arb_v1,
            &SimulatedWorkloadRuntime,
        ),
        Err(NsepError::AntiRollbackViolation(_))
    ));

    // P: Parallel recover_active_deployment calls agree cleanly on state & release floor.
    let mut rec_act_workers: Vec<WorkerProc> = (0..4)
        .map(|_| {
            WorkerProc::spawn(
                "recover_active",
                &[
                    ("OORT_W_ENCLAVE", &enc_str),
                    ("OORT_W_TS", &ts_str),
                    ("OORT_W_VENDOR", "vendor-012"),
                    ("OORT_W_APP", "app-act"),
                ],
            )
        })
        .collect();
    spawn_all_ready_then_go(&mut rec_act_workers);
    for mut w in rec_act_workers {
        assert_eq!(w.read_msg(), format!("OK:2:{dig_v2}"));
        w.wait_exit();
    }

    // Also test concurrent update_capsule serializes cleanly without corrupting active state.
    let (cap_v3, dig_v3) = fx.build_approved_capsule("act-v3", "app-act", "3.0.0", 3, "3");
    let enclave_arc = Arc::new(fx.enclave.clone());
    let ts_arc = Arc::new(fx.trust_store.clone());
    let b = Arc::new(Barrier::new(2));
    let mut ths = Vec::new();
    for _ in 0..2 {
        let enc = Arc::clone(&enclave_arc);
        let ts = Arc::clone(&ts_arc);
        let c = cap_v3.clone();
        let b2 = Arc::clone(&b);
        ths.push(thread::spawn(move || {
            let ip = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enc).unwrap();
            let att = SimulatedAttestationProvider::for_enclave(&ip.instance_identity().unwrap())
                .unwrap();
            let arb = FileAntiRollbackStore::new(enc.join("anti_rollback")).unwrap();
            b2.wait();
            update_capsule(&c, &enc, &ts, &ip, &att, &arb, &SimulatedWorkloadRuntime)
        }));
    }
    let up_res: Vec<_> = ths.into_iter().map(|h| h.join().unwrap()).collect();
    // One wins updating 2 -> 3, second observes active == 3 and rejects cleanly as identical/non-upgrade.
    let up_oks = up_res.iter().filter(|r| r.is_ok()).count();
    let up_errs = up_res
        .iter()
        .filter(|r| matches!(r, Err(NsepError::UpdateRejected(_))))
        .count();
    assert_eq!(up_oks, 1);
    assert_eq!(up_errs, 1);
    let final_act = load_active_deployment_for_enclave(
        &fx.enclave,
        &fx.trust_store,
        &id_prov,
        "vendor-012",
        "app-act",
    )
    .unwrap()
    .unwrap();
    assert_eq!(final_act.release_sequence, 3);
    assert_eq!(final_act.capsule_digest, dig_v3);
}

#[test]
fn concurrent_multiprocess_import_identity_and_trust_store() {
    let fx = Audit012Fixture::new();
    let (cap, dig) = fx.build_approved_capsule("imp-cap", "app-imp", "1.0.0", 1, "imp");
    let enc_str = fx.enclave.to_string_lossy().into_owned();
    let ts_str = fx.ts_path.to_string_lossy().into_owned();
    let cap_str = cap.to_string_lossy().into_owned();

    // S: 4 parallel processes simultaneously import the same capsule + 2 run import recovery.
    let mut imp_workers: Vec<WorkerProc> = (0..4)
        .map(|_| {
            WorkerProc::spawn(
                "import_capsule",
                &[
                    ("OORT_W_ENCLAVE", &enc_str),
                    ("OORT_W_TS", &ts_str),
                    ("OORT_W_CAP", &cap_str),
                ],
            )
        })
        .collect();
    let mut rec_imp_workers: Vec<WorkerProc> = (0..2)
        .map(|_| {
            WorkerProc::spawn(
                "recover_imports",
                &[("OORT_W_ENCLAVE", &enc_str), ("OORT_W_TS", &ts_str)],
            )
        })
        .collect();
    let all_len = imp_workers.len();
    for w in imp_workers.iter_mut().chain(rec_imp_workers.iter_mut()) {
        assert_eq!(w.read_msg(), "READY");
    }
    for w in imp_workers.iter_mut().chain(rec_imp_workers.iter_mut()) {
        w.send_line("GO");
    }
    let _ = all_len;
    for mut w in imp_workers {
        assert_eq!(w.read_msg(), format!("OK:{dig}"));
        w.wait_exit();
    }
    for mut w in rec_imp_workers {
        assert!(w.read_msg().starts_with("OK:"));
        w.wait_exit();
    }
    assert!(load_imported_capsule(&fx.enclave, &dig).unwrap().is_some());
    assert_eq!(list_imported_capsules(&fx.enclave).unwrap().len(), 1);

    // T: Conflicting capsule overwrite attempt against already-imported digest fails safely without
    // corrupting the valid imported artifact.
    let corrupted_src = fx.root.join("corrupted-copy");
    fs::create_dir_all(&corrupted_src).unwrap();
    fs::write(corrupted_src.join("tampered.bin"), b"corrupt").unwrap();
    let anti_rb = FileAntiRollbackStore::new(fx.enclave.join("anti_rollback")).unwrap();
    assert!(import_capsule(&corrupted_src, &fx.enclave, &fx.trust_store, &anti_rb).is_err());
    assert_eq!(
        recover_imported_capsules(&fx.enclave, &fx.trust_store)
            .unwrap()
            .verified_capsules,
        1
    );

    // U: Concurrent enclave identity initialization across 6 OS processes -> exactly ONE succeeds!
    let fresh_enc = fx.root.join("fresh-enc-race");
    let fresh_str = fresh_enc.to_string_lossy().into_owned();
    let mut init_workers: Vec<WorkerProc> = (0..6)
        .map(|_| WorkerProc::spawn("identity_init", &[("OORT_W_ENCLAVE", &fresh_str)]))
        .collect();
    spawn_all_ready_then_go(&mut init_workers);
    let mut winners = Vec::new();
    let mut init_err_count = 0usize;
    for mut w in init_workers {
        let msg = w.read_msg();
        if let Some(kid) = msg.strip_prefix("OK:") {
            winners.push(kid.to_string());
        } else {
            assert!(msg.starts_with("ERR:TRUST:"), "unexpected init err: {msg}");
            init_err_count += 1;
        }
        w.wait_exit();
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(init_err_count, 5);
    let loaded_fresh = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&fresh_enc)
        .unwrap()
        .instance_identity()
        .unwrap();
    assert_eq!(loaded_fresh.identity_key_id, winners[0]);

    // V: Concurrent identity rotations + concurrent readers see monotonic generations with zero
    // torn key/pub state.
    let app_key_str = fx.ent_approval_key_path.to_string_lossy().into_owned();
    let mut rot_workers: Vec<WorkerProc> = (0..4)
        .map(|_| {
            WorkerProc::spawn(
                "identity_rotate",
                &[
                    ("OORT_W_ENCLAVE", &enc_str),
                    ("OORT_W_TS", &ts_str),
                    ("OORT_W_KEY", &app_key_str),
                ],
            )
        })
        .collect();
    let mut read_workers: Vec<WorkerProc> = (0..2)
        .map(|_| {
            WorkerProc::spawn(
                "identity_read",
                &[("OORT_W_ENCLAVE", &enc_str), ("OORT_W_ITERS", "10")],
            )
        })
        .collect();
    for w in rot_workers.iter_mut().chain(read_workers.iter_mut()) {
        assert_eq!(w.read_msg(), "READY");
    }
    for w in rot_workers.iter_mut().chain(read_workers.iter_mut()) {
        w.send_line("GO");
    }
    let mut seen_gens = BTreeSet::new();
    for mut w in rot_workers {
        let msg = w.read_msg();
        let rest = msg.strip_prefix("OK:").expect("rotate ok");
        let gen: u64 = rest.split(':').next().unwrap().parse().unwrap();
        seen_gens.insert(gen);
        w.wait_exit();
    }
    assert_eq!(seen_gens, BTreeSet::from([2, 3, 4, 5]));
    for mut w in read_workers {
        assert_eq!(w.read_msg(), "OK:10");
        w.wait_exit();
    }
    let final_id = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&fx.enclave)
        .unwrap()
        .instance_identity()
        .unwrap();
    assert_eq!(final_id.identity_generation, 5);

    // W & X: Concurrent TrustStore keygen across 6 OS processes with distinct keys preserves ALL 6,
    // while 4 processes competing on the SAME key_id result in 1 winner and ZERO orphaned keys!
    let shared_ts = fx.root.join("shared-race-store.json");
    let shared_ts_str = shared_ts.to_string_lossy().into_owned();
    let mut kg_distinct: Vec<WorkerProc> = (0..6)
        .map(|i| {
            let out_k = fx.root.join(format!("kg-distinct-{i}.key.json"));
            let kid = format!("race-key-{i}");
            WorkerProc::spawn(
                "keygen_trust_store",
                &[
                    ("OORT_W_TS", &shared_ts_str),
                    ("OORT_W_OUT", &out_k.to_string_lossy()),
                    ("OORT_W_KEYID", &kid),
                ],
            )
        })
        .collect();
    spawn_all_ready_then_go(&mut kg_distinct);
    for mut w in kg_distinct {
        assert!(w.read_msg().starts_with("OK:race-key-"));
        w.wait_exit();
    }
    let loaded_shared = TrustStore::load_from_path(&shared_ts).unwrap();
    assert_eq!(loaded_shared.keys.len(), 6);
    for i in 0..6 {
        assert!(loaded_shared
            .keys
            .iter()
            .any(|k| k.key_id == format!("race-key-{i}")));
    }

    let mut kg_dup: Vec<(PathBuf, WorkerProc)> = (0..4)
        .map(|i| {
            let out_k = fx.root.join(format!("kg-dup-{i}.key.json"));
            let w = WorkerProc::spawn(
                "keygen_trust_store",
                &[
                    ("OORT_W_TS", &shared_ts_str),
                    ("OORT_W_OUT", &out_k.to_string_lossy()),
                    ("OORT_W_KEYID", "shared-colliding-key"),
                ],
            );
            (out_k, w)
        })
        .collect();
    for (_, w) in kg_dup.iter_mut() {
        assert_eq!(w.read_msg(), "READY");
    }
    for (_, w) in kg_dup.iter_mut() {
        w.send_line("GO");
    }
    let mut dup_wins = 0usize;
    let mut orphan_count = 0usize;
    for (out_k, mut w) in kg_dup {
        let msg = w.read_msg();
        if msg == "OK:shared-colliding-key" {
            dup_wins += 1;
            assert!(out_k.exists());
        } else {
            assert!(msg.starts_with("ERR:TRUST:"), "unexpected dup msg: {msg}");
            if out_k.exists() {
                orphan_count += 1;
            }
        }
        w.wait_exit();
    }
    assert_eq!(dup_wins, 1);
    assert_eq!(
        orphan_count, 0,
        "losing keygen processes must not leave orphaned key files"
    );
    assert_eq!(
        TrustStore::load_from_path(&shared_ts).unwrap().keys.len(),
        7
    );

    // Y: Timeout failure while TrustStore / enclave lock held preserves existing valid state untouched.
    let mut hold_enc = WorkerProc::spawn(
        "hold_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
            ("OORT_W_ACTION", "stdin_gate"),
        ],
    );
    assert!(hold_enc.read_msg().starts_with("LOCKED:"));
    let ts_timeout_str = fx.ts_path.to_string_lossy().into_owned();
    let app_key_timeout_str = fx.ent_approval_key_path.to_string_lossy().into_owned();
    let mut timeout_rot = WorkerProc::spawn(
        "identity_rotate",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_TS", &ts_timeout_str),
            ("OORT_W_KEY", &app_key_timeout_str),
            (ENV_LOCK_TIMEOUT_MS, "40"),
        ],
    );
    assert_eq!(timeout_rot.read_msg(), "READY");
    timeout_rot.send_line("GO");
    assert!(timeout_rot.read_msg().starts_with("ERR:LOCK:"));
    timeout_rot.wait_exit();
    hold_enc.send_line("GO");
    assert_eq!(hold_enc.read_msg(), "RELEASED");
    hold_enc.wait_exit();
    assert_eq!(
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&fx.enclave)
            .unwrap()
            .instance_identity()
            .unwrap()
            .identity_generation,
        5
    );
}

#[test]
fn operational_timing_and_parallelism_validation() {
    // Measures uncontended lock + event write vs parallel distinct-enclave / distinct-scope behavior.
    let fx1 = Audit012Fixture::new();
    let fx2 = Audit012Fixture::new();
    let (cap1, dig1) = fx1.build_approved_capsule("bench-1", "bench-app-1", "1.0.0", 1, "b1");
    let (cap2, dig2) = fx2.build_approved_capsule("bench-2", "bench-app-2", "1.0.0", 1, "b2");

    let arb1 = FileAntiRollbackStore::new(fx1.enclave.join("anti_rollback")).unwrap();
    let arb2 = FileAntiRollbackStore::new(fx2.enclave.join("anti_rollback")).unwrap();
    import_capsule(&cap1, &fx1.enclave, &fx1.trust_store, &arb1).unwrap();
    import_capsule(&cap2, &fx2.enclave, &fx2.trust_store, &arb2).unwrap();
    let ledger1 = UsageLedger::open_scoped(&fx1.enclave, "vendor-012", "bench-app-1").unwrap();
    let ts1_str = fx1.ts_path.to_string_lossy().into_owned();
    let ts2_str = fx2.ts_path.to_string_lossy().into_owned();

    let t0 = Instant::now();
    for _ in 0..10 {
        deploy_for_local_enclave_at_trust_store_path(
            &dig1,
            &fx1.enclave,
            &fx1.ts_path,
            None,
            &SimulatedWorkloadRuntime,
        )
        .unwrap();
    }
    let uncontended_elapsed = t0.elapsed();
    assert_eq!(ledger1.read_and_verify().unwrap().len(), 10);

    // Hold enclave 1 exclusively in another process while enclave 2 operates unblocked in parallel!
    let enc1_str = fx1.enclave.to_string_lossy().into_owned();
    let mut hold_enc1 = WorkerProc::spawn(
        "hold_enclave_lock",
        &[
            ("OORT_W_ENCLAVE", &enc1_str),
            ("OORT_W_LMODE", "excl"),
            ("OORT_W_WAIT", "nonblock"),
            ("OORT_W_ACTION", "stdin_gate"),
        ],
    );
    assert!(hold_enc1.read_msg().starts_with("LOCKED:"));

    let enc2_str = fx2.enclave.to_string_lossy().into_owned();
    let t_enc2 = Instant::now();
    let mut write_enc2 = WorkerProc::spawn(
        "metering_record",
        &[
            ("OORT_W_ENCLAVE", &enc2_str),
            ("OORT_W_TS", &ts2_str),
            ("OORT_W_DIGEST", &dig2),
            ("OORT_W_COUNT", "5"),
            ("OORT_W_UNITS", "2"),
        ],
    );
    assert_eq!(write_enc2.read_msg(), "READY");
    write_enc2.send_line("GO");
    assert_eq!(write_enc2.read_msg(), "OK:1,2,3,4,5");
    write_enc2.wait_exit();
    let unrelated_enclave_elapsed = t_enc2.elapsed();

    hold_enc1.send_line("GO");
    assert_eq!(hold_enc1.read_msg(), "RELEASED");
    hold_enc1.wait_exit();

    // Micro-benchmark raw uncontended lock acquire/release cycle cost.
    let lock_t0 = Instant::now();
    for _ in 0..100 {
        let g =
            acquire_enclave_lock(&fx1.enclave, LockMode::Exclusive, LockWait::NonBlocking).unwrap();
        drop(g);
    }
    let raw_100_locks_us = lock_t0.elapsed().as_micros();

    // Measure contended 4-process batch (4 processes x 5 events = 20 total events) vs uncontended.
    let enc1_str = fx1.enclave.to_string_lossy().into_owned();
    let contender_t0 = Instant::now();
    let mut contenders: Vec<WorkerProc> = (0..4)
        .map(|_| {
            WorkerProc::spawn(
                "metering_record",
                &[
                    ("OORT_W_ENCLAVE", &enc1_str),
                    ("OORT_W_TS", &ts1_str),
                    ("OORT_W_DIGEST", &dig1),
                    ("OORT_W_COUNT", "5"),
                    ("OORT_W_UNITS", "1"),
                ],
            )
        })
        .collect();
    spawn_all_ready_then_go(&mut contenders);
    for mut w in contenders {
        assert!(w.read_msg().starts_with("OK:"));
        w.wait_exit();
    }
    let contended_20_events_ms = contender_t0.elapsed().as_millis();
    assert_eq!(ledger1.read_and_verify().unwrap().len(), 30);

    // Emit measured metrics for test-log visibility when running `--nocapture`.
    let summary: BTreeMap<&str, u128> = BTreeMap::from([
        ("raw_100_lock_cycles_us", raw_100_locks_us),
        ("uncontended_10_events_ms", uncontended_elapsed.as_millis()),
        ("contended_4proc_20_events_ms", contended_20_events_ms),
        (
            "unrelated_enclave_5_events_ms",
            unrelated_enclave_elapsed.as_millis(),
        ),
    ]);
    println!("[AUDIT-012 BENCH] {summary:?}");
    assert!(summary.contains_key("uncontended_10_events_ms"));
}

#[test]
fn workstream_d_concurrent_rotate_deploy_and_interleaved_lifecycle_never_deadlocks() {
    let fx = Audit012Fixture::new();
    let enc_str = fx.enclave.to_string_lossy().into_owned();
    let ts_str = fx.ts_path.to_string_lossy().into_owned();
    let ent_app_str = fx.ent_approval_key_path.to_string_lossy().into_owned();
    let ent_mtr_str = fx.ent_meter_key_path.to_string_lossy().into_owned();
    let anti_rb = FileAntiRollbackStore::new(fx.enclave.join("anti_rollback")).unwrap();

    let (cap1, dig1) = fx.build_approved_capsule("wd-c1", "app-wd-race", "1.0.0", 1, "wd1");
    import_capsule(&cap1, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();

    // Race OS processes: identity_rotate (g1 -> g2) vs g1-bound deploy_capsule + TrustStore::update_at_path!
    let rot_w = WorkerProc::spawn(
        "identity_rotate",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_TS", &ts_str),
            ("OORT_W_KEY", &ent_app_str),
        ],
    );
    let dep_w = WorkerProc::spawn(
        "metering_record",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_TS", &ts_str),
            ("OORT_W_DIGEST", &dig1),
            ("OORT_W_COUNT", "1"),
            ("OORT_W_UNITS", "3"),
        ],
    );
    let ts_w = WorkerProc::spawn(
        "ts_update_dummy",
        &[
            ("OORT_W_TS", &ts_str),
            ("OORT_W_KEY_ID", "ent-mtr-extra-wd"),
        ],
    );
    let (cap_other, _) = fx.build_approved_capsule("wd-other", "app-wd-other", "1.0.0", 1, "wdo");
    let cap_other_str = cap_other.to_string_lossy().into_owned();
    let imp_w = WorkerProc::spawn(
        "import_capsule",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_TS", &ts_str),
            ("OORT_W_CAP", &cap_other_str),
        ],
    );

    let mut batch = vec![rot_w, dep_w, ts_w, imp_w];
    spawn_all_ready_then_go(&mut batch);

    let mut rot_w = batch.remove(0);
    let mut dep_w = batch.remove(0);
    let mut ts_w = batch.remove(0);
    let mut imp_w = batch.remove(0);

    let rot_msg = rot_w.read_msg();
    let dep_msg = dep_w.read_msg();
    let ts_msg = ts_w.read_msg();
    let imp_msg = imp_w.read_msg();
    rot_w.wait_exit();
    dep_w.wait_exit();
    ts_w.wait_exit();
    imp_w.wait_exit();

    assert!(rot_msg.starts_with("OK:2:"), "rotate failed: {rot_msg}");
    assert_eq!(ts_msg, "OK", "trust store update failed: {ts_msg}");
    assert!(imp_msg.starts_with("OK:"), "import failed: {imp_msg}");
    // Deploy either beat rotate cleanly (OK:1) or ran after rotate & failed cleanly with ApprovalRequired!
    assert!(
        dep_msg == "OK:1" || dep_msg.starts_with("ERR:APPROVAL:"),
        "deploy must cleanly win before rotate or reject stale g1 after rotate, got: {dep_msg}"
    );

    // Final identity is strictly g2; build/approve/deploy g2 release & test interleaved export + update!
    let live_id = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_at_trust_store_path(
        &fx.enclave,
        &fx.ts_path,
    )
    .unwrap();
    assert_eq!(live_id.instance_identity().unwrap().identity_generation, 2);

    let (cap2, dig2) = fx.build_approved_capsule("wd-c2", "app-wd-race", "2.0.0", 2, "wd2");
    let g2_pub = live_id.instance_identity().unwrap();
    approve_capsule(
        &cap2,
        &fx.trust_store,
        &fx.ent_approval_key,
        &g2_pub,
        "g2-ok",
    )
    .unwrap();
    import_capsule(&cap2, &fx.enclave, &fx.trust_store, &anti_rb).unwrap();
    deploy_for_local_enclave_at_trust_store_path(
        &dig2,
        &fx.enclave,
        &fx.ts_path,
        None,
        &SimulatedWorkloadRuntime,
    )
    .unwrap();

    let out_rcpt = fx.root.join("wd-rcpt.dsse.json");
    let exp_w = WorkerProc::spawn(
        "export_local_ts",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_TS", &ts_str),
            ("OORT_W_VENDOR", "vendor-012"),
            ("OORT_W_APP", "app-wd-race"),
            ("OORT_W_KEY", &ent_mtr_str),
            ("OORT_W_OUT", &out_rcpt.to_string_lossy()),
        ],
    );
    let rec_w = WorkerProc::spawn(
        "metering_recover",
        &[
            ("OORT_W_ENCLAVE", &enc_str),
            ("OORT_W_VENDOR", "vendor-012"),
            ("OORT_W_APP", "app-wd-race"),
        ],
    );
    let rec_imp_w = WorkerProc::spawn(
        "recover_imports",
        &[("OORT_W_ENCLAVE", &enc_str), ("OORT_W_TS", &ts_str)],
    );
    let mut g2_batch = vec![exp_w, rec_w, rec_imp_w];
    spawn_all_ready_then_go(&mut g2_batch);
    let mut exp_w = g2_batch.remove(0);
    let mut rec_w = g2_batch.remove(0);
    let mut rec_imp_w = g2_batch.remove(0);
    let exp_msg = exp_w.read_msg();
    let rec_msg = rec_w.read_msg();
    let rec_imp_msg = rec_imp_w.read_msg();
    exp_w.wait_exit();
    rec_w.wait_exit();
    rec_imp_w.wait_exit();

    assert!(exp_msg.starts_with("OK:"), "export failed: {exp_msg}");
    assert!(rec_msg.starts_with("OK:"), "recover failed: {rec_msg}");
    assert!(
        rec_imp_msg.starts_with("OK:"),
        "recover_imports failed: {rec_imp_msg}"
    );
}
