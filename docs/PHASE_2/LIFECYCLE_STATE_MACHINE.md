# OORT Phase 2-A: OCI Runtime Lifecycle State Machine & Recovery Contract

**Applies To:** `OciRuntimeAdapter` (`crun` primary / `runc` compatible) integrated with `deploy_capsule_locked`, `UsageLedger`, and `PendingActivationTx`  
**Invariant:** One enclave owns one authoritative execution/metering/activation lifecycle per `(vendor_id, application_id)` scope. Duplicate concurrent container execution and un-audited orphan survival fail closed cleanly.

---

## 1. Combined OORT + OCI Lifecycle State Diagram

```mermaid
stateDiagram-v2
    [*] --> Absent: "Pre-execution gates pass (Approval, Floor, Caps, Attestation)"
    Absent --> Creating: "Persist PendingExecutionTx (L1) + assemble 0o700 OCI bundle + invoke oci create"
    Creating --> Created: "oci create exits 0 + pidfile written"
    Creating --> Aborted: "oci create fails or timeout -> kill/delete + cleanup bundle + remove PendingExecutionTx"

    Created --> PreStartVerified: "Check oci state == created + verify /proc/pid namespaces, ro rootfs, cgroups v2"
    Created --> Aborted: "Verification mismatch or fail-closed error -> oci kill/delete + cleanup"

    PreStartVerified --> Running: "Invoke oci start (releases exec.fifo -> noNewPrivs/caps/seccomp -> execve)"
    Running --> Stopped: "Container init exits OR timeout SIGTERM -> SIGKILL"
    Running --> OrphanedRecovered: "Control plane SIGKILL / crash; recovered via PendingExecutionTx under L1"

    Stopped --> ContainerCleaned: "Verify exit status + bounded stdout/stderr + oci delete --force"
    OrphanedRecovered --> Aborted: "Recovery runs oci kill KILL + oci delete --force + remove_dir_tree_nofollow + clear PendingExecutionTx"

    ContainerCleaned --> UsageCommitted: "Exit 0 -> UsageLedger::record_event_under_enclave_lock (L1->L2->L3)"
    ContainerCleaned --> Aborted: "Exit != 0 -> abort activation cleanly (no release-floor advancement)"

    UsageCommitted --> ActivationCommitted: "PendingActivationTx -> AntiRollbackStore -> ActiveDeploymentRecord (At-Least-Once)"
    ActivationCommitted --> Deleted: "Remove PendingExecutionTx + bundle dir"

    Aborted --> [*]
    Deleted --> [*]
```

---

## 2. Authoritative State Ownership & Recovery Matrix

| State | Authoritative Persistence / Artifact | Owning Component | Permitted Next States | Behavior on `oort-cp` `SIGKILL` / Crash | Behavior on Runtime/Workload Crash |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`Absent`** | `<enclave_dir>/deployments/<scope_id>.json` (optional prior active), `<enclave_dir>/capsules/<sha256>` | Control Plane (`L1`) | `Creating` | Nothing started yet; clean retry | N/A |
| **`Creating`** | `<enclave_dir>/deployments/<scope_id>.exec_tx.json` (`phase = "creating"`), `staging/oci-<exec_id>/` (`0o700`) | `OciRuntimeAdapter` (`L1`) | `Created`, `Aborted` | Kernel releases `flock`; next `deploy`/`recover` queries `oci state <container_id>` -> kills/deletes any partial runtime state -> cleans bundle -> removes `exec_tx.json` | `oci create` returns non-zero -> immediate cleanup (`delete` if half-created) -> fail closed, floor untouched |
| **`Created`** | `<scope_id>.exec_tx.json` (`phase = "created"`), `container.pid`, OCI state under `--root` | `OciRuntimeAdapter` (`L1`) | `PreStartVerified`, `Aborted` | Next recovery sees container parked on `exec.fifo` (workload never ran `execve`!), calls `oci kill KILL` + `oci delete --force`, removes bundle & `exec_tx.json` | `PreStartVerifier` mismatch aborts BEFORE `start` (zero workload code executed) |
| **`PreStartVerified`** | Live `/proc/<pid>` namespaces, `/sys/fs/cgroup` limits & `mountinfo` `ro` recorded in `exec_tx.json` (`phase = "prestart_verified"`) | `OciRuntimeAdapter` | `Running`, `Aborted` | Same as `Created`: container killed & deleted before user `execve` | N/A (`start` failure -> `kill` + `delete` + `Aborted`) |
| **`Running`** | `<scope_id>.exec_tx.json` (`phase = "running"`, `container_pid`, `started_monotime`), active OCI container | `ContainerMonitor` + Kernel (`crun` init) | `Stopped`, `OrphanedRecovered` | `flock` closes; child container may continue running until killed or naturally stopped! Next locked `recover`/`deploy`/`import` runs `OrphanedRecovered`: checks identity generation & `oci state`, forcibly terminates any live orphan (`KILL`), deletes OCI state (`delete --force`), deletes bundle, preserves `aborted_uncommitted = true` for explicit operator retry | Non-zero exit / OOM (`137`) / timeout -> `oci delete --force`, bundle cleanup, remove `exec_tx.json`, error returned; **no activation commit** |
| **`Stopped`** | OCI `state` = `stopped` (`exitCode`), bounded log buffers (`stdout`/`stderr`) | `OciEngineDriver` | `ContainerCleaned` | Next recovery sees `stopped`, cleans OCI state + bundle; cannot prove whether `exit_code == 0` reliably if pipe closed on `oort-cp` `SIGKILL`, so treats as interrupted uncommitted execution (`fail closed`, operator reconciles/retries) | Non-zero exit fails cleanly before metering/activation |
| **`ContainerCleaned`** | `exec_tx.json` (`phase = "container_cleaned"`, `exit_code == 0`, `capsule_digest`), OCI runtime state removed | Control Plane (`L1`) | `UsageCommitted`, `Aborted` | Clean prior container removed; metering did not run yet -> aborted uncommitted (`At-Least-Once`: operator can safely re-deploy if workload was idempotent) | N/A |
| **`UsageCommitted`** | `UsageLedger` `\n`-appended record + `PendingUsageRecord` + metering `AntiRollbackState` | `UsageLedger` (`L1 -> L2 -> L3`) | `ActivationCommitted` | Usage stays durably billed; `PendingActivationTx` (if not written yet) not advanced; `recover` cleans `exec_tx.json` & preserves billed usage (`At-Least-Once`) | Activation commit check (`PendingActivationTx`) runs cleanly |
| **`ActivationCommitted`** | `PendingActivationTx` -> Release `AntiRollbackState` -> `ActiveDeploymentRecord` | Control Plane (`L1 -> L3`) | `Deleted` | Existing AUDIT-008/RR-008 `reconcile_activation_state_inner` rolls forward or rejects mismatched generation (`g1 -> g2`) fail-closed | N/A |
| **`Deleted` / `Aborted`** | Clean enclave state; temporary `exec_tx.json` & `staging/oci-*` removed | Control Plane (`L1`) | `[*]` | Clean terminal state | Clean terminal state |

---

## 3. Container Identity, Digest Binding & Duplicate Prevention

### `PendingExecutionTx` Schema (Non-Production Keys Never Stored)
Stored under `<enclave_dir>/deployments/<scope_id>.exec_tx.json` (`0o600`, `fsync` + parent dir `fsync`):
- `format_version`: `"nsep-pending-execution/v1"`
- `execution_id`: Unique CSPRNG hex token (`128-bit`), forming `container_id = "oort-<scope16>-<exec16>"`
- `scope_id`: Canonical CBOR scope ID (`rel-<sha256_hex>`)
- `vendor_id`, `application_id`, `capsule_digest`, `release_sequence`
- `enclave_id`, `enclave_identity_key_id`, `enclave_identity_public_key_sha256`, `enclave_identity_generation`
- `runtime_id`, `oci_state_root`, `bundle_dir`
- `phase`: `"creating"` | `"created"` | `"prestart_verified"` | `"running"` | `"container_cleaned"`

### Duplicate & Cross-Identity Prevention Rules
1. **Unique Per-Run Container IDs:** Every deployment generates a fresh `execution_id`, preventing stale container reuse or ID collisions inside `--root <oci_state_root>`.
2. **Pre-Flight Orphan Barrier (`No Overlapping Containers`):** No new `PendingExecutionTx` may be created for `scope_id` while an existing `exec_tx.json` exists. `deploy_capsule` first invokes execution recovery (which checks `oci state`, kills/deletes any live container, verifies `bundle_dir` removal, and inspects `enclave_identity_generation` parity matching `RR-008`).
3. **OCI Bundle Annotation Binding:** `config.json` `annotations` explicitly record `org.nectrra.oort.capsule_digest`, `org.nectrra.oort.scope_id`, `org.nectrra.oort.execution_id`, and `org.nectrra.oort.enclave_generation`. `PreStartVerifier` checks `state.bundle == expected_bundle_dir` and annotation match via `crun state <id>` before calling `start`.
4. **Honest At-Least-Once Execution Guarantee:** If `oort-cp` crashes *after* workload execution begins (`Running`) and *before* activation commits, external side effects caused by the workload cannot be rolled back by filesystem journals. Recovery prevents **concurrent duplicate running containers** via the orphan reaper and refuses silent release-floor advancement, while surfacing an explicit interrupted-execution status so operators know a run occurred before committing activation.
