# OORT Phase 2-A: OCI Runtime Lifecycle State Machine & Recovery Contract

**Applies To:** `OciRuntimeAdapter` (`crun` primary / `runc` compatible) integrated with `deploy_capsule_locked`, `UsageLedger`, and `PendingActivationTx` (`crates/nsep-core/src/oci_runtime/journal.rs`, `adapter.rs`, `driver.rs`)  
**Invariant:** One enclave owns one authoritative execution/metering/activation lifecycle per `(vendor_id, application_id)` scope. Duplicate concurrent container execution and un-audited orphan survival fail closed cleanly.

---

## 1. Combined OORT + OCI Lifecycle State Diagram

```mermaid
stateDiagram-v2
    [*] --> Prepared: "Pre-execution gates pass (Approval, Floor, Caps, Attestation) + 0o700 bundle written"
    Prepared --> Creating: "Persist PendingExecutionTx (L1) + invoke oci create"
    Creating --> Created: "oci create exits 0 + pidfile/state verified"
    Creating --> Aborted: "oci create fails or timeout -> kill/delete + cleanup bundle + remove journal"

    Created --> PrestartVerified: "PreStartVerifier checks /proc/pid namespaces, ro rootfs, cgroups v2"
    Created --> Aborted: "Verification mismatch or fail-closed error -> oci kill/delete + cleanup"

    PrestartVerified --> Running: "Invoke oci start (releases exec.fifo -> noNewPrivs/caps/seccomp -> execve)"
    Running --> Exited: "Container init reaped cleanly via ChildSubreaperGuard / waitpid"
    Running --> Aborted: "Execution timeout SIGTERM -> SIGKILL"
    Running --> CompletionUnknown: "Control plane SIGKILL / crash or ECHILD -> orphan reaped under L1; requires --reconcile"

    Exited --> Metered: "Exit 0 -> UsageLedger::record_event_under_enclave_lock (L1->L2->L3, unit=`runs`)"
    Exited --> Aborted: "Exit != 0 -> abort activation cleanly (no release-floor advancement)"

    Metered --> Activated: "PendingActivationTx -> AntiRollbackStore -> ActiveDeploymentRecord (At-Least-Once)"
    Activated --> Cleaned: "Remove staging/oci-* bundle dir + PendingExecutionTx"

    Aborted --> [*]
    Cleaned --> [*]
    CompletionUnknown --> [*]
```

---

## 2. Authoritative State Ownership & Recovery Matrix

| Phase (`ExecutionTxPhase`) | Authoritative Persistence / Artifact | Owning Component | Permitted Next Phases | Behavior on `oort-cp` `SIGKILL` / Crash | Behavior on Runtime/Workload Crash |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`Prepared`** | `<enclave_dir>/deployments/<scope_id>.exec_tx.json` (`phase = "prepared"`), `staging/oci-<exec_id>/` (`0o700`) | `OciRuntimeAdapter` (`L1`) | `Creating`, `Aborted`, `Cleaned` | Kernel releases `flock`; next `deploy`/`recover`/`runtime cleanup` sweeps partial bundle & removes journal (`AbortedCleanBeforeStart`) | Clean abort before `oci create` |
| **`Creating`** | `<scope_id>.exec_tx.json` (`phase = "creating"`), `staging/oci-<exec_id>/` | `OciEngineDriver` (`L1`) | `Created`, `Aborted`, `CompletionUnknown` | Next `deploy`/`recover` queries `oci state <container_id>`, deletes any partial runtime state, cleans bundle, removes journal (`AbortedCleanBeforeStart`) | `oci create` returns non-zero -> immediate `delete --force` + bundle cleanup -> fail closed, floor untouched |
| **`Created`** | `<scope_id>.exec_tx.json` (`phase = "created"`), `container.pid`, `container_start_time_ticks`, OCI state under `--root` | `OciEngineDriver` (`L1`) | `PrestartVerified`, `Aborted` | Next recovery sees container parked on `exec.fifo` (workload never ran `execve`!), sends `oci kill KILL` + `oci delete --force`, removes bundle & journal | `PreStartVerifier` mismatch aborts BEFORE `start` (zero workload code executed) |
| **`PrestartVerified`** | Live `/proc/<pid>` namespaces, `/sys/fs/cgroup` limits & `mountinfo` `ro` evidence | `PreStartVerifier` (`L1`) | `Running`, `Aborted` | Same as `Created`: container killed & deleted before user `execve` | `start` failure -> `kill` + `delete` + `Aborted` |
| **`Running`** | `<scope_id>.exec_tx.json` (`phase = "running"`, `container_pid`, `container_start_time_ticks`), active OCI container | `OciEngineDriver` (`L1` held continuously) | `Exited`, `Aborted`, `CompletionUnknown` | `flock` closes; next `deploy`/`recover`/`runtime cleanup` verifies `state.id` & `state.bundle` (& PID `starttime`), kills any live orphan (`KILL`), deletes OCI state, cleans bundle, moves journal -> **`CompletionUnknown`** requiring explicit `--reconcile`! | Non-zero exit / OOM (`137`) / timeout -> `oci delete --force`, bundle cleanup, `Aborted`; **no activation commit** |
| **`Exited`** | `exec_tx.json` (`phase = "exited"`, `exit_code == Some(0)`), bundle dir present | Control Plane (`L1`) | `Metered`, `Aborted`, `CompletionUnknown` | Crash after exit before metering -> bundle cleaned, journal transitions -> `CompletionUnknown` requiring explicit operator `--reconcile` (`At-Least-Once`) | Non-zero exit fails cleanly (`Exited -> Aborted`) before metering/activation |
| **`Metered`** | `exec_tx.json` (`phase = "metered"`), `UsageLedger` `\n`-appended record (`"runs"`) + metering `AntiRollbackState` | `UsageLedger` (`L1 -> L2 -> L3`) | `Activated`, `CompletionUnknown` | Usage stays durably billed; activation floor stays uncommitted; recovery cleans bundle & requires `--reconcile` (`At-Least-Once`) | Activation commit check (`PendingActivationTx`) runs cleanly |
| **`Activated`** | `PendingActivationTx` committed -> Release `AntiRollbackState` -> `ActiveDeploymentRecord` | Control Plane (`L1 -> L3`) | `Cleaned` | Recovery removes stale bundle & journal cleanly (`FinalizedClean`) | N/A |
| **`CompletionUnknown`** | `<scope_id>.exec_tx.json` (`phase = "completion_unknown"`), orphan container & bundle already reaped | Control Plane (`L1`) | `Cleaned`, `Aborted` | Blocks silent automatic `deploy` retry (`KilledLiveOrphanRequiresReconciliation` / `CleanedStoppedOrphanRequiresReconciliation`) until `oort-cp runtime cleanup --reconcile` clears the barrier (`AmbiguousExecutionAcknowledgedAndCleared`) | N/A |
| **`Cleaned` / `Aborted`** | Terminal cleanup complete; `exec_tx.json` & `staging/oci-*` removed | Control Plane (`L1`) | `[*]` | Clean terminal state | Clean terminal state |

---

## 3. Container Identity, Digest Binding & Duplicate Prevention

### Implemented `PendingExecutionTx` Schema (Non-Production Keys Never Stored)
Stored under `<enclave_dir>/deployments/<scope_id>.exec_tx.json` (`0o600`, atomic replace + `fsync`, `#[serde(deny_unknown_fields)]`):
- `format_version`: `"nsep-pending-execution/v1"`
- `execution_id`: Unique CSPRNG hex token (`128-bit`), forming `container_id = "oort-<scope12>-<exec12>"`
- `scope_id`: Canonical CBOR scope ID (`rel-<sha256_hex>`)
- `vendor_id`, `application_id`, `capsule_digest`, `release_sequence`
- `enclave_id`, `enclave_identity_key_id`, `enclave_identity_public_key_sha256`, `enclave_identity_generation`
- `runtime_kind` (`"crun"` | `"runc"`), `runtime_binary_path`, `runtime_binary_sha256`
- `oci_state_root`, `bundle_dir`
- `phase`: `ExecutionTxPhase` (`"prepared"` | `"creating"` | `"created"` | `"prestart_verified"` | `"running"` | `"exited"` | `"metered"` | `"activated"` | `"cleaned"` | `"aborted"` | `"completion_unknown"`)
- `container_pid: Option<u32>`, `container_start_time_ticks: Option<u64>`, `exit_code: Option<i32>`, `delivery_note: String`

### Duplicate, Identity-Rotation & Orphan Prevention Rules
1. **Unique Per-Run Container IDs:** Every deployment generates a fresh 128-bit `execution_id`, preventing stale container reuse or ID collisions inside `--root <oci_state_root>`.
2. **Pre-Flight Orphan Barrier (`No Overlapping Containers`):** Before launching a new container or activating releases in `deploy_capsule_locked`, `reconcile_execution_tx_locked` checks `<scope_id>.exec_tx.json`, re-verifies the pinned OCI binary digest, queries `oci state <container_id>`, validates `state.id`, `state.bundle == tx.bundle_dir`, and `/proc/<pid>/stat` `starttime`, kills/deletes any owned orphan, removes `bundle_dir`, and preserves any **`CompletionUnknown`** barrier until operator acknowledgment (`oort-cp runtime cleanup --reconcile`).
3. **Identity-Generation Mismatch (`RR-008` Parity):** If enclave identity rotated (`gen 1 -> gen 2`) while a `PendingExecutionTx` for `enclave_id` remained active, `reconcile_execution_tx_locked` still safely reaps the owned container & cleans `bundle_dir`, flags `identity_generation_mismatch: true`, and refuses silent activation/continuation.
4. **Honest At-Least-Once Execution Guarantee:** External side effects caused once user code runs (`Running`) cannot be rolled back by filesystem journals. OORT guarantees crash-safe orphan cleanup, `pidfd_open` + `starttime` anti-PID-reuse checks, zero overlapping duplicate executions, and explicit operator reconciliation before retry.
