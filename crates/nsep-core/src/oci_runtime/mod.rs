//! OORT Phase 2-A rootless OCI workload runtime adapter (ADR 0003).
//!
//! Implements **P2A-M1..M4 & Runtime Adapter**:
//! - Fail-closed Linux rootless host prerequisite probing ([`HostCapabilityProbe`])
//! - Pin-first OCI binary verification ([`RuntimeBinaryVerifier`]) for `crun` and `runc`
//! - Isolated rootfs assembly and strict OCI bundle generation ([`RootfsAssembler`], [`OciBundleBuilder`])
//! - OCI engine driver, subreaper supervision, and live pre-start kernel verifier ([`OciEngineDriver`], [`PreStartVerifier`])
//! - Crash-consistent execution transaction journal & orphan container reaper ([`PendingExecutionTx`])
//! - Fail-closed workload runtime adapter ([`OciRuntimeAdapter`])
//!
//! # Security Boundaries
//! - Host prerequisite checks never manufacture execution-time isolation claims
//!   (`NetworkIsolationCapability::Enforced`, `MemoryEnforcementCapability::Enforceable`, or
//!   claimed active seccomp enforcement).
//! - Unpinned runtime binaries are never executed (`expected_sha256: None` yields
//!   [`HostCapabilityStatus::ConfiguredUnverified`]).
//! - Ambient `$PATH` discovery is strictly forbidden for security-critical runtime binaries.

pub mod adapter;
pub mod bundle;
pub mod driver;
pub mod journal;
pub mod probe;

pub use adapter::{OciRuntimeAdapter, OciRuntimeAdapterConfig};

pub use bundle::{
    ApprovedReadOnlyMount, AssembledBundle, AssembledRootfs, OciBundleBuildParams,
    OciBundleBuilder, OciConfig, OciValidationContext, RootfsAssembler, RootfsFileRecord,
    RootfsManifest, DEFAULT_V2_OCI_MAX_MEMORY_MIB, OCI_SPEC_VERSION,
};
pub use driver::{
    ContainerCompletionStatus, OciCgroupManager, OciContainerState, OciEngineConfig,
    OciEngineDriver, OciExecutionOutcome, PostStartProcEvidence, PreStartVerificationEvidence,
    PreStartVerifier, StructuredRuntimeEvent, SysInspectRoots, DEFAULT_OCI_MAX_OUTPUT_BYTES,
};
pub use journal::{
    load_pending_execution_tx, AmbiguousExecutionPolicy, ExecutionDeliveryState,
    ExecutionRecoveryReport, ExecutionTxPhase, OrphanRecoveryDisposition, PendingExecutionTx,
    PENDING_EXECUTION_FORMAT_VERSION,
};
pub use probe::{
    HostCapability, HostCapabilityProbe, HostCapabilityReport, HostCapabilityStatus,
    HostProbeEnvironment, OciRuntimeKind, PlatformEvidence, ProbeConfig, RuntimeBinaryConfig,
    RuntimeBinaryReport, RuntimeBinaryVerifier, HOST_PROBE_SCHEMA_VERSION,
};
