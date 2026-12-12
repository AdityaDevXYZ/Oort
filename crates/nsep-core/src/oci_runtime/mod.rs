//! OORT Phase 2-A OCI workload runtime foundation (ADR 0003).
//!
//! Currently implements **P2A-M1** only:
//! - Fail-closed Linux rootless host prerequisite probing ([`HostCapabilityProbe`])
//! - Pin-first OCI binary verification ([`RuntimeBinaryVerifier`]) for `crun` and `runc`
//!
//! # Security Boundaries
//! - Host prerequisite checks never manufacture execution-time isolation claims
//!   (`NetworkIsolationCapability::Enforced`, `MemoryEnforcementCapability::Enforceable`, or
//!   claimed active seccomp enforcement).
//! - Unpinned runtime binaries are never executed (`expected_sha256: None` yields
//!   [`HostCapabilityStatus::ConfiguredUnverified`]).
//! - Ambient `$PATH` discovery is strictly forbidden for security-critical runtime binaries.

pub mod probe;

pub use probe::{
    HostCapability, HostCapabilityProbe, HostCapabilityReport, HostCapabilityStatus,
    HostProbeEnvironment, OciRuntimeKind, PlatformEvidence, ProbeConfig, RuntimeBinaryConfig,
    RuntimeBinaryReport, RuntimeBinaryVerifier, HOST_PROBE_SCHEMA_VERSION,
};
