//! Core error types for the Nectrra Sealed Execution Protocol (`NSEP`).

use thiserror::Error;

/// Result alias for `nsep-core` operations.
pub type Result<T> = std::result::Result<T, NsepError>;

/// Errors returned by `nsep-core` protocol, verification, and provider operations.
#[derive(Debug, Error)]
pub enum NsepError {
    /// Deterministic CBOR serialization failed.
    #[error("canonical CBOR encoding failed: {0}")]
    CborEncode(String),

    /// Canonical CBOR deserialization or strict RFC 8949 / DAG-CBOR validation failed.
    #[error("canonical CBOR decoding failed: {0}")]
    CborDecode(String),

    /// JSON serialization or deserialization failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// DSSE envelope signing or verification failed.
    #[error("DSSE signature error: {0}")]
    Dsse(String),

    /// DSSE envelope payload type did not match the expected NSEP artifact type.
    #[error("unexpected DSSE payload type: expected `{expected}`, found `{found}`")]
    UnexpectedPayloadType {
        /// Expected DSSE payload type URI.
        expected: &'static str,
        /// Actual DSSE payload type URI found in the envelope.
        found: String,
    },

    /// Cryptographic key material or OS randomness operation failed.
    #[error("key operation failed: {0}")]
    KeyError(String),

    /// Trust store lookup, domain isolation, or role authorization failed.
    #[error("trust authorization failed: {0}")]
    TrustViolation(String),

    /// Path normalization or filesystem safety check rejected an unsafe path or object.
    #[error("unsafe path or filesystem object rejected: {0}")]
    UnsafePath(String),

    /// Capsule manifest validation failed.
    #[error("invalid capsule manifest: {0}")]
    InvalidManifest(String),

    /// Capsule integrity verification failed (missing file, orphan file, size/hash mismatch).
    #[error("capsule integrity check failed: {0}")]
    IntegrityFailure(String),

    /// Required enterprise deployment approval is missing or invalid.
    #[error("enterprise approval required or invalid: {0}")]
    ApprovalRequired(String),

    /// Attestation generation or policy evaluation failed.
    #[error("attestation verification failed: {0}")]
    AttestationFailed(String),

    /// Anti-rollback sequence or state check failed.
    #[error("anti-rollback violation: {0}")]
    AntiRollbackViolation(String),

    /// Offline metering ledger or receipt validation failed.
    #[error("metering or receipt error: {0}")]
    MeteringError(String),

    /// Update validation or non-downgrade check failed.
    #[error("update rejected: {0}")]
    UpdateRejected(String),

    /// Workload deployment or execution failed.
    #[error("workload runtime error: {0}")]
    RuntimeError(String),

    /// Cross-process or intra-process concurrency lock error, timeout, or unsupported lock backend.
    #[error("concurrency lock error: {0}")]
    LockError(String),

    /// Sealed capsule cryptographic wrapping, unwrapping, or AEAD failure.
    #[error("sealed capsule cryptographic error: {0}")]
    SealingError(String),

    /// Software supply-chain SBOM or provenance validation failure.
    #[error("supply-chain assurance error: {0}")]
    SupplyChainError(String),

    /// Enterprise offline policy bundle validation, installation, or evaluation failure.
    #[error("enterprise policy error: {0}")]
    PolicyError(String),

    /// Offline OSV vulnerability feed or SBOM vulnerability matching error.
    #[error("vulnerability intelligence error: {0}")]
    VulnerabilityError(String),

    /// Signed Enterprise Assurance Evidence Bundle error.
    #[error("assurance evidence error: {0}")]
    AssuranceError(String),
}

impl NsepError {
    /// Returns the deterministic CLI process exit code (`2` for security, integrity, trust,
    /// policy, key, path, or schema failures; `1` for generic I/O, JSON, runtime, or lock errors).
    pub fn cli_exit_code(&self) -> u8 {
        match self {
            Self::Dsse(_)
            | Self::UnexpectedPayloadType { .. }
            | Self::TrustViolation(_)
            | Self::IntegrityFailure(_)
            | Self::ApprovalRequired(_)
            | Self::AttestationFailed(_)
            | Self::AntiRollbackViolation(_)
            | Self::MeteringError(_)
            | Self::UpdateRejected(_)
            | Self::UnsafePath(_)
            | Self::CborDecode(_)
            | Self::InvalidManifest(_)
            | Self::KeyError(_)
            | Self::SealingError(_)
            | Self::SupplyChainError(_)
            | Self::PolicyError(_)
            | Self::VulnerabilityError(_)
            | Self::AssuranceError(_) => 2,
            Self::CborEncode(_)
            | Self::Json(_)
            | Self::Io(_)
            | Self::RuntimeError(_)
            | Self::LockError(_) => 1,
        }
    }
}
