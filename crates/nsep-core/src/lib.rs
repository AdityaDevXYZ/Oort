//! Core library for the **Nectrra Sealed Execution Protocol (NSEP)** v0.1.
//!
//! Provides deterministic CBOR encoding/decoding, DSSE signing & verification,
//! three-domain offline trust abstractions, content-addressed Sealed Capsule
//! verification, append-only synthetic usage metering, and clearly labeled
//! Phase 1 simulated provider implementations.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod assurance;
pub mod capsule;
pub mod cbor;
pub mod control_plane;
pub mod error;
pub(crate) mod fs_safe;
pub mod limits;
pub mod lock;
pub mod manifest;
pub mod metering;
pub mod oci_runtime;
pub mod policy;
pub mod providers;
pub mod sealing;
pub mod signing;
pub mod supply_chain;
pub mod trust;
pub mod tuf_repo;
pub mod vulnerability;

/// Protocol version identifier for NSEP Phase 1 MVP (`nsep/v0.1`).
pub const NSEP_PROTOCOL_VERSION: &str = "nsep/v0.1";

/// Protocol version identifier for NSEP Phase 2-B/2-C Sealed & Supply-Chain Capsules (`nsep/v0.2`).
pub const NSEP_PROTOCOL_VERSION_V0_2: &str = "nsep/v0.2";

/// Standard banner/marker applied to every simulated Phase 1 security mechanism.
pub const SIMULATED_MARKER: &str = "SIMULATED - NOT FOR PRODUCTION";
