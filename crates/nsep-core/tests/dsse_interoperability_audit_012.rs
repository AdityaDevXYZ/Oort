//! Offline DSSE specification and cross-language interoperability vector tests (AUDIT-012).
//!
//! Provenance of pinned test material (copied directly without modification from the local
//! `dsse 0.1.7` Cargo crate source tree):
//! 1. Official DSSE specification worked PAE & envelope vectors from
//!    `github.com/secure-systems-lab/dsse` (`protocol.md` and `envelope.md`, v1.0.2,
//!    commit `851704a287847d8dcaf7ae1ca76ce9169511ee88`). Note: the specification envelope
//!    signature is ECDSA P-256, so OORT/Phase 1 tests validate PAE reconstruction, envelope JSON
//!    parsing, optional `keyid`, unrecognized-extension ignoring, and base64 payload decoding while
//!    documenting P-256 signature verification as outside Phase 1's Ed25519-only custody model.
//! 2. Eleven cross-language Ed25519 signing/verification fixtures generated deterministically by
//!    the reference Go DSSE implementation (`github.com/secure-systems-lab/go-securesystemslib/dsse`
//!    `v0.11.1`, shipped in `dsse-0.1.7/vectors/cross_lang_signing.json`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dsse::{pae, verify, Ed25519Signer, Ed25519Verifier, Envelope, Signature, Verifier};
use nsep_core::error::NsepError;
use nsep_core::signing::verify_dsse_envelope;
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore, TrustedKeyRecord};

struct GoReferenceVector {
    name: &'static str,
    payload_type: &'static str,
    canonical_b64: &'static str,
    pae_b64: &'static str,
    signature_b64: &'static str,
    envelope_json: &'static str,
}

const TEST_KEY_ID: &str = "6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158";
// Raw 32-byte Ed25519 public key decoded from the SPKI tail of
// `MCowBQYDK2VwAyEATUmyUC2x9wOXyvqXBS8hunb1h1Nc9OWdLnjeWgjXrq4=`.
const TEST_SPKI_B64: &str = "MCowBQYDK2VwAyEATUmyUC2x9wOXyvqXBS8hunb1h1Nc9OWdLnjeWgjXrq4=";
const TEST_SEED_HEX: &str = "908707f3489f763049ec6dc83978ec51fbea1ecee2a9ecce927aa7abe7b64343";

const GO_REFERENCE_VECTORS: &[GoReferenceVector] = &[
    GoReferenceVector {
        name: "statement_0",
        payload_type: "application/vnd.in-toto+json",
        canonical_b64: "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsiYnVpbGRlciI6Imh0dHBzOi8vZXhhbXBsZS5jb20vYnVpbGRlciIsImZpbmlzaGVkT24iOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiJ9LCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9wcmVkaWNhdGUvYnVpbGQvdjEiLCJzdWJqZWN0IjpbeyJkaWdlc3QiOnsic2hhMjU2IjoiYzA5NDA5ZjlkMTJlMTNiZWY2NTQ5NjNhZjM0NzZkYjgyY2MwYzY3Nzg4MTg4MjM4ZTRjY2IzOGY1MWI4NGRiZCJ9LCJuYW1lIjoicmVsZWFzZS50YXIuZ3oifV19",
        pae_b64: "RFNTRXYxIDI4IGFwcGxpY2F0aW9uL3ZuZC5pbi10b3RvK2pzb24gMzE1IHsiX3R5cGUiOiJodHRwczovL2luLXRvdG8uaW8vU3RhdGVtZW50L3YxIiwicHJlZGljYXRlIjp7ImJ1aWxkZXIiOiJodHRwczovL2V4YW1wbGUuY29tL2J1aWxkZXIiLCJmaW5pc2hlZE9uIjoiMjAyNi0wMS0wMVQwMDowMDowMFoifSwicHJlZGljYXRlVHlwZSI6Imh0dHBzOi8vZXhhbXBsZS5jb20vcHJlZGljYXRlL2J1aWxkL3YxIiwic3ViamVjdCI6W3siZGlnZXN0Ijp7InNoYTI1NiI6ImMwOTQwOWY5ZDEyZTEzYmVmNjU0OTYzYWYzNDc2ZGI4MmNjMGM2Nzc4ODE4ODIzOGU0Y2NiMzhmNTFiODRkYmQifSwibmFtZSI6InJlbGVhc2UudGFyLmd6In1dfQ==",
        signature_b64: "F0jQi4g2bUORDea9MalVh6pcklewaaUBl4dbbAbvJ+tF0hwYR3fzymG+IwUia0P5skWP21mvL0LplT60h7byDg==",
        envelope_json: r#"{"payloadType":"application/vnd.in-toto+json","payload":"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsiYnVpbGRlciI6Imh0dHBzOi8vZXhhbXBsZS5jb20vYnVpbGRlciIsImZpbmlzaGVkT24iOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiJ9LCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9wcmVkaWNhdGUvYnVpbGQvdjEiLCJzdWJqZWN0IjpbeyJkaWdlc3QiOnsic2hhMjU2IjoiYzA5NDA5ZjlkMTJlMTNiZWY2NTQ5NjNhZjM0NzZkYjgyY2MwYzY3Nzg4MTg4MjM4ZTRjY2IzOGY1MWI4NGRiZCJ9LCJuYW1lIjoicmVsZWFzZS50YXIuZ3oifV19","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"F0jQi4g2bUORDea9MalVh6pcklewaaUBl4dbbAbvJ+tF0hwYR3fzymG+IwUia0P5skWP21mvL0LplT60h7byDg=="}]}"#,
    },
    GoReferenceVector {
        name: "statement_1",
        payload_type: "application/vnd.in-toto+json",
        canonical_b64: "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsiYnVpbGRlciI6Imh0dHBzOi8vZXhhbXBsZS5jb20vYnVpbGRlciIsInJlcHJvZHVjaWJsZSI6dHJ1ZX0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2V4YW1wbGUuY29tL3ByZWRpY2F0ZS9idWlsZC92MSIsInN1YmplY3QiOlt7ImRpZ2VzdCI6eyJzaGEyNTYiOiI3ZTliYjIxYjE1ZTQ0OTRmMDY4OTFmZGE2MDNiMDA4NTgzNGY3NjQ4MThlMjhjYmJjYjRjZTk4MjM2YmUyYzZmIn0sIm5hbWUiOiJhcHAtbGludXgtYW1kNjQifSx7ImRpZ2VzdCI6eyJzaGEyNTYiOiJjMTllNDY3MDVhZTYwMzhjZjc1YmQzZjgwYjBkNDRjODNkNGNiOTYxZjA0ODA3YTI5ODQ5NTRkZTE0ZmRiOWNmIn0sIm5hbWUiOiJhcHAtbGludXgtYXJtNjQifV19",
        pae_b64: "RFNTRXYxIDI4IGFwcGxpY2F0aW9uL3ZuZC5pbi10b3RvK2pzb24gNDE0IHsiX3R5cGUiOiJodHRwczovL2luLXRvdG8uaW8vU3RhdGVtZW50L3YxIiwicHJlZGljYXRlIjp7ImJ1aWxkZXIiOiJodHRwczovL2V4YW1wbGUuY29tL2J1aWxkZXIiLCJyZXByb2R1Y2libGUiOnRydWV9LCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9wcmVkaWNhdGUvYnVpbGQvdjEiLCJzdWJqZWN0IjpbeyJkaWdlc3QiOnsic2hhMjU2IjoiN2U5YmIyMWIxNWU0NDk0ZjA2ODkxZmRhNjAzYjAwODU4MzRmNzY0ODE4ZTI4Y2JiY2I0Y2U5ODIzNmJlMmM2ZiJ9LCJuYW1lIjoiYXBwLWxpbnV4LWFtZDY0In0seyJkaWdlc3QiOnsic2hhMjU2IjoiYzE5ZTQ2NzA1YWU2MDM4Y2Y3NWJkM2Y4MGIwZDQ0YzgzZDRjYjk2MWYwNDgwN2EyOTg0OTU0ZGUxNGZkYjljZiJ9LCJuYW1lIjoiYXBwLWxpbnV4LWFybTY0In1dfQ==",
        signature_b64: "sjcYYRCIDvbx2jmdPgkNBL3CFtnarzylSoc/VFY6SseoBTA8shMEVQcl7RgQdyuhlpfs8Qu3oBG90ONZI63UBg==",
        envelope_json: r#"{"payloadType":"application/vnd.in-toto+json","payload":"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsiYnVpbGRlciI6Imh0dHBzOi8vZXhhbXBsZS5jb20vYnVpbGRlciIsInJlcHJvZHVjaWJsZSI6dHJ1ZX0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2V4YW1wbGUuY29tL3ByZWRpY2F0ZS9idWlsZC92MSIsInN1YmplY3QiOlt7ImRpZ2VzdCI6eyJzaGEyNTYiOiI3ZTliYjIxYjE1ZTQ0OTRmMDY4OTFmZGE2MDNiMDA4NTgzNGY3NjQ4MThlMjhjYmJjYjRjZTk4MjM2YmUyYzZmIn0sIm5hbWUiOiJhcHAtbGludXgtYW1kNjQifSx7ImRpZ2VzdCI6eyJzaGEyNTYiOiJjMTllNDY3MDVhZTYwMzhjZjc1YmQzZjgwYjBkNDRjODNkNGNiOTYxZjA0ODA3YTI5ODQ5NTRkZTE0ZmRiOWNmIn0sIm5hbWUiOiJhcHAtbGludXgtYXJtNjQifV19","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"sjcYYRCIDvbx2jmdPgkNBL3CFtnarzylSoc/VFY6SseoBTA8shMEVQcl7RgQdyuhlpfs8Qu3oBG90ONZI63UBg=="}]}"#,
    },
    GoReferenceVector {
        name: "statement_nested",
        payload_type: "application/vnd.in-toto+json",
        canonical_b64: "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsibGltaXRzIjp7ImNwdSI6MiwibWVtb3J5TWlCIjo0MDk2fSwic3RlcHMiOlt7ImNhY2hlZCI6ZmFsc2UsImV4aXRDb2RlIjowLCJuYW1lIjoiZmV0Y2gifSx7ImNhY2hlZCI6bnVsbCwiZXhpdENvZGUiOjAsIm5hbWUiOiJidWlsZCJ9XX0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2V4YW1wbGUuY29tL3ByZWRpY2F0ZS9idWlsZC92MSIsInN1YmplY3QiOlt7ImRpZ2VzdCI6eyJzaGEyNTYiOiI2N2MwNmVkNjFhYzJlYjAzZDY2NjBjYTdhNjQwMDViMmI5OTZiYWY0NzU5ZWM5ZmQ0ZjE2MGI5Njg4MzljMGY4In0sIm5hbWUiOiJidW5kbGUuemlwIn1dfQ==",
        pae_b64: "RFNTRXYxIDI4IGFwcGxpY2F0aW9uL3ZuZC5pbi10b3RvK2pzb24gMzcwIHsiX3R5cGUiOiJodHRwczovL2luLXRvdG8uaW8vU3RhdGVtZW50L3YxIiwicHJlZGljYXRlIjp7ImxpbWl0cyI6eyJjcHUiOjIsIm1lbW9yeU1pQiI6NDA5Nn0sInN0ZXBzIjpbeyJjYWNoZWQiOmZhbHNlLCJleGl0Q29kZSI6MCwibmFtZSI6ImZldGNoIn0seyJjYWNoZWQiOm51bGwsImV4aXRDb2RlIjowLCJuYW1lIjoiYnVpbGQifV19LCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9wcmVkaWNhdGUvYnVpbGQvdjEiLCJzdWJqZWN0IjpbeyJkaWdlc3QiOnsic2hhMjU2IjoiNjdjMDZlZDYxYWMyZWIwM2Q2NjYwY2E3YTY0MDA1YjJiOTk2YmFmNDc1OWVjOWZkNGYxNjBiOTY4ODM5YzBmOCJ9LCJuYW1lIjoiYnVuZGxlLnppcCJ9XX0=",
        signature_b64: "/ap2MZ2qUUm+8JhhwcMiv/80nTtSXrLlxg/NkBFYob3xKoGwoTOfeg+MFKwR4pn8NPUTC8HZCcpnMmhKK6RSBA==",
        envelope_json: r#"{"payloadType":"application/vnd.in-toto+json","payload":"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJwcmVkaWNhdGUiOnsibGltaXRzIjp7ImNwdSI6MiwibWVtb3J5TWlCIjo0MDk2fSwic3RlcHMiOlt7ImNhY2hlZCI6ZmFsc2UsImV4aXRDb2RlIjowLCJuYW1lIjoiZmV0Y2gifSx7ImNhY2hlZCI6bnVsbCwiZXhpdENvZGUiOjAsIm5hbWUiOiJidWlsZCJ9XX0sInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2V4YW1wbGUuY29tL3ByZWRpY2F0ZS9idWlsZC92MSIsInN1YmplY3QiOlt7ImRpZ2VzdCI6eyJzaGEyNTYiOiI2N2MwNmVkNjFhYzJlYjAzZDY2NjBjYTdhNjQwMDViMmI5OTZiYWY0NzU5ZWM5ZmQ0ZjE2MGI5Njg4MzljMGY4In0sIm5hbWUiOiJidW5kbGUuemlwIn1dfQ==","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"/ap2MZ2qUUm+8JhhwcMiv/80nTtSXrLlxg/NkBFYob3xKoGwoTOfeg+MFKwR4pn8NPUTC8HZCcpnMmhKK6RSBA=="}]}"#,
    },
    GoReferenceVector {
        name: "record_0",
        payload_type: "application/vnd.example.record+json",
        canonical_b64: "eyJkc3RfaXAiOiIyMDMuMC4xMTMuOSIsImRzdF9wb3J0Ijo0NDMsImV2ZW50IjoiZWdyZXNzX2Jsb2NrZWQiLCJob3N0IjoiZXhhbXBsZS5jb20iLCJ0aW1lIjoiMjAyNi0wMS0wMVQwMDowMDowMVoifQ==",
        pae_b64: "RFNTRXYxIDM1IGFwcGxpY2F0aW9uL3ZuZC5leGFtcGxlLnJlY29yZCtqc29uIDExNSB7ImRzdF9pcCI6IjIwMy4wLjExMy45IiwiZHN0X3BvcnQiOjQ0MywiZXZlbnQiOiJlZ3Jlc3NfYmxvY2tlZCIsImhvc3QiOiJleGFtcGxlLmNvbSIsInRpbWUiOiIyMDI2LTAxLTAxVDAwOjAwOjAxWiJ9",
        signature_b64: "3eElCj5hrZ42Uek+FV5eWy1U+tfzGvMXjrxNWM9Z+UszKrlaa6vPG2IhfXgZqC8pJgSSfn6zUB5Helo9JbiEBw==",
        envelope_json: r#"{"payloadType":"application/vnd.example.record+json","payload":"eyJkc3RfaXAiOiIyMDMuMC4xMTMuOSIsImRzdF9wb3J0Ijo0NDMsImV2ZW50IjoiZWdyZXNzX2Jsb2NrZWQiLCJob3N0IjoiZXhhbXBsZS5jb20iLCJ0aW1lIjoiMjAyNi0wMS0wMVQwMDowMDowMVoifQ==","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"3eElCj5hrZ42Uek+FV5eWy1U+tfzGvMXjrxNWM9Z+UszKrlaa6vPG2IhfXgZqC8pJgSSfn6zUB5Helo9JbiEBw=="}]}"#,
    },
    GoReferenceVector {
        name: "record_1",
        payload_type: "application/vnd.example.record+json",
        canonical_b64: "eyJieXRlcyI6MTAyNCwiZXZlbnQiOiJmaWxlX3dyaXRlIiwicGF0aCI6Ii9zcnYvZXhhbXBsZS9vdXRwdXQudHh0IiwidGltZSI6IjIwMjYtMDEtMDFUMDA6MDA6MDJaIn0=",
        pae_b64: "RFNTRXYxIDM1IGFwcGxpY2F0aW9uL3ZuZC5leGFtcGxlLnJlY29yZCtqc29uIDk4IHsiYnl0ZXMiOjEwMjQsImV2ZW50IjoiZmlsZV93cml0ZSIsInBhdGgiOiIvc3J2L2V4YW1wbGUvb3V0cHV0LnR4dCIsInRpbWUiOiIyMDI2LTAxLTAxVDAwOjAwOjAyWiJ9",
        signature_b64: "dJayKq3KK5AMnfcFizFn2QPF59zcJ+Quqi8XLP5WAulRc2HONYIqdTO19g8Mz1Ehhd2MOWd0i1qw5+KbmD56AA==",
        envelope_json: r#"{"payloadType":"application/vnd.example.record+json","payload":"eyJieXRlcyI6MTAyNCwiZXZlbnQiOiJmaWxlX3dyaXRlIiwicGF0aCI6Ii9zcnYvZXhhbXBsZS9vdXRwdXQudHh0IiwidGltZSI6IjIwMjYtMDEtMDFUMDA6MDA6MDJaIn0=","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"dJayKq3KK5AMnfcFizFn2QPF59zcJ+Quqi8XLP5WAulRc2HONYIqdTO19g8Mz1Ehhd2MOWd0i1qw5+KbmD56AA=="}]}"#,
    },
    GoReferenceVector {
        name: "record_unicode",
        payload_type: "application/vnd.example.record+json",
        canonical_b64: "eyJldmVudCI6ImFubm90YXRpb24iLCJub3RlIjoiY2Fmw6kg4pyTIOmbqiDwn5mCIn0=",
        pae_b64: "RFNTRXYxIDM1IGFwcGxpY2F0aW9uL3ZuZC5leGFtcGxlLnJlY29yZCtqc29uIDUwIHsiZXZlbnQiOiJhbm5vdGF0aW9uIiwibm90ZSI6ImNhZsOpIOKckyDpm6og8J+ZgiJ9",
        signature_b64: "D29uozxzfFp+xHPq7SDpTQYaSBZghcT5iRBYIUUq16I+ya+x+kzO3D1xRrPjOGDP7qwRNb8qlNJNWKK1she5DA==",
        envelope_json: r#"{"payloadType":"application/vnd.example.record+json","payload":"eyJldmVudCI6ImFubm90YXRpb24iLCJub3RlIjoiY2Fmw6kg4pyTIOmbqiDwn5mCIn0=","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"D29uozxzfFp+xHPq7SDpTQYaSBZghcT5iRBYIUUq16I+ya+x+kzO3D1xRrPjOGDP7qwRNb8qlNJNWKK1she5DA=="}]}"#,
    },
    GoReferenceVector {
        name: "record_large",
        payload_type: "application/vnd.example.record+json",
        canonical_b64: "eyJkYXRhIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwiZXZlbnQiOiJidWxrIn0=",
        pae_b64: "RFNTRXYxIDM1IGFwcGxpY2F0aW9uL3ZuZC5leGFtcGxlLnJlY29yZCtqc29uIDExNzggeyJkYXRhIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwiZXZlbnQiOiJidWxrIn0=",
        signature_b64: "u2UJrQ56UXQCbezxkUq+lNHXA1ojuNk8ah5/d3gyPd3CBhBg7srxwzUouP2mVCdXnW9u4MFTNnk2FdW6IxiCDA==",
        envelope_json: r#"{"payloadType":"application/vnd.example.record+json","payload":"eyJkYXRhIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmIiwiZXZlbnQiOiJidWxrIn0=","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"u2UJrQ56UXQCbezxkUq+lNHXA1ojuNk8ah5/d3gyPd3CBhBg7srxwzUouP2mVCdXnW9u4MFTNnk2FdW6IxiCDA=="}]}"#,
    },
    GoReferenceVector {
        name: "text_line",
        payload_type: "text/plain; charset=utf-8",
        canonical_b64: "aGVsbG8sIHdvcmxkCg==",
        pae_b64: "RFNTRXYxIDI1IHRleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTggMTMgaGVsbG8sIHdvcmxkCg==",
        signature_b64: "tLtG4aKw25DWevSXF/no00b/v2jQTfDOdDvGzllVE8lSitlT0wj5fBWPfE119EGGYwlUnWVfsgvi4tH6YO7ODA==",
        envelope_json: r#"{"payloadType":"text/plain; charset=utf-8","payload":"aGVsbG8sIHdvcmxkCg==","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"tLtG4aKw25DWevSXF/no00b/v2jQTfDOdDvGzllVE8lSitlT0wj5fBWPfE119EGGYwlUnWVfsgvi4tH6YO7ODA=="}]}"#,
    },
    GoReferenceVector {
        name: "empty_body",
        payload_type: "text/plain; charset=utf-8",
        canonical_b64: "",
        pae_b64: "RFNTRXYxIDI1IHRleHQvcGxhaW47IGNoYXJzZXQ9dXRmLTggMCA=",
        signature_b64: "c6F2SRhnixYv7trNrArRVbFwZK555PTdvlt9hCD9L7SDmtpIamBZw+T5ogmr2grPHwIIUk4PlcLQaqPbKM2JDw==",
        envelope_json: r#"{"payloadType":"text/plain; charset=utf-8","payload":"","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"c6F2SRhnixYv7trNrArRVbFwZK555PTdvlt9hCD9L7SDmtpIamBZw+T5ogmr2grPHwIIUk4PlcLQaqPbKM2JDw=="}]}"#,
    },
    GoReferenceVector {
        name: "binary_batch_root",
        payload_type: "application/octet-stream",
        canonical_b64: "AAAAAAAAAAhdWKJTIDypLcP09lH/HDnmCBpMEgMyLFbQH3ZiwTkMSQ==",
        pae_b64: "RFNTRXYxIDI0IGFwcGxpY2F0aW9uL29jdGV0LXN0cmVhbSA0MCAAAAAAAAAACF1YolMgPKktw/T2Uf8cOeYIGkwSAzIsVtAfdmLBOQxJ",
        signature_b64: "yTIzi6JuT6e0a3ZlsqYSVOmxYu32dOPvk5UlLSPaTXBXCmAWKIyTvucRW208sdp47cCSk814E7GA3YS2SwoiBg==",
        envelope_json: r#"{"payloadType":"application/octet-stream","payload":"AAAAAAAAAAhdWKJTIDypLcP09lH/HDnmCBpMEgMyLFbQH3ZiwTkMSQ==","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"yTIzi6JuT6e0a3ZlsqYSVOmxYu32dOPvk5UlLSPaTXBXCmAWKIyTvucRW208sdp47cCSk814E7GA3YS2SwoiBg=="}]}"#,
    },
    GoReferenceVector {
        name: "unicode_payload_type",
        payload_type: "application/vnd.example.ünïcødé+json",
        canonical_b64: "eyJrIjoidiJ9",
        pae_b64: "RFNTRXYxIDQwIGFwcGxpY2F0aW9uL3ZuZC5leGFtcGxlLsO8bsOvY8O4ZMOpK2pzb24gOSB7ImsiOiJ2In0=",
        signature_b64: "Hiw/1Dz2H4VlVhJ1b428JPrgcskXkUWosZa4UaZogoZN9CuMtSDgNLdeLM0+xeajiq2el2vPbjszIqxmoBywAw==",
        envelope_json: r#"{"payloadType":"application/vnd.example.ünïcødé+json","payload":"eyJrIjoidiJ9","signatures":[{"keyid":"6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158","sig":"Hiw/1Dz2H4VlVhJ1b428JPrgcskXkUWosZa4UaZogoZN9CuMtSDgNLdeLM0+xeajiq2el2vPbjszIqxmoBywAw=="}]}"#,
    },
];

fn fixture_raw_pubkey_bytes() -> [u8; 32] {
    let der = STANDARD.decode(TEST_SPKI_B64).expect("decode SPKI");
    assert_eq!(der.len(), 44);
    assert_eq!(
        &der[..12],
        &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]
    );
    der[12..].try_into().expect("32-byte pubkey")
}

#[test]
fn official_dsse_specification_worked_vectors_match() {
    // From `secure-systems-lab/dsse` protocol.md v1.0.2 ("Test Vectors"):
    let got_pae = pae("http://example.com/HelloWorld", b"hello world");
    assert_eq!(
        got_pae,
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
    );

    // Worked envelope from protocol.md (ECDSA P-256 signature; Phase 1 validates JSON envelope
    // framing, optional keyid, forward-compatible unknown members, and base64 payload bytes):
    let spec_env_json = br#"{"payload": "aGVsbG8gd29ybGQ=",
 "payloadType": "http://example.com/HelloWorld",
 "signatures": [{"sig": "A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA=="}]}"#;
    let env = Envelope::from_json(spec_env_json).expect("spec envelope parses");
    assert_eq!(env.payload_type, "http://example.com/HelloWorld");
    assert_eq!(env.payload, "aGVsbG8gd29ybGQ=");
    assert_eq!(env.signatures.len(), 1);
    assert_eq!(env.signatures[0].keyid, None);
    assert_eq!(STANDARD.decode(&env.payload).unwrap(), b"hello world");

    let ref_with_keyid_json = br#"{"payload": "aGVsbG8gd29ybGQ=", "payloadType": "http://example.com/HelloWorld", "signatures": [{"keyid": "66301bbf", "sig": "A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA=="}], "envelopeExtension": {"future": 1}}"#;
    let env_kid =
        Envelope::from_json(ref_with_keyid_json).expect("reference envelope with keyid parses");
    assert_eq!(env_kid.signatures[0].keyid.as_deref(), Some("66301bbf"));
}

#[test]
fn go_securesystemslib_cross_language_vectors_interoperate_with_oort_trust_store() {
    let raw_pub = fixture_raw_pubkey_bytes();
    let seed = hex::decode(TEST_SEED_HEX).expect("seed hex");
    let signer = Ed25519Signer::from_bytes(&seed)
        .expect("signer")
        .with_key_id(TEST_KEY_ID);
    let verifier = Ed25519Verifier::from_bytes(&raw_pub)
        .expect("verifier")
        .with_key_id(TEST_KEY_ID);
    assert_eq!(signer.verifier().key_identity(), verifier.key_identity());

    let mut store = TrustStore::new();
    store
        .add_key(TrustedKeyRecord {
            key_id: TEST_KEY_ID.to_string(),
            domain: TrustDomain::Vendor,
            role: KeyRole::VendorRelease,
            entity_id: "go-ref-vendor".to_string(),
            public_key_b64: STANDARD.encode(raw_pub),
            active: true,
        })
        .expect("add reference pubkey to TrustStore");

    for vec_case in GO_REFERENCE_VECTORS {
        let payload = STANDARD
            .decode(vec_case.canonical_b64)
            .expect("decode canonical_b64");
        let want_pae = STANDARD.decode(vec_case.pae_b64).expect("decode pae_b64");
        let sig = STANDARD
            .decode(vec_case.signature_b64)
            .expect("decode sig_b64");

        // 1. Exact byte-for-byte PAE agreement with go-securesystemslib/dsse v0.11.1 (including
        // UTF-8 byte lengths on multi-byte Unicode types and empty body zero length).
        assert_eq!(
            pae(vec_case.payload_type, &payload),
            want_pae,
            "PAE mismatch on vector {}",
            vec_case.name
        );

        // 2. Reference Go signature verifies and reproduces deterministically under Ed25519.
        assert!(
            verifier.verify(&want_pae, &sig),
            "Go reference signature failed on {}",
            vec_case.name
        );
        let re_signed = dsse::sign(vec_case.payload_type, &payload, &signer).expect("re-sign");
        assert_eq!(re_signed.signatures[0].sig, vec_case.signature_b64);

        // 3. Reference Go JSON envelope verifies end-to-end through OORT's TrustStore & DSSE wrapper.
        let env =
            Envelope::from_json(vec_case.envelope_json.as_bytes()).expect("parse Go envelope");
        let verified = verify_dsse_envelope(
            &env,
            vec_case.payload_type,
            &store,
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            Some("go-ref-vendor"),
        )
        .unwrap_or_else(|e| panic!("OORT verify failed on {}: {e}", vec_case.name));
        assert_eq!(verified.payload_bytes, payload);
        assert_eq!(verified.accepted_records[0].key_id, TEST_KEY_ID);

        // 4. Cross-type substitution fails closed even with a valid signature over another type.
        let wrong_type = verify_dsse_envelope(
            &env,
            "application/vnd.nectrra.nsep.wrong-type.v1+cbor",
            &store,
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            None,
        )
        .expect_err("wrong payloadType must fail");
        assert!(matches!(
            wrong_type,
            NsepError::UnexpectedPayloadType { .. }
        ));
    }
}

#[test]
fn dsse_security_refusals_and_non_malleability_enforced() {
    let raw_pub = fixture_raw_pubkey_bytes();
    let verifier = Ed25519Verifier::from_bytes(&raw_pub)
        .expect("verifier")
        .with_key_id(TEST_KEY_ID);
    let mut store = TrustStore::new();
    store
        .add_key(TrustedKeyRecord {
            key_id: TEST_KEY_ID.to_string(),
            domain: TrustDomain::Vendor,
            role: KeyRole::VendorRelease,
            entity_id: "go-ref-vendor".to_string(),
            public_key_b64: STANDARD.encode(raw_pub),
            active: true,
        })
        .expect("add pubkey");

    // 1. Wrong keyid hint cannot exclude a matching verifier (signature still verifies key).
    let mut wrong_hint_env =
        Envelope::from_json(GO_REFERENCE_VECTORS[0].envelope_json.as_bytes()).unwrap();
    wrong_hint_env.signatures[0].keyid = Some("attacker-forged-keyid".to_string());
    let ok = verify_dsse_envelope(
        &wrong_hint_env,
        GO_REFERENCE_VECTORS[0].payload_type,
        &store,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        None,
    )
    .expect("valid cryptographic key must verify despite wrong unauthenticated keyid hint");
    assert_eq!(ok.accepted_records[0].key_id, TEST_KEY_ID);

    // 2. Duplicate signature entries from one key cannot meet threshold = 2.
    let dup_env = Envelope {
        payload_type: wrong_hint_env.payload_type.clone(),
        payload: wrong_hint_env.payload.clone(),
        signatures: vec![
            Signature {
                keyid: Some("alias-a".to_string()),
                sig: GO_REFERENCE_VECTORS[0].signature_b64.to_string(),
            },
            Signature {
                keyid: Some("alias-b".to_string()),
                sig: GO_REFERENCE_VECTORS[0].signature_b64.to_string(),
            },
        ],
    };
    assert!(verify(&dup_env, &[&verifier], 2).is_err());

    // 3. Non-canonical trailing-bit base64 payload malleability (`eA==` vs `eB==`) rejected.
    let seed = hex::decode(TEST_SEED_HEX).unwrap();
    let signer = Ed25519Signer::from_bytes(&seed)
        .unwrap()
        .with_key_id(TEST_KEY_ID);
    let mut malleable = dsse::sign("text/plain", b"x", &signer).unwrap();
    assert_eq!(malleable.payload, "eA==");
    malleable.payload = "eB==".to_string();
    assert!(matches!(
        verify_dsse_envelope(
            &malleable,
            "text/plain",
            &store,
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            None,
        )
        .unwrap_err(),
        NsepError::Dsse(_)
    ));

    // 4. Empty signatures list rejected.
    let empty_sig = Envelope {
        payload_type: "text/plain".to_string(),
        payload: "eA==".to_string(),
        signatures: Vec::new(),
    };
    assert!(matches!(
        verify_dsse_envelope(
            &empty_sig,
            "text/plain",
            &store,
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            None,
        )
        .unwrap_err(),
        NsepError::Dsse(_)
    ));
}
