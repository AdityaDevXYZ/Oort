# Phase 3-A TUF Reference & Interoperability Test Fixtures

## 1. Upstream Reference & Regression Fixtures (`tough-vectors/`)

Selected metadata and target test fixtures under `tough-vectors/` originate from
[`awslabs/tough`](https://github.com/awslabs/tough) (`tests/data/`), dual-licensed under **Apache-2.0 OR MIT**.
They contain public test keys/signatures only (zero private keys).

Included directories:
- `tuf-reference-impl/` — upstream TUF reference implementation Ed25519 targets/snapshot/timestamp/delegated `role1.json` + RSA `1.root.json` (testing canonical OLPC JSON keyids, Ed25519 delegation verification, and honest `TufUnsupported` RSA reporting).
- `ecdsa-new-type-sig-keys/` — `"keytype": "ecdsa"` / `"scheme": "ecdsa-sha2-nistp256"` PEM ECDSA P-256 threshold signatures.
- `hex-encoded-ecdsa-sig-keys/` — SEC1 hex-encoded ECDSA P-256 public keys and DER signatures.
- `pem-encoded-ecdsa-sig-keys/` — SPKI PEM-encoded ECDSA P-256 keys (`keytype: "ecdsa-sha2-nistp256"`).
- `duplicate-sigs/` — negative test vector validating TUF §4.2.1 duplicate `keyid` rejection.
- `mismatched-root-json-keyids/` — negative test vector validating root keyid authorization failure.
- `expired-repository/` — expired timestamp/metadata negative vector.
- `consistent-snapshots/` — TUF §6.2 consistent snapshot layout reference (`<N>.<role>.json` and `<sha256>.<target>`).

## 2. Independent OpenSSL 3.6.3 Interoperability Fixture (`openssl-tuf-v1-0-37/`)

Generated completely independently of `nsep-core` and Rust cryptography crates using **OpenSSL 3.6.3 (`libcrypto.so.3` EVP API)** and an independent **Python OLPC Canonical JSON encoder** (`\` and `"` escaping only with sorted keys):
- Root chain `1.root.json -> 2.root.json -> 3.root.json` (`spec_version: "1.0.37"`, `consistent_snapshot: true`) across Ed25519 and 2-of-2 ECDSA P-256 rotations.
- Prioritized multi-level delegations: `targets` -> `delegation-a` (`terminating: true`, `models/*`, `blocked/*`) -> `delegation-a-leaf` (`models/leaf/*`) overriding `delegation-b` (`blocked/shadow.bin` excluded, `plugins/p1.bin` authorized).
- Ephemeral OpenSSL keys discarded after fixture generation; zero private keys stored on disk.
