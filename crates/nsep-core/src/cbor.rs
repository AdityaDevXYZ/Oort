//! Deterministic CBOR serialization and SHA-256 digest helpers.
//!
//! Uses `serde_ipld_dagcbor` for RFC 8949 Section 4.2.1 core deterministic
//! CBOR encoding (minimal-length integers/lengths, definite-length containers,
//! and canonically sorted map keys) and strict canonical decoding.
//!
//! NSEP v0.1 signed structures avoid floating-point fields completely so that
//! DAG-CBOR and RFC 8949 Core Deterministic Encoding agree identically.

use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{NsepError, Result};

/// Encodes `value` into deterministic CBOR bytes using `serde_ipld_dagcbor`.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_ipld_dagcbor::to_vec(value).map_err(|e| NsepError::CborEncode(e.to_string()))
}

/// Strictly decodes `bytes` as canonical CBOR using `serde_ipld_dagcbor`.
///
/// Rejects non-minimal lengths/integers, indefinite-length items, duplicate
/// map keys, and unsorted map keys. Also checks that all input bytes were consumed.
pub fn from_canonical_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_ipld_dagcbor::from_slice(bytes).map_err(|e| NsepError::CborDecode(e.to_string()))
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes a `"sha256:<hex>"` digest string for `bytes`.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleMapOrder {
        aa: u64,
        b: u64,
        c: u64,
    }

    #[test]
    fn canonical_cbor_sorts_keys_by_encoded_length_then_lexicographic() {
        let item = SampleMapOrder { aa: 1, b: 2, c: 3 };
        let encoded = to_canonical_cbor(&item).expect("encode should succeed");
        // Map of 3 items: 0xA3
        // Key "b" (0x61, 0x62) -> 2 (0x02)
        // Key "c" (0x61, 0x63) -> 3 (0x03)
        // Key "aa" (0x62, 0x61, 0x61) -> 1 (0x01)
        let expected: Vec<u8> = vec![
            0xA3, 0x61, b'b', 0x02, 0x61, b'c', 0x03, 0x62, b'a', b'a', 0x01,
        ];
        assert_eq!(encoded, expected);

        let decoded: SampleMapOrder = from_canonical_cbor(&encoded).expect("decode should succeed");
        assert_eq!(decoded, item);
    }

    #[test]
    fn canonical_cbor_uses_shortest_integer_encoding() {
        let mut map = BTreeMap::new();
        map.insert("n".to_string(), 10u64);
        let encoded = to_canonical_cbor(&map).expect("encode should succeed");
        // A1 61 'n' 0A
        assert_eq!(encoded, vec![0xA1, 0x61, b'n', 0x0A]);
    }

    #[test]
    fn non_canonical_unordered_cbor_keys_rejected_on_decode() {
        // Out of order: "aa" before "b"
        let non_canonical: Vec<u8> = vec![
            0xA3, 0x62, b'a', b'a', 0x01, 0x61, b'b', 0x02, 0x61, b'c', 0x03,
        ];
        let err = from_canonical_cbor::<SampleMapOrder>(&non_canonical)
            .expect_err("unordered keys must fail strict canonical decode");
        assert!(matches!(err, NsepError::CborDecode(_)));
    }

    #[test]
    fn non_minimal_integer_rejected_on_decode() {
        // Map {"n": 10} where 10 is encoded with 1-byte uint8 (0x18 0x0A) instead of 0x0A
        let non_minimal: Vec<u8> = vec![0xA1, 0x61, b'n', 0x18, 0x0A];
        let err = from_canonical_cbor::<BTreeMap<String, u64>>(&non_minimal)
            .expect_err("non-minimal integer must fail strict canonical decode");
        assert!(matches!(err, NsepError::CborDecode(_)));
    }
}
