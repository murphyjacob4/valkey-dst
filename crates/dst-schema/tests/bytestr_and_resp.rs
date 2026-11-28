// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use dst_schema::{ByteStr, HexDecodeError, RespValue};
use proptest::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

fn hash_of<T: Hash>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

#[test]
fn bytestr_c_hex_and_rust_utf8_are_equal_and_hash_identical() {
    // C writers hex-encode bytes >= 0x80 (`{"hex":"c3a9"}`), while Rust writers
    // emit valid UTF-8 (`"é"`). Both must deserialize to identical ByteStrs.
    let from_utf8: ByteStr = serde_json::from_str("\"é\"").unwrap();
    let from_c_hex: ByteStr = serde_json::from_str(r#"{"hex":"c3a9"}"#).unwrap();
    let from_upper_hex: ByteStr = serde_json::from_str(r#"{"hex":"C3A9"}"#).unwrap();

    assert_eq!(from_utf8, from_c_hex);
    assert_eq!(from_utf8, from_upper_hex);
    assert_eq!(from_utf8.as_bytes(), &[0xc3, 0xa9]);
    assert_eq!(from_utf8.as_str(), Some("é"));
    assert_eq!(from_utf8.to_lossy_string(), "é");
    assert_eq!(hash_of(&from_utf8), hash_of(&from_c_hex));

    let mut set = HashSet::new();
    set.insert(from_utf8.clone());
    assert!(set.contains(&from_c_hex));
    assert!(set.contains([0xc3u8, 0xa9].as_slice()));

    let mut map = BTreeMap::new();
    map.insert(from_utf8, 42);
    assert_eq!(map.get(&from_c_hex), Some(&42));
}

#[test]
fn bytestr_non_utf8_serializes_as_lowercase_hex_and_roundtrips() {
    let raw = vec![0x00, 0xff, 0x80, 0xfe, b'A'];
    let bs = ByteStr::from(raw.clone());
    assert!(bs.as_str().is_none());
    assert_eq!(bs.len(), 5);
    assert!(!bs.is_empty());

    let json = serde_json::to_string(&bs).unwrap();
    assert_eq!(json, r#"{"hex":"00ff80fe41"}"#);

    let decoded_str: ByteStr = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded_str, bs);
    assert_eq!(decoded_str.as_bytes(), raw.as_slice());

    // Verify deserialization from buffered serde_json::Value as well.
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    let decoded_val: ByteStr = serde_json::from_value(val).unwrap();
    assert_eq!(decoded_val, bs);
}

#[test]
fn bytestr_rejects_malformed_hex_and_unknown_fields() {
    assert_eq!(
        ByteStr::decode_hex("abc"),
        Err(HexDecodeError::OddLength(3))
    );
    assert_eq!(
        ByteStr::decode_hex("0g"),
        Err(HexDecodeError::InvalidDigit { index: 1, ch: 'g' })
    );

    assert!(serde_json::from_str::<ByteStr>(r#"{"hex":"abc"}"#).is_err());
    assert!(serde_json::from_str::<ByteStr>(r#"{"hex":"00zz"}"#).is_err());
    assert!(serde_json::from_str::<ByteStr>(r#"{}"#).is_err());
    assert!(serde_json::from_str::<ByteStr>(r#"{"other":"00"}"#).is_err());
    assert!(serde_json::from_str::<ByteStr>(r#"{"hex":"00","extra":1}"#).is_err());
    assert!(serde_json::from_str::<ByteStr>(r#"{"hex":"00","hex":"ff"}"#).is_err());
    assert!(serde_json::from_str::<ByteStr>("123").is_err());
}

#[test]
fn resp_value_all_14_variants_roundtrip_and_deny_unknown_fields() {
    let samples = vec![
        RespValue::Nil,
        RespValue::Status {
            val: ByteStr::from("OK"),
        },
        RespValue::Error {
            code: "WRONGTYPE".into(),
            val: ByteStr::from("WRONGTYPE Operation against a key holding the wrong kind of value"),
        },
        RespValue::Int {
            val: -9223372036854775808,
        },
        RespValue::Bulk {
            val: ByteStr::from(vec![0x00, 0xff, 0x42]),
        },
        RespValue::Verb {
            format: "txt".into(),
            val: ByteStr::from("hello verbatim"),
        },
        RespValue::Double { raw: "-inf".into() },
        RespValue::Bool { val: true },
        RespValue::Bignum {
            raw: "3492890328409238509324850943850943825024385".into(),
        },
        RespValue::Array {
            elements: vec![
                RespValue::Int { val: 1 },
                RespValue::Error {
                    code: "ERR".into(),
                    val: ByteStr::from("ERR value is not an integer or out of range"),
                },
                RespValue::Nil,
            ],
        },
        RespValue::Set {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("m0"),
                },
                RespValue::Bulk {
                    val: ByteStr::from("m1"),
                },
            ],
        },
        RespValue::Push {
            elements: vec![
                RespValue::Bulk {
                    val: ByteStr::from("invalidate"),
                },
                RespValue::Array {
                    elements: vec![RespValue::Bulk {
                        val: ByteStr::from("k:0"),
                    }],
                },
            ],
        },
        RespValue::Map {
            entries: vec![[
                RespValue::Bulk {
                    val: ByteStr::from("field"),
                },
                RespValue::Int { val: 7 },
            ]],
        },
        RespValue::Attr {
            entries: vec![[
                RespValue::Bulk {
                    val: ByteStr::from("ttl"),
                },
                RespValue::Double { raw: "1.25".into() },
            ]],
        },
    ];

    assert_eq!(samples.len(), 14);
    for sample in &samples {
        let s = serde_json::to_string(sample).unwrap();
        let parsed: RespValue = serde_json::from_str(&s).unwrap();
        assert_eq!(&parsed, sample);
    }

    assert!(samples[0].is_nil());
    assert_eq!(samples[1].as_status(), Some(&ByteStr::from("OK")));
    assert_eq!(samples[2].as_error().map(|(c, _)| c), Some("WRONGTYPE"));
    assert_eq!(samples[3].as_int(), Some(i64::MIN));
    assert_eq!(
        samples[4].as_bulk(),
        Some(&ByteStr::from(vec![0x00, 0xff, 0x42]))
    );

    // Reject unknown fields and unknown variant tags.
    assert!(serde_json::from_str::<RespValue>(r#"{"type":"int","val":1,"extra":true}"#).is_err());
    assert!(serde_json::from_str::<RespValue>(r#"{"type":"simple_string","val":"OK"}"#).is_err());
}

fn arb_bytestr() -> impl Strategy<Value = ByteStr> {
    prop::collection::vec(any::<u8>(), 0..=64).prop_map(ByteStr)
}

fn arb_resp_value() -> impl Strategy<Value = RespValue> {
    let leaf = prop_oneof![
        Just(RespValue::Nil),
        arb_bytestr().prop_map(|val| RespValue::Status { val }),
        ("[A-Z]{3,10}", arb_bytestr()).prop_map(|(code, val)| RespValue::Error { code, val }),
        any::<i64>().prop_map(|val| RespValue::Int { val }),
        arb_bytestr().prop_map(|val| RespValue::Bulk { val }),
        ("[a-z]{3}", arb_bytestr()).prop_map(|(format, val)| RespValue::Verb { format, val }),
        prop_oneof![
            Just("inf".to_string()),
            Just("-inf".to_string()),
            Just("nan".to_string()),
            (-1_000_000i64..=1_000_000i64).prop_map(|n| format!("{n}.25")),
        ]
        .prop_map(|raw| RespValue::Double { raw }),
        any::<bool>().prop_map(|val| RespValue::Bool { val }),
        "[0-9]{20,40}".prop_map(|raw| RespValue::Bignum { raw }),
    ];

    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=5)
                .prop_map(|elements| RespValue::Array { elements }),
            prop::collection::vec(inner.clone(), 0..=5)
                .prop_map(|elements| RespValue::Set { elements }),
            prop::collection::vec(inner.clone(), 0..=5)
                .prop_map(|elements| RespValue::Push { elements }),
            prop::collection::vec((inner.clone(), inner.clone()), 0..=4).prop_map(|pairs| {
                RespValue::Map {
                    entries: pairs.into_iter().map(|(k, v)| [k, v]).collect(),
                }
            }),
            prop::collection::vec((inner.clone(), inner), 0..=3).prop_map(|pairs| {
                RespValue::Attr {
                    entries: pairs.into_iter().map(|(k, v)| [k, v]).collect(),
                }
            }),
        ]
    })
}

proptest! {
    #[test]
    fn prop_bytestr_roundtrip_and_c_hex_canonical_equality(bytes in prop::collection::vec(any::<u8>(), 0..=128)) {
        let bs = ByteStr::from(bytes.clone());
        let json = serde_json::to_string(&bs).unwrap();
        let roundtripped: ByteStr = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(&roundtripped, &bs);
        prop_assert_eq!(roundtripped.as_bytes(), bytes.as_slice());

        // C always hex-encodes bytes >= 0x80; verify hex JSON always equals Rust's representation.
        let c_hex_json = format!(r#"{{"hex":"{}"}}"#, bs.encode_hex());
        let from_c: ByteStr = serde_json::from_str(&c_hex_json).unwrap();
        prop_assert_eq!(&from_c, &bs);
        prop_assert_eq!(hash_of(&from_c), hash_of(&bs));
    }

    #[test]
    fn prop_resp_value_lossless_roundtrip(resp in arb_resp_value()) {
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: RespValue = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(parsed, resp);
    }
}
