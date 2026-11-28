// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Borrow;
use std::fmt;

/// Binary-safe byte string used across DST JSON/JSONL records (`v1`).
///
/// Equality, ordering, and hashing operate strictly on the underlying canonical
/// `Vec<u8>`, so a UTF-8 JSON string (e.g., `"é"`) and a C-emitted hex object
/// (`{"hex":"c3a9"}`) deserialize to identical `ByteStr` values (`a == b`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ByteStr(pub Vec<u8>);

/// Error returned when decoding a hexadecimal `ByteStr` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexDecodeError {
    OddLength(usize),
    InvalidDigit { index: usize, ch: char },
}

impl fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddLength(len) => {
                write!(f, "hex string must have even byte length, got {len}")
            }
            Self::InvalidDigit { index, ch } => {
                write!(f, "invalid hex character '{ch}' at byte index {index}")
            }
        }
    }
}

impl std::error::Error for HexDecodeError {}

impl ByteStr {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    pub fn to_lossy_string(&self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }

    pub fn encode_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(self.0.len() * 2);
        for &b in &self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    pub fn decode_hex(s: &str) -> Result<Self, HexDecodeError> {
        let raw = s.as_bytes();
        if !raw.len().is_multiple_of(2) {
            return Err(HexDecodeError::OddLength(raw.len()));
        }
        let mut out = Vec::with_capacity(raw.len() / 2);
        let mut i = 0;
        while i < raw.len() {
            let hi = decode_nibble(s, i, raw[i])?;
            let lo = decode_nibble(s, i + 1, raw[i + 1])?;
            out.push((hi << 4) | lo);
            i += 2;
        }
        Ok(Self(out))
    }
}

fn decode_nibble(full: &str, idx: usize, byte: u8) -> Result<u8, HexDecodeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => {
            let ch = full[idx..].chars().next().unwrap_or('\u{fffd}');
            Err(HexDecodeError::InvalidDigit { index: idx, ch })
        }
    }
}

impl fmt::Debug for ByteStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Some(s) => write!(f, "ByteStr({s:?})"),
            None => write!(f, "ByteStr(0x{})", self.encode_hex()),
        }
    }
}

impl fmt::Display for ByteStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Some(s) => f.write_str(s),
            None => write!(f, "0x{}", self.encode_hex()),
        }
    }
}

impl From<&str> for ByteStr {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl From<String> for ByteStr {
    fn from(s: String) -> Self {
        Self(s.into_bytes())
    }
}

impl From<&[u8]> for ByteStr {
    fn from(b: &[u8]) -> Self {
        Self(b.to_vec())
    }
}

impl From<Vec<u8>> for ByteStr {
    fn from(b: Vec<u8>) -> Self {
        Self(b)
    }
}

impl<const N: usize> From<&[u8; N]> for ByteStr {
    fn from(b: &[u8; N]) -> Self {
        Self(b.as_slice().to_vec())
    }
}

impl<const N: usize> From<[u8; N]> for ByteStr {
    fn from(b: [u8; N]) -> Self {
        Self(b.to_vec())
    }
}

impl AsRef<[u8]> for ByteStr {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8]> for ByteStr {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq<&str> for ByteStr {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_slice() == other.as_bytes()
    }
}

impl PartialEq<str> for ByteStr {
    fn eq(&self, other: &str) -> bool {
        self.0.as_slice() == other.as_bytes()
    }
}

impl PartialEq<[u8]> for ByteStr {
    fn eq(&self, other: &[u8]) -> bool {
        self.0.as_slice() == other
    }
}

impl PartialEq<&[u8]> for ByteStr {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0.as_slice() == *other
    }
}

impl Serialize for ByteStr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(s) => serializer.serialize_str(s),
            Err(_) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("hex", &self.encode_hex())?;
                map.end()
            }
        }
    }
}

enum HexField {
    Hex,
    Unknown(String),
}

impl<'de> Deserialize<'de> for HexField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HexFieldVisitor;

        impl Visitor<'_> for HexFieldVisitor {
            type Value = HexField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("field identifier \"hex\"")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v == "hex" {
                    Ok(HexField::Hex)
                } else {
                    Ok(HexField::Unknown(v.to_owned()))
                }
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v == b"hex" {
                    Ok(HexField::Hex)
                } else {
                    Ok(HexField::Unknown(String::from_utf8_lossy(v).into_owned()))
                }
            }
        }

        deserializer.deserialize_identifier(HexFieldVisitor)
    }
}

struct HexValue(ByteStr);

impl<'de> Deserialize<'de> for HexValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HexValueVisitor;

        impl Visitor<'_> for HexValueVisitor {
            type Value = HexValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an even-length hexadecimal string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                ByteStr::decode_hex(v)
                    .map(HexValue)
                    .map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_str(HexValueVisitor)
    }
}

impl<'de> Deserialize<'de> for ByteStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteStrVisitor;

        impl<'de> Visitor<'de> for ByteStrVisitor {
            type Value = ByteStr;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a UTF-8 string or {\"hex\": \"<even-length-hex>\"}")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ByteStr(v.as_bytes().to_vec()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ByteStr(v.into_bytes()))
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(ByteStr(v.to_vec()))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(ByteStr(v))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut decoded: Option<ByteStr> = None;
                while let Some(key) = map.next_key::<HexField>()? {
                    match key {
                        HexField::Hex => {
                            if decoded.is_some() {
                                return Err(de::Error::duplicate_field("hex"));
                            }
                            let HexValue(bs) = map.next_value::<HexValue>()?;
                            decoded = Some(bs);
                        }
                        HexField::Unknown(other) => {
                            return Err(de::Error::unknown_field(&other, &["hex"]));
                        }
                    }
                }
                decoded.ok_or_else(|| de::Error::missing_field("hex"))
            }
        }

        deserializer.deserialize_any(ByteStrVisitor)
    }
}
