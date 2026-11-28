// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use crate::bytestr::ByteStr;
use serde::{Deserialize, Serialize};

/// Lossless typed representation of all 14 RESP2/RESP3 `libvalkey` reply variants (`v1`).
///
/// Distinguishes a RESP `nil` reply (`Some(RespValue::Nil)`) from the absence of a
/// reply due to disconnect or timeout (`None`), preserves server array ordering, and
/// retains embedded per-element errors inside `MULTI`/`EXEC` array replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RespValue {
    Nil,
    Status {
        val: ByteStr,
    },
    Error {
        /// First whitespace-delimited token after `-` (e.g., `"ERR"`, `"WRONGTYPE"`, `"MOVED"`).
        code: String,
        val: ByteStr,
    },
    Int {
        val: i64,
    },
    Bulk {
        val: ByteStr,
    },
    Verb {
        /// 3-character verbatim format tag (e.g., `"txt"`, `"mkd"`).
        format: String,
        val: ByteStr,
    },
    Double {
        /// Exact wire representation (e.g., `"1.5"`, `"inf"`, `"-inf"`, `"nan"`).
        raw: String,
    },
    Bool {
        val: bool,
    },
    Bignum {
        raw: String,
    },
    Array {
        elements: Vec<RespValue>,
    },
    Set {
        elements: Vec<RespValue>,
    },
    Push {
        elements: Vec<RespValue>,
    },
    Map {
        entries: Vec<[RespValue; 2]>,
    },
    Attr {
        entries: Vec<[RespValue; 2]>,
    },
}

impl RespValue {
    pub fn is_nil(&self) -> bool {
        matches!(self, Self::Nil)
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int { val } => Some(*val),
            _ => None,
        }
    }

    pub fn as_bulk(&self) -> Option<&ByteStr> {
        match self {
            Self::Bulk { val } => Some(val),
            _ => None,
        }
    }

    pub fn as_status(&self) -> Option<&ByteStr> {
        match self {
            Self::Status { val } => Some(val),
            _ => None,
        }
    }

    pub fn as_error(&self) -> Option<(&str, &ByteStr)> {
        match self {
            Self::Error { code, val } => Some((code.as_str(), val)),
            _ => None,
        }
    }
}
