// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Shared `v1` JSON input schemas, JSONL trace contracts, and structural validators
//! for `valkey-dst` (Valkey Deterministic Simulation Testing).

pub mod bytestr;
pub mod resp;
pub mod schedule;
pub mod traces;
pub mod validate;
pub mod workload;

/// Current schema version for `workload.json`, `fault_schedule.json`, and `node_trace.jsonl`.
pub const SCHEMA_VERSION_V1: u32 = 1;

/// Logical node identifier (`"n1"`, `"n2"`, ...).
pub type NodeId = String;

pub use bytestr::{ByteStr, HexDecodeError};
pub use resp::RespValue;
pub use schedule::*;
pub use traces::*;
pub use validate::{
    validate_pair, validate_schedule, validate_workload, SchemaValidationError, ValidationErrorKind,
};
pub use workload::*;
