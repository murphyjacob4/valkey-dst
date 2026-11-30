// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic simulation client core, RESP2/RESP3 codec, Valkey CRC16 slot
//! helpers, lossless `MONITOR` parser, reactive `SimDirector` state machine,
//! and per-worker `ArgExpr` evaluator for `valkey-dst`.

pub mod conn;
pub mod crc16;
pub mod director;
pub mod engine;
pub mod eval;
pub mod monitor;
pub mod resp;
pub mod tls;
pub mod tls_faults;
