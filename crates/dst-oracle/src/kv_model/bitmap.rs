// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Bitmap and Bitfield command family model (`SETBIT`, `GETBIT`, `BITCOUNT`, `BITPOS`,
//! `BITOP`, `BITFIELD`, `BITFIELD_RO`), matching Valkey 9.2 `src/bitops.c`.

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{parse_valkey_i64, DbId, KvEntry, KvState, KvValue, ModelError, ReplyMatch};
use dst_schema::{ByteStr, RespValue};

/// Default Valkey `proto-max-bulk-len` (512 MiB) used by `getBitOffsetFromArgument`.
const MAX_PROTO_BULK_LEN: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BitOpKind {
    And,
    Or,
    Xor,
    Not,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BitfieldOverflow {
    Wrap,
    Sat,
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BitfieldOpcode {
    Get,
    Set,
    IncrBy,
}

#[derive(Clone, Copy, Debug)]
struct BitfieldOp {
    offset: u64,
    i64_arg: i64,
    opcode: BitfieldOpcode,
    overflow: BitfieldOverflow,
    bits: u32,
    signed: bool,
}

#[derive(Clone, Debug)]
struct ParsedBitfield {
    ops: Vec<BitfieldOp>,
    readonly: bool,
    highest_write_offset: u64,
}

/// Parses a Valkey bit offset (`src/bitops.c:getBitOffsetFromArgument`).
fn parse_bit_offset(arg: &ByteStr, allow_hash: bool, bits: u32) -> Option<u64> {
    let raw = arg.as_bytes();
    let (digits, use_hash) = if allow_hash && bits > 0 && raw.first() == Some(&b'#') {
        (&raw[1..], true)
    } else {
        (raw, false)
    };
    let mut loffset = parse_valkey_i64(digits)?;
    if use_hash {
        loffset = loffset.checked_mul(bits as i64)?;
    }
    if loffset < 0 || ((loffset as u64) >> 3) >= MAX_PROTO_BULK_LEN {
        return None;
    }
    Some(loffset as u64)
}

/// Parses a Valkey bitfield type (`i1..i64` or `u1..u63`, case-sensitive per `src/bitops.c:609`).
fn parse_bitfield_type(arg: &ByteStr) -> Option<(bool, u32)> {
    let raw = arg.as_bytes();
    if raw.len() < 2 {
        return None;
    }
    let signed = match raw[0] {
        b'i' => true,
        b'u' => false,
        _ => return None,
    };
    let bits = parse_valkey_i64(&raw[1..])?;
    if bits < 1 || (signed && bits > 64) || (!signed && bits > 63) {
        return None;
    }
    Some((signed, bits as u32))
}

fn parse_bitfield_args(args: &[ByteStr], readonly_cmd: bool) -> Result<ParsedBitfield, ModelError> {
    if args.is_empty() {
        return Err(ModelError::InvalidArity(
            if readonly_cmd {
                "BITFIELD_RO"
            } else {
                "BITFIELD"
            }
            .into(),
        ));
    }
    let mut ops = Vec::new();
    let mut overflow = BitfieldOverflow::Wrap;
    let mut readonly = true;
    let mut highest_write_offset = 0u64;

    let mut j = 1usize;
    while j < args.len() {
        let rem = args.len() - j - 1;
        let Some(subcmd) = args[j].as_str() else {
            return Err(ModelError::InvalidArgument(
                "BITFIELD non-UTF-8 subcommand".into(),
            ));
        };
        let opcode = if subcmd.eq_ignore_ascii_case("GET") && rem >= 2 {
            BitfieldOpcode::Get
        } else if subcmd.eq_ignore_ascii_case("SET") && rem >= 3 {
            BitfieldOpcode::Set
        } else if subcmd.eq_ignore_ascii_case("INCRBY") && rem >= 3 {
            BitfieldOpcode::IncrBy
        } else if subcmd.eq_ignore_ascii_case("OVERFLOW") && rem >= 1 {
            let Some(ow) = args[j + 1].as_str() else {
                return Err(ModelError::InvalidArgument(
                    "Invalid OVERFLOW type specified".into(),
                ));
            };
            overflow = if ow.eq_ignore_ascii_case("WRAP") {
                BitfieldOverflow::Wrap
            } else if ow.eq_ignore_ascii_case("SAT") {
                BitfieldOverflow::Sat
            } else if ow.eq_ignore_ascii_case("FAIL") {
                BitfieldOverflow::Fail
            } else {
                return Err(ModelError::InvalidArgument(
                    "Invalid OVERFLOW type specified".into(),
                ));
            };
            j += 2;
            continue;
        } else {
            return Err(ModelError::InvalidArgument("BITFIELD syntax error".into()));
        };

        let (signed, bits) = parse_bitfield_type(&args[j + 1])
            .ok_or_else(|| ModelError::InvalidArgument("Invalid bitfield type".into()))?;
        let offset = parse_bit_offset(&args[j + 2], true, bits)
            .ok_or_else(|| ModelError::InvalidArgument("Invalid bitfield offset".into()))?;

        let mut i64_arg = 0i64;
        if opcode != BitfieldOpcode::Get {
            readonly = false;
            let end_bit = offset
                .checked_add((bits - 1) as u64)
                .ok_or_else(|| ModelError::InvalidArgument("bitfield offset overflow".into()))?;
            if highest_write_offset < end_bit {
                highest_write_offset = end_bit;
            }
            i64_arg = parse_valkey_i64(args[j + 3].as_bytes()).ok_or_else(|| {
                ModelError::InvalidArgument("Invalid bitfield integer arg".into())
            })?;
            j += 4;
        } else {
            j += 3;
        }

        ops.push(BitfieldOp {
            offset,
            i64_arg,
            opcode,
            overflow,
            bits,
            signed,
        });
    }

    if readonly_cmd && !readonly {
        return Err(ModelError::InvalidArgument(
            "BITFIELD_RO only supports the GET subcommand".into(),
        ));
    }

    Ok(ParsedBitfield {
        ops,
        readonly,
        highest_write_offset,
    })
}

/// Returns `true` iff a `BITFIELD` command parses cleanly and contains only `GET`/`OVERFLOW`
/// subcommands (no `SET`/`INCRBY`).
pub fn bitfield_is_pure_read(args: &[ByteStr]) -> bool {
    parse_bitfield_args(args, false).is_ok_and(|p| p.readonly)
}

fn get_unsigned_bitfield(buf: &[u8], mut offset: u64, bits: u32) -> u64 {
    let mut value = 0u64;
    for _ in 0..bits {
        let byte_idx = (offset >> 3) as usize;
        let bit_shift = 7 - (offset & 0x7);
        let byte_val = buf.get(byte_idx).copied().unwrap_or(0);
        let bit_val = ((byte_val >> bit_shift) & 1) as u64;
        value = (value << 1) | bit_val;
        offset += 1;
    }
    value
}

fn get_signed_bitfield(buf: &[u8], offset: u64, bits: u32) -> i64 {
    let mut u = get_unsigned_bitfield(buf, offset, bits);
    if bits < 64 && (u & (1u64 << (bits - 1))) != 0 {
        u |= (!0u64) << bits;
    }
    u as i64
}

fn set_unsigned_bitfield(buf: &mut [u8], mut offset: u64, bits: u32, value: u64) {
    for j in 0..bits {
        let bit_val = u8::from((value & (1u64 << (bits - 1 - j))) != 0);
        let byte_idx = (offset >> 3) as usize;
        let bit_shift = 7 - (offset & 0x7);
        let mut byte_val = buf[byte_idx];
        byte_val &= !(1u8 << bit_shift);
        byte_val |= bit_val << bit_shift;
        buf[byte_idx] = byte_val;
        offset += 1;
    }
}

fn set_signed_bitfield(buf: &mut [u8], offset: u64, bits: u32, value: i64) {
    set_unsigned_bitfield(buf, offset, bits, value as u64);
}

/// Exact port of `checkUnsignedBitfieldOverflow` (`src/bitops.c:454`).
/// Returns `(overflow_dir, limit_val)` where `overflow_dir` is `0` (none), `1` (overflow),
/// or `-1` (underflow).
fn check_unsigned_overflow(
    value: u64,
    incr: i64,
    bits: u32,
    owtype: BitfieldOverflow,
) -> (i32, u64) {
    let max: u64 = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let maxincr = max.wrapping_sub(value) as i64;
    let minincr = (0u64.wrapping_sub(value)) as i64;

    let wrap = || -> u64 {
        let mask = if bits == 64 { 0u64 } else { (!0u64) << bits };
        value.wrapping_add(incr as u64) & !mask
    };

    if value > max || (incr > 0 && incr > maxincr) {
        let limit = match owtype {
            BitfieldOverflow::Wrap => wrap(),
            BitfieldOverflow::Sat => max,
            BitfieldOverflow::Fail => 0,
        };
        (1, limit)
    } else if incr < 0 && incr < minincr {
        let limit = match owtype {
            BitfieldOverflow::Wrap => wrap(),
            BitfieldOverflow::Sat => 0,
            BitfieldOverflow::Fail => 0,
        };
        (-1, limit)
    } else {
        (0, 0)
    }
}

/// Exact port of `checkSignedBitfieldOverflow` (`src/bitops.c:490`).
fn check_signed_overflow(value: i64, incr: i64, bits: u32, owtype: BitfieldOverflow) -> (i32, i64) {
    let max: i64 = if bits == 64 {
        i64::MAX
    } else {
        (1i64 << (bits - 1)) - 1
    };
    let min: i64 = -max - 1;
    let maxincr = (max as u64).wrapping_sub(value as u64) as i64;
    let minincr = (min as u64).wrapping_sub(value as u64) as i64;

    let wrap = || -> i64 {
        let msb = 1u64 << (bits - 1);
        let mut c = (value as u64).wrapping_add(incr as u64);
        if bits < 64 {
            let mask = (!0u64) << bits;
            if (c & msb) != 0 {
                c |= mask;
            } else {
                c &= !mask;
            }
        }
        c as i64
    };

    if value > max || (bits != 64 && incr > maxincr) || (value >= 0 && incr > 0 && incr > maxincr) {
        let limit = match owtype {
            BitfieldOverflow::Wrap => wrap(),
            BitfieldOverflow::Sat => max,
            BitfieldOverflow::Fail => 0,
        };
        (1, limit)
    } else if value < min
        || (bits != 64 && incr < minincr)
        || (value < 0 && incr < 0 && incr < minincr)
    {
        let limit = match owtype {
            BitfieldOverflow::Wrap => wrap(),
            BitfieldOverflow::Sat => min,
            BitfieldOverflow::Fail => 0,
        };
        (-1, limit)
    } else {
        (0, 0)
    }
}

/// Simulates `bitfieldGeneric` on an optional existing byte slice.
/// Returns `(result_elements, changes_count, final_bytes)`.
fn simulate_bitfield(
    initial: Option<&[u8]>,
    parsed: &ParsedBitfield,
) -> (Vec<RespValue>, usize, Vec<u8>) {
    let mut dirty = false;
    let mut buf = if parsed.readonly {
        initial.map(|s| s.to_vec()).unwrap_or_default()
    } else {
        let need_len = ((parsed.highest_write_offset >> 3) + 1) as usize;
        match initial {
            None => {
                dirty = true;
                vec![0u8; need_len]
            }
            Some(s) => {
                let mut v = s.to_vec();
                if v.len() < need_len {
                    v.resize(need_len, 0);
                    dirty = true;
                }
                v
            }
        }
    };

    let mut out = Vec::with_capacity(parsed.ops.len());
    let mut changes = 0usize;

    for op in &parsed.ops {
        match op.opcode {
            BitfieldOpcode::Get => {
                let val = if op.signed {
                    get_signed_bitfield(&buf, op.offset, op.bits)
                } else {
                    get_unsigned_bitfield(&buf, op.offset, op.bits) as i64
                };
                out.push(RespValue::Int { val });
            }
            BitfieldOpcode::Set | BitfieldOpcode::IncrBy => {
                if op.signed {
                    let oldval = get_signed_bitfield(&buf, op.offset, op.bits);
                    let (overflow, newval, retval) = if op.opcode == BitfieldOpcode::IncrBy {
                        let (ov, wrapped) =
                            check_signed_overflow(oldval, op.i64_arg, op.bits, op.overflow);
                        let nv = if ov != 0 {
                            wrapped
                        } else {
                            oldval.wrapping_add(op.i64_arg)
                        };
                        (ov != 0, nv, nv)
                    } else {
                        let (ov, wrapped) =
                            check_signed_overflow(op.i64_arg, 0, op.bits, op.overflow);
                        let nv = if ov != 0 { wrapped } else { op.i64_arg };
                        (ov != 0, nv, oldval)
                    };
                    if !(overflow && op.overflow == BitfieldOverflow::Fail) {
                        out.push(RespValue::Int { val: retval });
                        set_signed_bitfield(&mut buf, op.offset, op.bits, newval);
                        if dirty || oldval != newval {
                            changes += 1;
                        }
                    } else {
                        out.push(RespValue::Nil);
                    }
                } else {
                    let oldval = get_unsigned_bitfield(&buf, op.offset, op.bits);
                    let (overflow, newval, retval) = if op.opcode == BitfieldOpcode::IncrBy {
                        let (ov, wrapped) =
                            check_unsigned_overflow(oldval, op.i64_arg, op.bits, op.overflow);
                        let nv = if ov != 0 {
                            wrapped
                        } else {
                            oldval.wrapping_add(op.i64_arg as u64)
                        };
                        (ov != 0, nv, nv)
                    } else {
                        let raw = op.i64_arg as u64;
                        let (ov, wrapped) = check_unsigned_overflow(raw, 0, op.bits, op.overflow);
                        let nv = if ov != 0 { wrapped } else { raw };
                        (ov != 0, nv, oldval)
                    };
                    if !(overflow && op.overflow == BitfieldOverflow::Fail) {
                        out.push(RespValue::Int { val: retval as i64 });
                        set_unsigned_bitfield(&mut buf, op.offset, op.bits, newval);
                        if dirty || oldval != newval {
                            changes += 1;
                        }
                    } else {
                        out.push(RespValue::Nil);
                    }
                }
            }
        }
    }

    (out, changes, buf)
}

fn parse_bitop_kind(arg: &ByteStr) -> Option<BitOpKind> {
    let s = arg.as_str()?;
    if s.eq_ignore_ascii_case("AND") {
        Some(BitOpKind::And)
    } else if s.eq_ignore_ascii_case("OR") {
        Some(BitOpKind::Or)
    } else if s.eq_ignore_ascii_case("XOR") {
        Some(BitOpKind::Xor)
    } else if s.eq_ignore_ascii_case("NOT") {
        Some(BitOpKind::Not)
    } else {
        None
    }
}

fn compute_bitop(op: BitOpKind, srcs: &[&[u8]]) -> Vec<u8> {
    let maxlen = srcs.iter().map(|s| s.len()).max().unwrap_or(0);
    if maxlen == 0 {
        return Vec::new();
    }
    let mut res = vec![0u8; maxlen];
    for (j, slot) in res.iter_mut().enumerate() {
        let mut out = srcs[0].get(j).copied().unwrap_or(0);
        if op == BitOpKind::Not {
            out = !out;
        }
        for s in &srcs[1..] {
            let b = s.get(j).copied().unwrap_or(0);
            match op {
                BitOpKind::And => {
                    out &= b;
                    if out == 0 {
                        break;
                    }
                }
                BitOpKind::Or => {
                    out |= b;
                    if out == 0xff {
                        break;
                    }
                }
                BitOpKind::Xor => out ^= b,
                BitOpKind::Not => {}
            }
        }
        *slot = out;
    }
    res
}

fn eval_bitcount(bytes: Option<&[u8]>, args: &[ByteStr]) -> Result<i64, ModelError> {
    if args.is_empty() || args.len() > 4 {
        return Err(ModelError::InvalidArity("BITCOUNT".into()));
    }
    let mut start: i64 = 0;
    let mut end_arg: Option<i64> = None;
    let mut isbit = false;

    if args.len() >= 2 {
        start = parse_valkey_i64(args[1].as_bytes())
            .ok_or_else(|| ModelError::InvalidArgument("BITCOUNT invalid start".into()))?;
        if args.len() == 4 {
            let Some(unit) = args[3].as_str() else {
                return Err(ModelError::InvalidArgument("BITCOUNT invalid unit".into()));
            };
            if unit.eq_ignore_ascii_case("BIT") {
                isbit = true;
            } else if unit.eq_ignore_ascii_case("BYTE") {
                isbit = false;
            } else {
                return Err(ModelError::InvalidArgument("BITCOUNT invalid unit".into()));
            }
        }
        if args.len() >= 3 {
            end_arg = Some(
                parse_valkey_i64(args[2].as_bytes())
                    .ok_or_else(|| ModelError::InvalidArgument("BITCOUNT invalid end".into()))?,
            );
        }
    }

    let Some(s) = bytes else {
        return Ok(0);
    };
    let mut totlen = s.len() as i64;
    let mut end = end_arg.unwrap_or(totlen - 1);

    if args.len() >= 2 {
        if start < 0 && end < 0 && start > end {
            return Ok(0);
        }
        if isbit {
            totlen <<= 3;
        }
        if start < 0 {
            start += totlen;
        }
        if end < 0 {
            end += totlen;
        }
        if start < 0 {
            start = 0;
        }
        if end < 0 {
            end = 0;
        }
        if end >= totlen {
            end = totlen - 1;
        }
    }

    if start > end || totlen == 0 {
        return Ok(0);
    }

    let mut count = 0i64;
    if !isbit {
        for &b in &s[start as usize..=end as usize] {
            count += b.count_ones() as i64;
        }
    } else {
        let first_byte = (start >> 3) as usize;
        let last_byte = (end >> 3) as usize;
        let first_neg_mask = !((1u16 << (8 - (start & 7))) - 1) as u8;
        let last_neg_mask = ((1u16 << (7 - (end & 7))) - 1) as u8;
        for &b in &s[first_byte..=last_byte] {
            count += b.count_ones() as i64;
        }
        if first_neg_mask != 0 {
            count -= (s[first_byte] & first_neg_mask).count_ones() as i64;
        }
        if last_neg_mask != 0 {
            count -= (s[last_byte] & last_neg_mask).count_ones() as i64;
        }
    }
    Ok(count)
}

/// Exact port of `bitposCommand` (`src/bitops.c:1041`).
fn eval_bitpos(bytes: Option<&[u8]>, args: &[ByteStr]) -> Result<i64, ModelError> {
    if args.len() < 2 || args.len() > 5 {
        return Err(ModelError::InvalidArity("BITPOS".into()));
    }
    let bit = parse_valkey_i64(args[1].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("BITPOS invalid bit".into()))?;
    if bit != 0 && bit != 1 {
        return Err(ModelError::InvalidArgument(
            "The bit argument must be 1 or 0.".into(),
        ));
    }

    let mut start: i64 = 0;
    let mut end_arg: Option<i64> = None;
    let mut isbit = false;
    let mut end_given = false;

    if args.len() >= 3 {
        start = parse_valkey_i64(args[2].as_bytes())
            .ok_or_else(|| ModelError::InvalidArgument("BITPOS invalid start".into()))?;
        if args.len() == 5 {
            let Some(unit) = args[4].as_str() else {
                return Err(ModelError::InvalidArgument("BITPOS invalid unit".into()));
            };
            if unit.eq_ignore_ascii_case("BIT") {
                isbit = true;
            } else if unit.eq_ignore_ascii_case("BYTE") {
                isbit = false;
            } else {
                return Err(ModelError::InvalidArgument("BITPOS invalid unit".into()));
            }
        }
        if args.len() >= 4 {
            end_arg = Some(
                parse_valkey_i64(args[3].as_bytes())
                    .ok_or_else(|| ModelError::InvalidArgument("BITPOS invalid end".into()))?,
            );
            end_given = true;
        }
    }

    // Absent/expired key: infinite array of 0 bits (src/bitops.c:1120).
    let Some(s) = bytes else {
        return Ok(if bit == 1 { -1 } else { 0 });
    };

    let mut totlen = s.len() as i64;
    let mut end = end_arg.unwrap_or(totlen - 1);

    if args.len() >= 3 {
        if isbit {
            totlen <<= 3;
        }
        if start < 0 {
            start += totlen;
        }
        if end < 0 {
            end += totlen;
        }
        if start < 0 {
            start = 0;
        }
        if end < 0 {
            end = 0;
        }
        if end >= totlen {
            end = totlen - 1;
        }
    }

    if start > end || totlen == 0 {
        return Ok(-1);
    }

    let (bit_start, bit_end) = if isbit {
        (start as u64, end as u64)
    } else {
        ((start as u64) * 8, (end as u64) * 8 + 7)
    };

    let target = bit as u8;
    for pos in bit_start..=bit_end {
        let b = s[(pos >> 3) as usize];
        let shift = 7 - (pos & 7);
        if ((b >> shift) & 1) == target {
            return Ok(pos as i64);
        }
    }

    // No matching bit inside the range.
    if bit == 1 || end_given {
        Ok(-1)
    } else {
        // Unbounded `BITPOS k 0 [start]`: assumes right zero-padding right after the last byte.
        Ok((end + 1) * 8)
    }
}

/// Applies a propagated bitmap/bitfield command (`SETBIT`, `BITOP`, `BITFIELD`) onto `state`.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "SETBIT" => {
            if args.len() != 3 {
                return Err(ModelError::InvalidArity("SETBIT".into()));
            }
            let key = args[0].as_bytes();
            let offset = parse_bit_offset(&args[1], false, 0)
                .ok_or_else(|| ModelError::InvalidArgument("SETBIT invalid offset".into()))?;
            let bit = parse_valkey_i64(args[2].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("SETBIT invalid bit".into()))?;
            if bit != 0 && bit != 1 {
                return Err(ModelError::InvalidArgument(
                    "SETBIT bit out of range".into(),
                ));
            }
            let byte_idx = (offset >> 3) as usize;
            let bit_shift = 7 - (offset & 7);
            match state.db_mut(db).and_then(|t| t.get_mut(key)) {
                Some(KvEntry {
                    value: KvValue::String(s),
                    ..
                }) => {
                    if s.len() <= byte_idx {
                        s.resize(byte_idx + 1, 0);
                    }
                    if bit == 1 {
                        s[byte_idx] |= 1u8 << bit_shift;
                    } else {
                        s[byte_idx] &= !(1u8 << bit_shift);
                    }
                }
                Some(_) => return Err(ModelError::WrongType),
                None => {
                    let mut buf = vec![0u8; byte_idx + 1];
                    if bit == 1 {
                        buf[byte_idx] |= 1u8 << bit_shift;
                    }
                    state.set_value(db, key.to_vec(), KvValue::String(buf), None);
                }
            }
            Ok(vec![key.to_vec()])
        }
        "BITOP" => {
            if args.len() < 3 {
                return Err(ModelError::InvalidArity("BITOP".into()));
            }
            let op = parse_bitop_kind(&args[0])
                .ok_or_else(|| ModelError::InvalidArgument("BITOP invalid operation".into()))?;
            if op == BitOpKind::Not && args.len() != 3 {
                return Err(ModelError::InvalidArgument(
                    "BITOP NOT must be called with a single source key".into(),
                ));
            }
            let dst = args[1].as_bytes();
            let mut src_slices: Vec<&[u8]> = Vec::with_capacity(args.len() - 2);
            for src_arg in &args[2..] {
                match state.get(db, src_arg.as_bytes()) {
                    None => src_slices.push(&[]),
                    Some(KvEntry {
                        value: KvValue::String(s),
                        ..
                    }) => src_slices.push(s.as_slice()),
                    Some(_) => return Err(ModelError::WrongType),
                }
            }
            let result = compute_bitop(op, &src_slices);
            if result.is_empty() {
                state.remove_entry(db, dst);
            } else {
                state.set_value(db, dst.to_vec(), KvValue::String(result), None);
            }
            let mut touched = vec![dst.to_vec()];
            touched.extend(args[2..].iter().map(|a| a.as_bytes().to_vec()));
            Ok(touched)
        }
        "BITFIELD" => {
            let parsed = parse_bitfield_args(args, false)?;
            let key = args[0].as_bytes();
            if parsed.readonly {
                if let Some(e) = state.get(db, key) {
                    if !matches!(e.value, KvValue::String(_)) {
                        return Err(ModelError::WrongType);
                    }
                }
                return Ok(vec![key.to_vec()]);
            }
            let (initial, exp) = match state.get(db, key) {
                None => (None, None),
                Some(KvEntry {
                    value: KvValue::String(s),
                    expire_at_ms,
                    ..
                }) => (Some(s.as_slice()), *expire_at_ms),
                Some(_) => return Err(ModelError::WrongType),
            };
            let (_, changes, final_buf) = simulate_bitfield(initial, &parsed);
            if changes > 0
                || initial.is_none()
                || initial.is_some_and(|s| s.len() < final_buf.len())
            {
                state.set_value(db, key.to_vec(), KvValue::String(final_buf), exp);
            }
            Ok(vec![key.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.to_owned())),
    }
}

/// Validates read-only bitmap/bitfield replies (`GETBIT`, `BITCOUNT`, `BITPOS`, `BITFIELD_RO`,
/// and read-only `BITFIELD`).
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper} missing key"));
    };
    let entry = state.get(db, key);
    let alive = is_plausibly_alive(entry, wall_range_ms);
    let absent = is_plausibly_expired(entry, wall_range_ms);

    let alive_bytes: Option<&[u8]> = if alive {
        match &entry.unwrap().value {
            KvValue::String(s) => Some(s.as_slice()),
            _ => None,
        }
    } else {
        None
    };

    match cmd_upper {
        "GETBIT" => {
            if args.len() != 2 {
                return ReplyMatch::Mismatch("GETBIT invalid arity".into());
            }
            let Some(offset) = parse_bit_offset(&args[1], false, 0) else {
                return ReplyMatch::Mismatch("GETBIT invalid offset".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("GETBIT: expected Int, got {reply:?}"));
            };
            let byte_idx = (offset >> 3) as usize;
            let bit_shift = 7 - (offset & 7);
            let ok_alive = alive_bytes.is_some_and(|s| {
                let expected = s
                    .get(byte_idx)
                    .map(|&b| i64::from((b >> bit_shift) & 1))
                    .unwrap_or(0);
                got == expected
            });
            let ok_absent = absent && got == 0;
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("GETBIT: got {got}, does not match state"))
            }
        }
        "BITCOUNT" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("BITCOUNT: expected Int, got {reply:?}"));
            };
            let ok_alive =
                alive_bytes.is_some_and(|s| eval_bitcount(Some(s), args).ok() == Some(got));
            let ok_absent = absent && eval_bitcount(None, args).ok() == Some(got);
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("BITCOUNT: got {got}, does not match state"))
            }
        }
        "BITPOS" => {
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("BITPOS: expected Int, got {reply:?}"));
            };
            let ok_alive =
                alive_bytes.is_some_and(|s| eval_bitpos(Some(s), args).ok() == Some(got));
            let ok_absent = absent && eval_bitpos(None, args).ok() == Some(got);
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("BITPOS: got {got}, does not match state"))
            }
        }
        "BITFIELD_RO" | "BITFIELD" => {
            let Ok(parsed) = parse_bitfield_args(args, cmd_upper == "BITFIELD_RO") else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: failed to parse args"));
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Array, got {reply:?}"));
            };
            let ok_alive = alive_bytes.is_some_and(|s| {
                let (exp, _, _) = simulate_bitfield(Some(s), &parsed);
                &exp == elements
            });
            let ok_absent = absent && {
                let (exp, _, _) = simulate_bitfield(None, &parsed);
                &exp == elements
            };
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "{cmd_upper}: reply {elements:?} does not match state"
                ))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported bitmap read {cmd_upper}")),
    }
}

/// Validates mutated bitmap/bitfield write replies (`SETBIT`, `BITOP`, `BITFIELD`).
pub fn check_write_reply(
    prev_state: &KvState,
    _next_state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    match cmd_upper {
        "SETBIT" => {
            if args.len() != 3 {
                return ReplyMatch::Mismatch("SETBIT invalid arity".into());
            }
            let Some(offset) = parse_bit_offset(&args[1], false, 0) else {
                return ReplyMatch::Mismatch("SETBIT invalid offset".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("SETBIT: expected Int, got {reply:?}"));
            };
            let key = args[0].as_bytes();
            let entry = prev_state.get(db, key);
            let byte_idx = (offset >> 3) as usize;
            let bit_shift = 7 - (offset & 7);
            let ok_alive = is_plausibly_alive(entry, wall_range_ms)
                && matches!(&entry.unwrap().value, KvValue::String(s) if s.get(byte_idx).map(|&b| i64::from((b >> bit_shift) & 1)).unwrap_or(0) == got);
            let ok_absent = is_plausibly_expired(entry, wall_range_ms) && got == 0;
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("SETBIT: got {got}, does not match pre-state bit"))
            }
        }
        "BITOP" => {
            if args.len() < 3 {
                return ReplyMatch::Mismatch("BITOP invalid arity".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("BITOP: expected Int, got {reply:?}"));
            };
            let mut min_maxlen = 0usize;
            let mut max_maxlen = 0usize;
            for src in &args[2..] {
                let entry = prev_state.get(db, src.as_bytes());
                let alive = is_plausibly_alive(entry, wall_range_ms);
                let expired = is_plausibly_expired(entry, wall_range_ms);
                if alive {
                    if let KvValue::String(s) = &entry.unwrap().value {
                        max_maxlen = max_maxlen.max(s.len());
                        if !expired {
                            min_maxlen = min_maxlen.max(s.len());
                        }
                    }
                }
            }
            if got >= min_maxlen as i64 && got <= max_maxlen as i64 {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "BITOP: got {got}, expected in [{min_maxlen}, {max_maxlen}]"
                ))
            }
        }
        "BITFIELD" => {
            let Ok(parsed) = parse_bitfield_args(args, false) else {
                return ReplyMatch::Mismatch("BITFIELD: failed to parse args".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("BITFIELD: expected Array, got {reply:?}"));
            };
            let key = args[0].as_bytes();
            let entry = prev_state.get(db, key);
            let ok_alive = is_plausibly_alive(entry, wall_range_ms)
                && matches!(&entry.unwrap().value, KvValue::String(s) if simulate_bitfield(Some(s), &parsed).0 == *elements);
            let ok_absent = is_plausibly_expired(entry, wall_range_ms)
                && simulate_bitfield(None, &parsed).0 == *elements;
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "BITFIELD: reply {elements:?} does not match pre-state"
                ))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported bitmap write {cmd_upper}")),
    }
}

/// Validates non-mutating (unpropagated) write replies for `SETBIT`, `BITOP`, and `BITFIELD`.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "SETBIT" => {
            if args.len() != 3 {
                return false;
            }
            let Some(offset) = parse_bit_offset(&args[1], false, 0) else {
                return false;
            };
            let Some(bit) = parse_valkey_i64(args[2].as_bytes()) else {
                return false;
            };
            if bit != 0 && bit != 1 {
                return false;
            }
            let Some(got) = reply.as_int() else {
                return false;
            };
            if got != bit {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            let byte_idx = (offset >> 3) as usize;
            let bit_shift = 7 - (offset & 7);
            matches!(
                &entry.unwrap().value,
                KvValue::String(s) if s.len() > byte_idx && i64::from((s[byte_idx] >> bit_shift) & 1) == bit
            )
        }
        "BITOP" => {
            if args.len() < 3 || reply.as_int() != Some(0) {
                return false;
            }
            let Some(op) = parse_bitop_kind(&args[0]) else {
                return false;
            };
            if op == BitOpKind::Not && args.len() != 3 {
                return false;
            }
            // No-op when every source is plausibly empty/absent AND destination is plausibly absent.
            let dst_absent = is_plausibly_expired(state.get(db, args[1].as_bytes()), wall_range_ms);
            if !dst_absent {
                return false;
            }
            args[2..].iter().all(|src| {
                let e = state.get(db, src.as_bytes());
                is_plausibly_expired(e, wall_range_ms)
                    || matches!(e.map(|x| &x.value), Some(KvValue::String(s)) if s.is_empty())
            })
        }
        "BITFIELD" => {
            let Ok(parsed) = parse_bitfield_args(args, false) else {
                return false;
            };
            let RespValue::Array { elements } = reply else {
                return false;
            };
            let entry = state.get(db, args[0].as_bytes());
            let ok_alive = is_plausibly_alive(entry, wall_range_ms)
                && matches!(&entry.unwrap().value, KvValue::String(s) if {
                    let (exp, changes, _) = simulate_bitfield(Some(s), &parsed);
                    changes == 0 && exp == *elements
                });
            let ok_absent = is_plausibly_expired(entry, wall_range_ms) && {
                let (exp, changes, _) = simulate_bitfield(None, &parsed);
                changes == 0 && exp == *elements
            };
            ok_alive || ok_absent
        }
        _ => false,
    }
}

/// Returns `true` if `BITFIELD` could legitimately execute with zero propagated changes on
/// `state` (used by `NoLostVisibility` when a `BITFIELD` client op has `outcome == Unknown`).
pub fn bitfield_is_plausible_unknown_noop(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let Ok(parsed) = parse_bitfield_args(args, false) else {
        return true;
    };
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return true;
    };
    let entry = state.get(db, key);
    let ok_alive = is_plausibly_alive(entry, wall_range_ms)
        && matches!(&entry.unwrap().value, KvValue::String(s) if simulate_bitfield(Some(s), &parsed).1 == 0);
    let ok_absent =
        is_plausibly_expired(entry, wall_range_ms) && simulate_bitfield(None, &parsed).1 == 0;
    ok_alive || ok_absent
}

/// Returns `true` if `-ERR` is a valid semantic error for a bitmap/bitfield command.
pub fn is_valid_err(
    _state: &KvState,
    _db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    _wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "SETBIT" => {
            args.len() != 3
                || parse_bit_offset(&args[1], false, 0).is_none()
                || !matches!(parse_valkey_i64(args[2].as_bytes()), Some(0 | 1))
        }
        "GETBIT" => args.len() != 2 || parse_bit_offset(&args[1], false, 0).is_none(),
        "BITCOUNT" => eval_bitcount(None, args).is_err(),
        "BITPOS" => eval_bitpos(None, args).is_err(),
        "BITOP" => {
            if args.len() < 3 {
                return true;
            }
            match parse_bitop_kind(&args[0]) {
                None => true,
                Some(BitOpKind::Not) => args.len() != 3,
                Some(_) => false,
            }
        }
        "BITFIELD" => parse_bitfield_args(args, false).is_err(),
        "BITFIELD_RO" => parse_bitfield_args(args, true).is_err(),
        _ => false,
    }
}
