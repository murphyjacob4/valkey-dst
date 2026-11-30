// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! HyperLogLog command family model (`PFADD`, `PFCOUNT`, `PFMERGE`) backed by `KvValue::String`,
//! matching Valkey 9.2 `src/hyperloglog.c` (MurmurHash64A + 16,384 × 6-bit registers + Ertl
//! cardinality estimator + sparse/dense `HYLL` decoding).

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{resp_is_ok, DbId, KvEntry, KvState, KvValue, ModelError, ReplyMatch};
use dst_schema::{ByteStr, RespValue};

pub const HLL_P: usize = 14;
pub const HLL_Q: usize = 64 - HLL_P; // 50
pub const HLL_REGISTERS: usize = 1 << HLL_P; // 16384
const HLL_P_MASK: u64 = (HLL_REGISTERS as u64) - 1;
const HLL_BITS: usize = 6;
const HLL_REGISTER_MAX: u8 = (1 << HLL_BITS) - 1; // 63
pub const HLL_HDR_SIZE: usize = 16;
pub const HLL_DENSE_SIZE: usize = HLL_HDR_SIZE + (HLL_REGISTERS * HLL_BITS).div_ceil(8); // 12304
const HLL_DENSE: u8 = 0;
const HLL_MAX_ENCODING: u8 = 1;
const HLL_ALPHA_INF: f64 = 0.721_347_520_444_481_7;
const MURMUR_SEED: u64 = 0xadc8_3b19;

/// Endian-neutral `MurmurHash64A` matching `src/hyperloglog.c:439`.
pub fn murmur_hash_64a(key: &[u8], seed: u64) -> u64 {
    const M: u64 = 0xc6a4_a793_5bd1_e995;
    const R: u32 = 47;

    let mut h = seed ^ (key.len() as u64).wrapping_mul(M);
    let chunks = key.chunks_exact(8);
    let tail = chunks.remainder();

    for chunk in chunks {
        let mut k = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        h ^= k;
        h = h.wrapping_mul(M);
    }

    if !tail.is_empty() {
        if tail.len() >= 7 {
            h ^= (tail[6] as u64) << 48;
        }
        if tail.len() >= 6 {
            h ^= (tail[5] as u64) << 40;
        }
        if tail.len() >= 5 {
            h ^= (tail[4] as u64) << 32;
        }
        if tail.len() >= 4 {
            h ^= (tail[3] as u64) << 24;
        }
        if tail.len() >= 3 {
            h ^= (tail[2] as u64) << 16;
        }
        if tail.len() >= 2 {
            h ^= (tail[1] as u64) << 8;
        }
        h ^= tail[0] as u64;
        h = h.wrapping_mul(M);
    }

    h ^= h >> R;
    h = h.wrapping_mul(M);
    h ^= h >> R;
    h
}

/// Computes `(register_index, run_of_zeros_plus_1)` matching `hllPatLen` (`src/hyperloglog.c:493`).
pub fn hll_pat_len(ele: &[u8]) -> (usize, u8) {
    let mut hash = murmur_hash_64a(ele, MURMUR_SEED);
    let index = (hash & HLL_P_MASK) as usize;
    hash >>= HLL_P;
    hash |= 1u64 << HLL_Q;
    let count = 1 + (hash.trailing_zeros() as u8);
    (index, count)
}

/// Returns `true` iff `bytes` passes Valkey's `isHLLObjectOrReply` header check
/// (`src/hyperloglog.c:1637`).
pub fn is_valid_hll_header(bytes: &[u8]) -> bool {
    if bytes.len() < HLL_HDR_SIZE {
        return false;
    }
    if &bytes[0..4] != b"HYLL" {
        return false;
    }
    let enc = bytes[4];
    if enc > HLL_MAX_ENCODING {
        return false;
    }
    if enc == HLL_DENSE && bytes.len() != HLL_DENSE_SIZE {
        return false;
    }
    true
}

/// Decodes a Valkey sparse or dense `HYLL` byte string into its 16,384 6-bit registers.
/// Returns `None` if `bytes` is not a valid `HYLL` payload or has corrupted sparse opcodes.
pub fn decode_registers(bytes: &[u8]) -> Option<Box<[u8; HLL_REGISTERS]>> {
    if !is_valid_hll_header(bytes) {
        return None;
    }
    let mut regs = Box::new([0u8; HLL_REGISTERS]);
    let enc = bytes[4];
    let payload = &bytes[HLL_HDR_SIZE..];

    if enc == HLL_DENSE {
        for (regnum, slot) in regs.iter_mut().enumerate() {
            let byte = (regnum * HLL_BITS) / 8;
            let fb = (regnum * HLL_BITS) & 7;
            let fb8 = 8 - fb;
            let b0 = payload[byte] as u16;
            let b1 = payload.get(byte + 1).copied().unwrap_or(0) as u16;
            *slot = (((b0 >> fb) | (b1 << fb8)) as u8) & HLL_REGISTER_MAX;
        }
        return Some(regs);
    }

    // Sparse RLE decoding (`src/hyperloglog.c:639`).
    let mut p = 0usize;
    let mut idx = 0usize;
    while p < payload.len() {
        let b = payload[p];
        if (b & 0xc0) == 0 {
            // ZERO: 00xxxxxx -> (xxxxxx + 1) zero registers.
            let runlen = ((b & 0x3f) as usize) + 1;
            if idx + runlen > HLL_REGISTERS {
                return None;
            }
            idx += runlen;
            p += 1;
        } else if (b & 0xc0) == 0x40 {
            // XZERO: 01xxxxxx yyyyyyyy -> (((xxxxxx << 8) | yyyyyyyy) + 1) zero registers.
            if p + 1 >= payload.len() {
                return None;
            }
            let runlen = ((((b & 0x3f) as usize) << 8) | (payload[p + 1] as usize)) + 1;
            if idx + runlen > HLL_REGISTERS {
                return None;
            }
            idx += runlen;
            p += 2;
        } else {
            // VAL: 1vvvvvxx -> value (vvvvv + 1), runlen (xx + 1).
            let regval = ((b >> 2) & 0x1f) + 1;
            let runlen = ((b & 0x03) as usize) + 1;
            if idx + runlen > HLL_REGISTERS {
                return None;
            }
            for slot in &mut regs[idx..idx + runlen] {
                *slot = regval;
            }
            idx += runlen;
            p += 1;
        }
    }

    if idx != HLL_REGISTERS {
        return None;
    }
    Some(regs)
}

/// Encodes 16,384 6-bit registers into Valkey's canonical 12,304-byte dense `HYLL` representation
/// (with the cache-invalidation bit set on `card[7]`).
pub fn encode_dense(regs: &[u8; HLL_REGISTERS]) -> Vec<u8> {
    let mut out = vec![0u8; HLL_DENSE_SIZE];
    out[0..4].copy_from_slice(b"HYLL");
    out[4] = HLL_DENSE;
    // Mark cached cardinality invalid (`HLL_INVALIDATE_CACHE`).
    out[15] = 0x80;

    let dst = &mut out[HLL_HDR_SIZE..];
    for (regnum, &raw_val) in regs.iter().enumerate() {
        let val = (raw_val & HLL_REGISTER_MAX) as u16;
        let byte = (regnum * HLL_BITS) / 8;
        let fb = (regnum * HLL_BITS) & 7;
        let fb8 = 8 - fb;
        dst[byte] &= !((HLL_REGISTER_MAX as u16) << fb) as u8;
        dst[byte] |= (val << fb) as u8;
        if byte + 1 < dst.len() {
            dst[byte + 1] &= !((HLL_REGISTER_MAX as u16) >> fb8) as u8;
            dst[byte + 1] |= (val >> fb8) as u8;
        }
    }
    out
}

/// Returns `true` if `a` and `b` are equal byte-for-byte OR both are valid `HYLL` payloads
/// decoding to identical 16,384-register vectors (immune to sparse/dense and cached-card diffs).
pub fn hll_bytes_equivalent(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    if a.starts_with(b"HYLL") && b.starts_with(b"HYLL") {
        if let (Some(ra), Some(rb)) = (decode_registers(a), decode_registers(b)) {
            return ra == rb;
        }
    }
    false
}

/// If both `a` and `b` are valid `HYLL` payloads, returns the number of differing registers.
pub fn hll_register_diff_count(a: &[u8], b: &[u8]) -> Option<usize> {
    if !a.starts_with(b"HYLL") || !b.starts_with(b"HYLL") {
        return None;
    }
    let ra = decode_registers(a)?;
    let rb = decode_registers(b)?;
    Some(ra.iter().zip(rb.iter()).filter(|(x, y)| x != y).count())
}

/// Exact port of `hllSigma` (`src/hyperloglog.c:1041`).
fn hll_sigma(mut x: f64) -> f64 {
    if x == 1.0 {
        return f64::INFINITY;
    }
    let mut y = 1.0_f64;
    let mut z = x;
    loop {
        x *= x;
        let z_prime = z;
        z += x * y;
        y += y;
        if z_prime == z {
            break;
        }
    }
    z
}

/// Exact port of `hllTau` (`src/hyperloglog.c:1058`).
fn hll_tau(mut x: f64) -> f64 {
    if x == 0.0 || x == 1.0 {
        return 0.0;
    }
    let mut y = 1.0_f64;
    let mut z = 1.0 - x;
    loop {
        x = x.sqrt();
        let z_prime = z;
        y *= 0.5;
        let d = 1.0 - x;
        z -= d * d * y;
        if z_prime == z {
            break;
        }
    }
    z / 3.0
}

/// Exact port of `hllCount` (`src/hyperloglog.c:1083`).
pub fn hll_count(regs: &[u8; HLL_REGISTERS]) -> u64 {
    let mut reghisto = [0u32; 64];
    for &r in regs.iter() {
        reghisto[(r & HLL_REGISTER_MAX) as usize] += 1;
    }
    let m = HLL_REGISTERS as f64;
    let mut z = m * hll_tau((m - reghisto[HLL_Q + 1] as f64) / m);
    for j in (1..=HLL_Q).rev() {
        z += reghisto[j] as f64;
        z *= 0.5;
    }
    z += m * hll_sigma(reghisto[0] as f64 / m);
    let est = (HLL_ALPHA_INF * m * m / z).round();
    if est <= 0.0 || !est.is_finite() {
        0
    } else {
        est as u64
    }
}

fn merge_into(dst: &mut [u8; HLL_REGISTERS], src: &[u8; HLL_REGISTERS]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s > *d {
            *d = s;
        }
    }
}

/// Applies a propagated HyperLogLog command (`PFADD`, `PFMERGE`, or cache-updating `PFCOUNT`)
/// onto `state`.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "PFADD" => {
            if args.is_empty() {
                return Err(ModelError::InvalidArity("PFADD".into()));
            }
            let key = args[0].as_bytes();
            let (mut regs, exp) = match state.get(db, key) {
                None => (Box::new([0u8; HLL_REGISTERS]), None),
                Some(KvEntry {
                    value: KvValue::String(b),
                    expire_at_ms,
                    ..
                }) => {
                    let decoded = decode_registers(b).ok_or(ModelError::WrongType)?;
                    (decoded, *expire_at_ms)
                }
                Some(_) => return Err(ModelError::WrongType),
            };
            for ele in &args[1..] {
                let (idx, count) = hll_pat_len(ele.as_bytes());
                if count > regs[idx] {
                    regs[idx] = count;
                }
            }
            state.set_value(db, key.to_vec(), KvValue::String(encode_dense(&regs)), exp);
            Ok(vec![key.to_vec()])
        }
        "PFMERGE" => {
            if args.is_empty() {
                return Err(ModelError::InvalidArity("PFMERGE".into()));
            }
            let mut merged = Box::new([0u8; HLL_REGISTERS]);
            for k in args {
                match state.get(db, k.as_bytes()) {
                    None => {}
                    Some(KvEntry {
                        value: KvValue::String(b),
                        ..
                    }) => {
                        let decoded = decode_registers(b).ok_or(ModelError::WrongType)?;
                        merge_into(&mut merged, &decoded);
                    }
                    Some(_) => return Err(ModelError::WrongType),
                }
            }
            let dst = args[0].as_bytes();
            let exp = state.get(db, dst).and_then(|e| e.expire_at_ms);
            state.set_value(
                db,
                dst.to_vec(),
                KvValue::String(encode_dense(&merged)),
                exp,
            );
            Ok(args.iter().map(|a| a.as_bytes().to_vec()).collect())
        }
        "PFCOUNT" => {
            // Single-key `PFCOUNT` propagates when updating its 8-byte cached cardinality header
            // (`src/hyperloglog.c:1805`). Registers do not change; mark key touched.
            if args.is_empty() {
                return Err(ModelError::InvalidArity("PFCOUNT".into()));
            }
            Ok(vec![args[0].as_bytes().to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.to_owned())),
    }
}

/// Validates `PFCOUNT` replies (both pure-read and cache-updating single-key EU cases).
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    if cmd_upper != "PFCOUNT" {
        return ReplyMatch::Mismatch(format!("unsupported HLL read {cmd_upper}"));
    }
    if args.is_empty() {
        return ReplyMatch::Mismatch("PFCOUNT missing key".into());
    }
    let Some(got) = reply.as_int() else {
        return ReplyMatch::Mismatch(format!("PFCOUNT: expected Int, got {reply:?}"));
    };
    if got < 0 {
        return ReplyMatch::Mismatch(format!("PFCOUNT: negative count {got}"));
    }
    let got_u64 = got as u64;

    let mut base = Box::new([0u8; HLL_REGISTERS]);
    let mut ambig_regs: Vec<Box<[u8; HLL_REGISTERS]>> = Vec::new();

    for k in args {
        let entry = state.get(db, k.as_bytes());
        let alive = is_plausibly_alive(entry, wall_range_ms);
        let expired = is_plausibly_expired(entry, wall_range_ms);
        if !alive {
            continue;
        }
        let KvValue::String(b) = &entry.unwrap().value else {
            if expired {
                continue;
            }
            return ReplyMatch::Mismatch("PFCOUNT: target key is not a string".into());
        };
        let Some(regs) = decode_registers(b) else {
            if expired {
                continue;
            }
            return ReplyMatch::Mismatch("PFCOUNT: target key is not a valid HLL".into());
        };
        if !expired {
            merge_into(&mut base, &regs);
        } else {
            ambig_regs.push(regs);
        }
    }

    if ambig_regs.is_empty() {
        let exp = hll_count(&base);
        return if got_u64 == exp {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch(format!("PFCOUNT: got {got_u64}, expected {exp}"))
        };
    }

    if ambig_regs.len() <= 10 {
        let combos = 1usize << ambig_regs.len();
        for mask in 0..combos {
            let mut cur = base.clone();
            for (bit, r) in ambig_regs.iter().enumerate() {
                if (mask & (1usize << bit)) != 0 {
                    merge_into(&mut cur, r);
                }
            }
            if hll_count(&cur) == got_u64 {
                return ReplyMatch::Match;
            }
        }
        return ReplyMatch::Mismatch(format!(
            "PFCOUNT: got {got_u64}, does not match any expiry subset"
        ));
    }

    let min_c = hll_count(&base);
    let mut all = base;
    for r in &ambig_regs {
        merge_into(&mut all, r);
    }
    let max_c = hll_count(&all);
    if got_u64 >= min_c && got_u64 <= max_c {
        ReplyMatch::Match
    } else {
        ReplyMatch::Mismatch(format!(
            "PFCOUNT: got {got_u64}, expected in [{min_c}, {max_c}]"
        ))
    }
}

/// Validates mutated HyperLogLog write replies (`PFADD`, `PFMERGE`, and cache-updating `PFCOUNT`).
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
        "PFCOUNT" => check_read_reply(prev_state, db, cmd_upper, args, reply, wall_range_ms),
        "PFMERGE" => {
            if args.is_empty() {
                return ReplyMatch::Mismatch("PFMERGE missing dest key".into());
            }
            if resp_is_ok(reply) {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("PFMERGE: expected +OK, got {reply:?}"))
            }
        }
        "PFADD" => {
            if args.is_empty() {
                return ReplyMatch::Mismatch("PFADD missing key".into());
            }
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("PFADD: expected Int, got {reply:?}"));
            };
            if got != 0 && got != 1 {
                return ReplyMatch::Mismatch(format!("PFADD: expected 0 or 1, got {got}"));
            }
            let entry = prev_state.get(db, args[0].as_bytes());
            let ok_absent = is_plausibly_expired(entry, wall_range_ms) && got == 1;
            let ok_alive = is_plausibly_alive(entry, wall_range_ms)
                && matches!(&entry.unwrap().value, KvValue::String(b) if {
                    decode_registers(b).is_some_and(|mut regs| {
                        let mut changed = false;
                        for ele in &args[1..] {
                            let (idx, count) = hll_pat_len(ele.as_bytes());
                            if count > regs[idx] {
                                regs[idx] = count;
                                changed = true;
                            }
                        }
                        got == i64::from(changed)
                    })
                });
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("PFADD: got {got}, does not match pre-state"))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported HLL write {cmd_upper}")),
    }
}

/// Validates unpropagated replies for `PFADD` (0 registers updated on an existing HLL)
/// and `PFCOUNT` (cache already valid, absent key, or multi-key).
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "PFCOUNT" => check_read_reply(state, db, cmd_upper, args, reply, wall_range_ms).is_match(),
        "PFADD" => {
            if args.is_empty() || reply.as_int() != Some(0) {
                return false;
            }
            let entry = state.get(db, args[0].as_bytes());
            if !is_plausibly_alive(entry, wall_range_ms) {
                return false;
            }
            matches!(&entry.unwrap().value, KvValue::String(b) if {
                decode_registers(b).is_some_and(|regs| {
                    args[1..].iter().all(|ele| {
                        let (idx, count) = hll_pat_len(ele.as_bytes());
                        count <= regs[idx]
                    })
                })
            })
        }
        _ => false,
    }
}

/// Returns `true` if `-WRONGTYPE` is justified for `PFADD`/`PFCOUNT`/`PFMERGE`
/// (either a non-String key or a String key whose header fails `isHLLObjectOrReply`).
pub fn is_valid_wrongtype(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let keys: &[ByteStr] = match cmd_upper {
        "PFADD" => &args[..args.len().min(1)],
        "PFCOUNT" | "PFMERGE" => args,
        _ => return false,
    };
    keys.iter().any(|k| {
        let entry = state.get(db, k.as_bytes());
        if !is_plausibly_alive(entry, wall_range_ms) {
            return false;
        }
        match &entry.unwrap().value {
            KvValue::String(b) => !is_valid_hll_header(b),
            _ => true,
        }
    })
}

/// Returns `true` if `-INVALIDOBJ` is justified (valid `HYLL` header with corrupted sparse opcodes).
pub fn is_valid_invalidobj(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let keys: &[ByteStr] = match cmd_upper {
        "PFADD" => &args[..args.len().min(1)],
        "PFCOUNT" | "PFMERGE" => args,
        _ => return false,
    };
    keys.iter().any(|k| {
        let entry = state.get(db, k.as_bytes());
        if !is_plausibly_alive(entry, wall_range_ms) {
            return false;
        }
        matches!(
            &entry.unwrap().value,
            KvValue::String(b) if is_valid_hll_header(b) && decode_registers(b).is_none()
        )
    })
}
