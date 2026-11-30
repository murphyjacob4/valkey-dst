// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `DUMP` and `RESTORE` command model plus pure-Rust Valkey 9.2 RDB `DUMP` payload verifier
//! and decoder (CRC64-Jones + all 6 core data types including `RDB_TYPE_HASH_2` field TTLs and
//! `RDB_TYPE_STREAM_LISTPACKS_3` consumer groups & PELs), matching `src/cluster.c`, `src/rdb.c`,
//! `src/crc64.c`, `src/listpack.c`, `src/intset.c`, and `src/lzf_d.c`.

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::hash::{HashFieldEntry, HashModel};
use super::hll::hll_bytes_equivalent;
use super::stream::{ConsumerGroupModel, PelEntry, StreamId, StreamModel};
use super::zset::ZSetModel;
use super::{
    parse_valkey_i64, resp_is_ok, DbId, KvState, KvValue, ModelError, OrderedF64, ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// CRC64-Jones polynomial (`src/crc64.c:34`).
const CRC64_POLY: u64 = 0xad93_d235_94c9_35a9;
/// Reflected CRC64-Jones polynomial (`CRC64_POLY.reverse_bits()`).
const CRC64_POLY_REFL: u64 = 0x95ac_9329_ac4b_c9b5;

const RDB_FOREIGN_VERSION_MIN: u16 = 12;
const RDB_FOREIGN_VERSION_MAX: u16 = 79;
const RDB_MAX_VERSION: u16 = 81;

const RDB_6BITLEN: u8 = 0;
const RDB_14BITLEN: u8 = 1;
const RDB_32BITLEN: u8 = 0x80;
const RDB_64BITLEN: u8 = 0x81;
const RDB_ENCVAL: u8 = 3;

const RDB_ENC_INT8: u64 = 0;
const RDB_ENC_INT16: u64 = 1;
const RDB_ENC_INT32: u64 = 2;
const RDB_ENC_LZF: u64 = 3;

const RDB_TYPE_STRING: u8 = 0;
const RDB_TYPE_LIST: u8 = 1;
const RDB_TYPE_SET: u8 = 2;
const RDB_TYPE_ZSET: u8 = 3;
const RDB_TYPE_HASH: u8 = 4;
const RDB_TYPE_ZSET_2: u8 = 5;
const RDB_TYPE_SET_INTSET: u8 = 11;
const RDB_TYPE_HASH_LISTPACK: u8 = 16;
const RDB_TYPE_ZSET_LISTPACK: u8 = 17;
const RDB_TYPE_LIST_QUICKLIST_2: u8 = 18;
const RDB_TYPE_STREAM_LISTPACKS: u8 = 15;
const RDB_TYPE_STREAM_LISTPACKS_2: u8 = 19;
const RDB_TYPE_SET_LISTPACK: u8 = 20;
const RDB_TYPE_STREAM_LISTPACKS_3: u8 = 21;
const RDB_TYPE_HASH_2: u8 = 22;

const QUICKLIST_NODE_CONTAINER_PLAIN: u64 = 1;
const QUICKLIST_NODE_CONTAINER_PACKED: u64 = 2;

const STREAM_ITEM_FLAG_DELETED: i64 = 1 << 0;
const STREAM_ITEM_FLAG_SAMEFIELDS: i64 = 1 << 1;

/// Computes Valkey's CRC64-Jones checksum (`src/crc64.c:crc64(0, data, len)`).
pub fn crc64_jones(data: &[u8]) -> u64 {
    let _ = CRC64_POLY;
    let mut crc: u64 = 0;
    for &b in data {
        crc ^= b as u64;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC64_POLY_REFL;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Verifies a Valkey `DUMP` payload's footer (2-byte LE RDB version + 8-byte LE CRC64-Jones),
/// matching `verifyDumpPayload` (`src/cluster.c:158`). Returns the RDB version on success.
pub fn verify_dump_payload(data: &[u8]) -> Result<u16, String> {
    if data.len() < 11 {
        return Err(format!("DUMP payload too short ({} bytes)", data.len()));
    }
    let footer_start = data.len() - 10;
    let rdbver = u16::from_le_bytes([data[footer_start], data[footer_start + 1]]);
    if rdbver == 0
        || (RDB_FOREIGN_VERSION_MIN..=RDB_FOREIGN_VERSION_MAX).contains(&rdbver)
        || rdbver > RDB_MAX_VERSION
    {
        return Err(format!("unsupported RDB version {rdbver} in DUMP payload"));
    }
    let expected_crc = u64::from_le_bytes([
        data[footer_start + 2],
        data[footer_start + 3],
        data[footer_start + 4],
        data[footer_start + 5],
        data[footer_start + 6],
        data[footer_start + 7],
        data[footer_start + 8],
        data[footer_start + 9],
    ]);
    let actual_crc = crc64_jones(&data[..data.len() - 8]);
    if actual_crc != expected_crc {
        return Err(format!(
            "DUMP payload CRC64 mismatch: got 0x{actual_crc:016x}, footer 0x{expected_crc:016x}"
        ));
    }
    Ok(rdbver)
}

/// Safe LZF decompressor matching `src/lzf_d.c:lzf_decompress`.
fn lzf_decompress(input: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if expected_len > 64 * 1024 * 1024 {
        return Err(format!("LZF uncompressed length too large: {expected_len}"));
    }
    let mut out = Vec::with_capacity(expected_len);
    let mut ip = 0usize;
    while ip < input.len() {
        let ctrl = input[ip] as usize;
        ip += 1;
        if ctrl < (1 << 5) {
            let run = ctrl + 1;
            if ip + run > input.len() || out.len() + run > expected_len {
                return Err("LZF literal run out of bounds".into());
            }
            out.extend_from_slice(&input[ip..ip + run]);
            ip += run;
        } else {
            let mut len = ctrl >> 5;
            let mut dist = (ctrl & 0x1f) << 8;
            if len == 7 {
                if ip >= input.len() {
                    return Err("LZF truncated extended length".into());
                }
                len += input[ip] as usize;
                ip += 1;
            }
            if ip >= input.len() {
                return Err("LZF truncated back-reference distance".into());
            }
            dist += input[ip] as usize + 1;
            ip += 1;
            len += 2;
            if dist > out.len() || out.len() + len > expected_len {
                return Err("LZF back-reference out of bounds".into());
            }
            let start = out.len() - dist;
            for i in 0..len {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
    if out.len() != expected_len {
        return Err(format!(
            "LZF length mismatch: decoded {} != expected {expected_len}",
            out.len()
        ));
    }
    Ok(out)
}

struct RdbReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> RdbReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "RDB unexpected EOF reading u8".to_owned())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "RDB offset overflow".to_owned())?;
        if end > self.buf.len() {
            return Err(format!("RDB unexpected EOF reading {n} bytes"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_i64_le(&mut self) -> Result<i64, String> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64_le(&mut self) -> Result<f64, String> {
        let b = self.read_bytes(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_ascii_double(&mut self) -> Result<f64, String> {
        let len = self.read_u8()?;
        match len {
            255 => Ok(f64::NEG_INFINITY),
            254 => Ok(f64::INFINITY),
            253 => Ok(f64::NAN),
            n => {
                let s = self.read_bytes(n as usize)?;
                let st = std::str::from_utf8(s).map_err(|_| "RDB non-UTF8 double".to_owned())?;
                st.parse::<f64>()
                    .map_err(|_| format!("RDB invalid ASCII double {st:?}"))
            }
        }
    }

    fn read_len_raw(&mut self) -> Result<(bool, u64), String> {
        let first = self.read_u8()?;
        let enc_type = (first & 0xC0) >> 6;
        if enc_type == RDB_ENCVAL {
            Ok((true, (first & 0x3F) as u64))
        } else if enc_type == RDB_6BITLEN {
            Ok((false, (first & 0x3F) as u64))
        } else if enc_type == RDB_14BITLEN {
            let second = self.read_u8()?;
            Ok((false, (((first & 0x3F) as u64) << 8) | (second as u64)))
        } else if first == RDB_32BITLEN {
            let b = self.read_bytes(4)?;
            Ok((false, u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64))
        } else if first == RDB_64BITLEN {
            let b = self.read_bytes(8)?;
            Ok((
                false,
                u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            ))
        } else {
            Err(format!("RDB unknown length encoding byte 0x{first:02x}"))
        }
    }

    fn read_len(&mut self) -> Result<u64, String> {
        let (is_enc, len) = self.read_len_raw()?;
        if is_enc {
            return Err(format!("RDB unexpected encoded length {len}"));
        }
        Ok(len)
    }

    fn read_string(&mut self) -> Result<Vec<u8>, String> {
        let (is_enc, len) = self.read_len_raw()?;
        if !is_enc {
            return Ok(self.read_bytes(len as usize)?.to_vec());
        }
        match len {
            RDB_ENC_INT8 => {
                let v = self.read_u8()? as i8;
                Ok(v.to_string().into_bytes())
            }
            RDB_ENC_INT16 => {
                let b = self.read_bytes(2)?;
                let v = i16::from_le_bytes([b[0], b[1]]);
                Ok(v.to_string().into_bytes())
            }
            RDB_ENC_INT32 => {
                let b = self.read_bytes(4)?;
                let v = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                Ok(v.to_string().into_bytes())
            }
            RDB_ENC_LZF => {
                let clen = self.read_len()? as usize;
                let ulen = self.read_len()? as usize;
                let compressed = self.read_bytes(clen)?;
                lzf_decompress(compressed, ulen)
            }
            other => Err(format!("RDB unknown string encoding {other}")),
        }
    }

    fn read_stream_id_be(&mut self) -> Result<StreamId, String> {
        let b = self.read_bytes(16)?;
        let ms = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let seq = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        Ok(StreamId::new(ms, seq))
    }
}

fn lp_backlen_bytes(entry_len: u64, backlen: &[u8]) -> Result<usize, String> {
    let mut bytes = if entry_len <= 127 {
        1usize
    } else if entry_len < 16383 {
        2
    } else if entry_len < 2_097_151 {
        3
    } else if entry_len < 268_435_455 {
        4
    } else {
        5
    };
    if (entry_len == 16383 || entry_len == 2_097_151 || entry_len == 268_435_455)
        && backlen.first().copied().unwrap_or(0) != 0
    {
        bytes -= 1;
    }
    if backlen.len() < bytes {
        return Err("listpack truncated backlen".into());
    }
    Ok(bytes)
}

#[derive(Clone, Debug)]
enum LpItem {
    Int(i64),
    Bytes(Vec<u8>),
}

impl LpItem {
    fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Int(v) => v.to_string().into_bytes(),
            Self::Bytes(b) => b,
        }
    }

    fn as_i64(&self) -> Result<i64, String> {
        match self {
            Self::Int(v) => Ok(*v),
            Self::Bytes(b) => {
                parse_valkey_i64(b).ok_or_else(|| "listpack expected integer element".to_owned())
            }
        }
    }
}

fn decode_lp_single(lp: &[u8], pos: usize) -> Result<(Option<LpItem>, usize), String> {
    if pos >= lp.len() {
        return Err("listpack unexpected EOF".into());
    }
    let p0 = lp[pos];
    if p0 == 0xF5 {
        // Tagged metadata element (`[0xF5][inner_payload][backlen]`, `src/listpack.c:104`).
        let inner_payload_len = lp_payload_len(lp, pos + 1)?;
        let total_payload = 1 + inner_payload_len;
        let bl = lp_backlen_bytes(total_payload as u64, &lp[pos + total_payload..])?;
        return Ok((None, pos + total_payload + bl));
    }

    let (item, payload_len) = decode_lp_payload(lp, pos)?;
    let bl_start = pos + payload_len;
    if bl_start > lp.len() {
        return Err("listpack payload out of bounds".into());
    }
    let bl = lp_backlen_bytes(payload_len as u64, &lp[bl_start..])?;
    Ok((Some(item), bl_start + bl))
}

fn lp_payload_len(lp: &[u8], pos: usize) -> Result<usize, String> {
    let (_, len) = decode_lp_payload(lp, pos)?;
    Ok(len)
}

fn decode_lp_payload(lp: &[u8], pos: usize) -> Result<(LpItem, usize), String> {
    let p = lp.get(pos..).ok_or_else(|| "listpack EOF".to_owned())?;
    let p0 = *p.first().ok_or_else(|| "listpack EOF".to_owned())?;

    if (p0 & 0x80) == 0 {
        // 7-bit unsigned int.
        Ok((LpItem::Int((p0 & 0x7f) as i64), 1))
    } else if (p0 & 0xC0) == 0x80 {
        // 6-bit string.
        let len = (p0 & 0x3f) as usize;
        if p.len() < 1 + len {
            return Err("listpack truncated 6-bit string".into());
        }
        Ok((LpItem::Bytes(p[1..1 + len].to_vec()), 1 + len))
    } else if (p0 & 0xE0) == 0xC0 {
        // 13-bit signed int.
        if p.len() < 2 {
            return Err("listpack truncated 13-bit int".into());
        }
        let uval = (((p0 & 0x1f) as u64) << 8) | (p[1] as u64);
        let val = if uval >= (1 << 12) {
            -((8191 - uval) as i64) - 1
        } else {
            uval as i64
        };
        Ok((LpItem::Int(val), 2))
    } else if (p0 & 0xF0) == 0xE0 {
        // 12-bit string.
        if p.len() < 2 {
            return Err("listpack truncated 12-bit string header".into());
        }
        let len = (((p0 & 0x0f) as usize) << 8) | (p[1] as usize);
        if p.len() < 2 + len {
            return Err("listpack truncated 12-bit string".into());
        }
        Ok((LpItem::Bytes(p[2..2 + len].to_vec()), 2 + len))
    } else if p0 == 0xF0 {
        // 32-bit string.
        if p.len() < 5 {
            return Err("listpack truncated 32-bit string header".into());
        }
        let len = u32::from_le_bytes([p[1], p[2], p[3], p[4]]) as usize;
        if p.len() < 5 + len {
            return Err("listpack truncated 32-bit string".into());
        }
        Ok((LpItem::Bytes(p[5..5 + len].to_vec()), 5 + len))
    } else if p0 == 0xF1 {
        if p.len() < 3 {
            return Err("listpack truncated 16-bit int".into());
        }
        let v = i16::from_le_bytes([p[1], p[2]]) as i64;
        Ok((LpItem::Int(v), 3))
    } else if p0 == 0xF2 {
        if p.len() < 4 {
            return Err("listpack truncated 24-bit int".into());
        }
        let uval = (p[1] as u64) | ((p[2] as u64) << 8) | ((p[3] as u64) << 16);
        let val = if uval >= (1 << 23) {
            -((0x00ff_ffffu64 - uval) as i64) - 1
        } else {
            uval as i64
        };
        Ok((LpItem::Int(val), 4))
    } else if p0 == 0xF3 {
        if p.len() < 5 {
            return Err("listpack truncated 32-bit int".into());
        }
        let v = i32::from_le_bytes([p[1], p[2], p[3], p[4]]) as i64;
        Ok((LpItem::Int(v), 5))
    } else if p0 == 0xF4 {
        if p.len() < 9 {
            return Err("listpack truncated 64-bit int".into());
        }
        let v = i64::from_le_bytes([p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8]]);
        Ok((LpItem::Int(v), 9))
    } else {
        Err(format!("listpack unknown encoding byte 0x{p0:02x}"))
    }
}

fn decode_listpack_items(lp: &[u8]) -> Result<Vec<LpItem>, String> {
    if lp.len() < 7 {
        return Err(format!("listpack too short ({} bytes)", lp.len()));
    }
    let total_bytes = u32::from_le_bytes([lp[0], lp[1], lp[2], lp[3]]) as usize;
    if total_bytes != lp.len() {
        return Err(format!(
            "listpack total_bytes {total_bytes} != slice len {}",
            lp.len()
        ));
    }
    let mut items = Vec::new();
    let mut pos = 6usize;
    while pos < lp.len() {
        if lp[pos] == 0xFF {
            if pos + 1 != lp.len() {
                return Err("listpack trailing bytes after EOF".into());
            }
            return Ok(items);
        }
        let (item_opt, next_pos) = decode_lp_single(lp, pos)?;
        if let Some(item) = item_opt {
            items.push(item);
        }
        pos = next_pos;
    }
    Err("listpack missing 0xFF EOF marker".into())
}

fn decode_intset(blob: &[u8]) -> Result<BTreeSet<Vec<u8>>, String> {
    if blob.len() < 8 {
        return Err("intset too short".into());
    }
    let enc = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let len = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    if enc != 2 && enc != 4 && enc != 8 {
        return Err(format!("intset invalid encoding {enc}"));
    }
    let expected = 8usize
        .checked_add(len.checked_mul(enc).ok_or("intset size overflow")?)
        .ok_or("intset size overflow")?;
    if blob.len() != expected {
        return Err(format!("intset len {} != expected {expected}", blob.len()));
    }
    let mut out = BTreeSet::new();
    let mut pos = 8;
    for _ in 0..len {
        let v: i64 = match enc {
            2 => i16::from_le_bytes([blob[pos], blob[pos + 1]]) as i64,
            4 => {
                i32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]) as i64
            }
            8 => i64::from_le_bytes([
                blob[pos],
                blob[pos + 1],
                blob[pos + 2],
                blob[pos + 3],
                blob[pos + 4],
                blob[pos + 5],
                blob[pos + 6],
                blob[pos + 7],
            ]),
            _ => unreachable!(),
        };
        out.insert(v.to_string().into_bytes());
        pos += enc;
    }
    Ok(out)
}

type StreamEntriesMap = BTreeMap<StreamId, Vec<(Vec<u8>, Vec<u8>)>>;

fn decode_stream_listpack(
    primary_id: StreamId,
    lp: &[u8],
    entries: &mut StreamEntriesMap,
) -> Result<(), String> {
    let items = decode_listpack_items(lp)?;
    if items.len() < 4 {
        return Err("stream listpack header too short".into());
    }
    let _count = items[0].as_i64()?;
    let _deleted = items[1].as_i64()?;
    let num_primary_fields = items[2].as_i64()?;
    if num_primary_fields < 0 {
        return Err("stream listpack negative primary field count".into());
    }
    let nf = num_primary_fields as usize;
    if items.len() < 3 + nf + 1 {
        return Err("stream listpack truncated primary fields".into());
    }
    let primary_fields: Vec<Vec<u8>> = items[3..3 + nf]
        .iter()
        .cloned()
        .map(LpItem::into_bytes)
        .collect();
    // Skip trailing 0 terminator of primary entry.
    let mut idx = 3 + nf + 1;

    while idx < items.len() {
        if idx + 3 > items.len() {
            return Err("stream listpack truncated entry header".into());
        }
        let flags = items[idx].as_i64()?;
        let ms_delta = items[idx + 1].as_i64()?;
        let seq_delta = items[idx + 2].as_i64()?;
        idx += 3;

        let ms = primary_id.ms.wrapping_add(ms_delta as u64);
        let seq = primary_id.seq.wrapping_add(seq_delta as u64);
        let entry_id = StreamId::new(ms, seq);

        let same_fields = (flags & STREAM_ITEM_FLAG_SAMEFIELDS) != 0;
        let deleted = (flags & STREAM_ITEM_FLAG_DELETED) != 0;

        let mut fields_vals = Vec::new();
        if same_fields {
            if idx + nf + 1 > items.len() {
                return Err("stream listpack truncated SAMEFIELDS entry".into());
            }
            for f in &primary_fields {
                let v = items[idx].clone().into_bytes();
                idx += 1;
                fields_vals.push((f.clone(), v));
            }
        } else {
            if idx >= items.len() {
                return Err("stream listpack missing entry num_fields".into());
            }
            let enf = items[idx].as_i64()?;
            idx += 1;
            if enf < 0 {
                return Err("stream listpack negative entry field count".into());
            }
            let enf_usize = enf as usize;
            if idx + enf_usize * 2 + 1 > items.len() {
                return Err("stream listpack truncated explicit entry fields".into());
            }
            for _ in 0..enf_usize {
                let f = items[idx].clone().into_bytes();
                let v = items[idx + 1].clone().into_bytes();
                idx += 2;
                fields_vals.push((f, v));
            }
        }
        // Skip trailing lp-count item.
        idx += 1;

        if !deleted {
            entries.insert(entry_id, fields_vals);
        }
    }
    Ok(())
}

/// Decodes a Valkey 9.2 `DUMP` payload into a typed [`KvValue`], validating the RDB version,
/// CRC64-Jones checksum, and internal framing across all 6 core Valkey data types.
pub fn decode_dump_payload(data: &[u8]) -> Result<KvValue, String> {
    let _rdbver = verify_dump_payload(data)?;
    let body = &data[..data.len() - 10];
    let mut r = RdbReader::new(body);
    let rdb_type = r.read_u8()?;

    let val = match rdb_type {
        RDB_TYPE_STRING => KvValue::String(r.read_string()?),
        RDB_TYPE_LIST => {
            let len = r.read_len()? as usize;
            let mut list = VecDeque::with_capacity(len);
            for _ in 0..len {
                list.push_back(r.read_string()?);
            }
            KvValue::List(list)
        }
        RDB_TYPE_LIST_QUICKLIST_2 => {
            let nodes = r.read_len()? as usize;
            let mut list = VecDeque::new();
            for _ in 0..nodes {
                let container = r.read_len()?;
                let blob = r.read_string()?;
                match container {
                    QUICKLIST_NODE_CONTAINER_PLAIN => list.push_back(blob),
                    QUICKLIST_NODE_CONTAINER_PACKED => {
                        for item in decode_listpack_items(&blob)? {
                            list.push_back(item.into_bytes());
                        }
                    }
                    other => {
                        return Err(format!("quicklist2 unknown container {other}"));
                    }
                }
            }
            KvValue::List(list)
        }
        RDB_TYPE_SET => {
            let len = r.read_len()? as usize;
            let mut set = BTreeSet::new();
            for _ in 0..len {
                set.insert(r.read_string()?);
            }
            KvValue::Set(set)
        }
        RDB_TYPE_SET_INTSET => {
            let blob = r.read_string()?;
            KvValue::Set(decode_intset(&blob)?)
        }
        RDB_TYPE_SET_LISTPACK => {
            let blob = r.read_string()?;
            let mut set = BTreeSet::new();
            for item in decode_listpack_items(&blob)? {
                set.insert(item.into_bytes());
            }
            KvValue::Set(set)
        }
        RDB_TYPE_ZSET => {
            let len = r.read_len()? as usize;
            let mut z = ZSetModel::new();
            for _ in 0..len {
                let member = r.read_string()?;
                let s = r.read_ascii_double()?;
                let ord = OrderedF64::new(s).ok_or("RDB ZSET NaN score")?;
                z.insert(member, ord);
            }
            KvValue::ZSet(z)
        }
        RDB_TYPE_ZSET_2 => {
            let len = r.read_len()? as usize;
            let mut z = ZSetModel::new();
            for _ in 0..len {
                let member = r.read_string()?;
                let s = r.read_f64_le()?;
                let ord = OrderedF64::new(s).ok_or("RDB ZSET_2 NaN score")?;
                z.insert(member, ord);
            }
            KvValue::ZSet(z)
        }
        RDB_TYPE_ZSET_LISTPACK => {
            let blob = r.read_string()?;
            let items = decode_listpack_items(&blob)?;
            if !items.len().is_multiple_of(2) {
                return Err("RDB ZSET_LISTPACK odd item count".into());
            }
            let mut z = ZSetModel::new();
            let mut iter = items.into_iter();
            while let (Some(m), Some(s_item)) = (iter.next(), iter.next()) {
                let s_bytes = s_item.into_bytes();
                let ord =
                    OrderedF64::parse_valkey(&s_bytes).ok_or("RDB ZSET_LISTPACK invalid score")?;
                z.insert(m.into_bytes(), ord);
            }
            KvValue::ZSet(z)
        }
        RDB_TYPE_HASH => {
            let len = r.read_len()? as usize;
            let mut fields = BTreeMap::new();
            for _ in 0..len {
                let f = r.read_string()?;
                let v = r.read_string()?;
                fields.insert(f, HashFieldEntry::plain(v));
            }
            KvValue::Hash(HashModel::from_fields(fields))
        }
        RDB_TYPE_HASH_LISTPACK => {
            let blob = r.read_string()?;
            let items = decode_listpack_items(&blob)?;
            if !items.len().is_multiple_of(2) {
                return Err("RDB HASH_LISTPACK odd item count".into());
            }
            let mut fields = BTreeMap::new();
            let mut iter = items.into_iter();
            while let (Some(f), Some(v)) = (iter.next(), iter.next()) {
                fields.insert(f.into_bytes(), HashFieldEntry::plain(v.into_bytes()));
            }
            KvValue::Hash(HashModel::from_fields(fields))
        }
        RDB_TYPE_HASH_2 => {
            let len = r.read_len()? as usize;
            let mut fields = BTreeMap::new();
            for _ in 0..len {
                let f = r.read_string()?;
                let v = r.read_string()?;
                let expiry = r.read_i64_le()?;
                if expiry < -1 {
                    return Err(format!("RDB HASH_2 invalid field expiry {expiry}"));
                }
                let exp_opt = if expiry == -1 { None } else { Some(expiry) };
                fields.insert(f, HashFieldEntry::with_expiry(v, exp_opt));
            }
            KvValue::Hash(HashModel::from_fields(fields))
        }
        RDB_TYPE_STREAM_LISTPACKS | RDB_TYPE_STREAM_LISTPACKS_2 | RDB_TYPE_STREAM_LISTPACKS_3 => {
            let lp_count = r.read_len()? as usize;
            let mut entries = BTreeMap::new();
            for _ in 0..lp_count {
                let nodekey = r.read_string()?;
                if nodekey.len() != 16 {
                    return Err("RDB stream node key is not 16 bytes".into());
                }
                let primary_ms = u64::from_be_bytes([
                    nodekey[0], nodekey[1], nodekey[2], nodekey[3], nodekey[4], nodekey[5],
                    nodekey[6], nodekey[7],
                ]);
                let primary_seq = u64::from_be_bytes([
                    nodekey[8],
                    nodekey[9],
                    nodekey[10],
                    nodekey[11],
                    nodekey[12],
                    nodekey[13],
                    nodekey[14],
                    nodekey[15],
                ]);
                let lp_blob = r.read_string()?;
                decode_stream_listpack(
                    StreamId::new(primary_ms, primary_seq),
                    &lp_blob,
                    &mut entries,
                )?;
            }
            let length = r.read_len()?;
            let last_ms = r.read_len()?;
            let last_seq = r.read_len()?;
            let last_generated_id = StreamId::new(last_ms, last_seq);

            let (max_deleted_entry_id, entries_added) = if rdb_type >= RDB_TYPE_STREAM_LISTPACKS_2 {
                let _first_ms = r.read_len()?;
                let _first_seq = r.read_len()?;
                let max_del_ms = r.read_len()?;
                let max_del_seq = r.read_len()?;
                let ea = r.read_len()?;
                (StreamId::new(max_del_ms, max_del_seq), ea)
            } else {
                (StreamId::ZERO, length)
            };

            let cgroups_count = r.read_len()? as usize;
            let mut groups = BTreeMap::new();
            for _ in 0..cgroups_count {
                let cgname = r.read_string()?;
                let cg_ms = r.read_len()?;
                let cg_seq = r.read_len()?;
                let entries_read = if rdb_type >= RDB_TYPE_STREAM_LISTPACKS_2 {
                    let er = r.read_len()?;
                    if er == u64::MAX {
                        None
                    } else {
                        Some(er)
                    }
                } else {
                    None
                };

                let pel_size = r.read_len()? as usize;
                let mut raw_pel: BTreeMap<StreamId, (i64, u64)> = BTreeMap::new();
                for _ in 0..pel_size {
                    let id = r.read_stream_id_be()?;
                    let delivery_time = r.read_i64_le()?;
                    let delivery_count = r.read_len()?;
                    raw_pel.insert(id, (delivery_time, delivery_count));
                }

                let mut cg = ConsumerGroupModel::new(StreamId::new(cg_ms, cg_seq), entries_read);
                let consumers_num = r.read_len()? as usize;
                for _ in 0..consumers_num {
                    let cname = r.read_string()?;
                    let _seen_time = r.read_i64_le()?;
                    if rdb_type >= RDB_TYPE_STREAM_LISTPACKS_3 {
                        let _active_time = r.read_i64_le()?;
                    }
                    cg.consumers.entry(cname.clone()).or_default();
                    let cpel_size = r.read_len()? as usize;
                    for _ in 0..cpel_size {
                        let id = r.read_stream_id_be()?;
                        let (delivery_time_ms, delivery_count) = raw_pel
                            .get(&id)
                            .copied()
                            .ok_or("RDB stream consumer PEL id not in global PEL")?;
                        cg.pel.insert(
                            id,
                            PelEntry {
                                consumer: cname.clone(),
                                delivery_time_ms,
                                delivery_count,
                            },
                        );
                        cg.consumers.entry(cname.clone()).or_default().insert(id);
                    }
                }
                groups.insert(cgname, cg);
            }

            KvValue::Stream(StreamModel {
                entries,
                last_generated_id,
                max_deleted_entry_id,
                entries_added,
                groups,
            })
        }
        other => {
            return Err(format!(
                "unsupported RDB object type {other} in DUMP payload"
            ))
        }
    };

    if r.remaining() != 0 {
        return Err(format!(
            "DUMP payload has {} trailing unread bytes",
            r.remaining()
        ));
    }
    Ok(val)
}

#[derive(Clone, Copy, Debug)]
struct ParsedRestore<'a> {
    key: &'a [u8],
    ttl: i64,
    payload: &'a [u8],
    replace: bool,
    absttl: bool,
}

fn parse_restore_args<'a>(args: &'a [ByteStr]) -> Result<ParsedRestore<'a>, ModelError> {
    if args.len() < 3 {
        return Err(ModelError::InvalidArity("RESTORE".into()));
    }
    let mut replace = false;
    let mut absttl = false;
    let mut lfu_freq: Option<i64> = None;
    let mut lru_idle: Option<i64> = None;

    let mut j = 3usize;
    while j < args.len() {
        let rem = args.len() - j - 1;
        let Some(tok) = args[j].as_str() else {
            return Err(ModelError::InvalidArgument("RESTORE syntax error".into()));
        };
        if tok.eq_ignore_ascii_case("REPLACE") {
            replace = true;
            j += 1;
        } else if tok.eq_ignore_ascii_case("ABSTTL") {
            absttl = true;
            j += 1;
        } else if tok.eq_ignore_ascii_case("IDLETIME") && rem >= 1 && lfu_freq.is_none() {
            let v = parse_valkey_i64(args[j + 1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("RESTORE invalid IDLETIME".into()))?;
            if v < 0 {
                return Err(ModelError::InvalidArgument(
                    "Invalid IDLETIME value, must be >= 0".into(),
                ));
            }
            lru_idle = Some(v);
            j += 2;
        } else if tok.eq_ignore_ascii_case("FREQ") && rem >= 1 && lru_idle.is_none() {
            let v = parse_valkey_i64(args[j + 1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("RESTORE invalid FREQ".into()))?;
            if !(0..=255).contains(&v) {
                return Err(ModelError::InvalidArgument(
                    "Invalid FREQ value, must be >= 0 and <= 255".into(),
                ));
            }
            lfu_freq = Some(v);
            j += 2;
        } else {
            return Err(ModelError::InvalidArgument("RESTORE syntax error".into()));
        }
    }

    let ttl = parse_valkey_i64(args[1].as_bytes())
        .ok_or_else(|| ModelError::InvalidArgument("RESTORE invalid TTL".into()))?;
    if ttl < 0 {
        return Err(ModelError::InvalidArgument(
            "Invalid TTL value, must be >= 0".into(),
        ));
    }

    Ok(ParsedRestore {
        key: args[0].as_bytes(),
        ttl,
        payload: args[2].as_bytes(),
        replace,
        absttl,
    })
}

/// Applies a propagated `RESTORE` command onto `state`.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    args: &[ByteStr],
    wall_ms: i64,
) -> Result<Vec<Vec<u8>>, ModelError> {
    let parsed = parse_restore_args(args)?;
    let value = decode_dump_payload(parsed.payload).map_err(ModelError::InvalidArgument)?;
    let expire_at_ms = if parsed.ttl == 0 {
        None
    } else if parsed.absttl {
        Some(parsed.ttl)
    } else {
        Some(wall_ms.saturating_add(parsed.ttl))
    };
    state.set_value(db, parsed.key.to_vec(), value, expire_at_ms);
    Ok(vec![parsed.key.to_vec()])
}

fn hashes_match_for_dump(
    dumped: &HashModel,
    expected: &HashModel,
    wall_range_ms: (i64, i64),
) -> bool {
    let (w_lo, w_hi) = wall_range_ms;
    // Every dumped field must exist in `expected` with identical value and expiry.
    for (f, df) in dumped.fields() {
        match expected.get(f) {
            Some(ef) if ef == df => {}
            _ => return false,
        }
    }
    // Every field definitely alive at `w_hi` in `expected` must be present in `dumped`.
    for (f, ef) in expected.fields() {
        if ef.expire_at_ms.is_none_or(|exp| exp >= w_hi) && dumped.get(f).is_none() {
            return false;
        }
        // Conversely, fields definitely expired before `w_lo` may or may not still be in memory
        // before active/lazy expiry; if present in `dumped`, the loop above already verified equality.
        let _ = w_lo;
    }
    true
}

fn streams_match_for_dump(dumped: &StreamModel, expected: &StreamModel) -> bool {
    if dumped.entries != expected.entries
        || dumped.last_generated_id != expected.last_generated_id
        || dumped.max_deleted_entry_id != expected.max_deleted_entry_id
        || dumped.entries_added != expected.entries_added
        || dumped.groups.len() != expected.groups.len()
    {
        return false;
    }
    for (gname, dg) in &dumped.groups {
        let Some(eg) = expected.groups.get(gname) else {
            return false;
        };
        if dg.last_delivered_id != eg.last_delivered_id || dg.pel.len() != eg.pel.len() {
            return false;
        }
        if let (Some(dr), Some(er)) = (dg.entries_read, eg.entries_read) {
            if dr != er {
                return false;
            }
        }
        for (id, dp) in &dg.pel {
            let Some(ep) = eg.pel.get(id) else {
                return false;
            };
            if dp.consumer != ep.consumer || dp.delivery_count != ep.delivery_count {
                return false;
            }
        }
        let consumers_ok = dg
            .consumers
            .iter()
            .all(|(c, ids)| ids.is_empty() || eg.consumers.get(c) == Some(ids))
            && eg
                .consumers
                .iter()
                .all(|(c, ids)| ids.is_empty() || dg.consumers.get(c) == Some(ids));
        if !consumers_ok {
            return false;
        }
    }
    true
}

fn dump_value_matches_state(
    dumped: &KvValue,
    expected: &KvValue,
    wall_range_ms: (i64, i64),
) -> bool {
    match (dumped, expected) {
        (KvValue::String(a), KvValue::String(b)) => hll_bytes_equivalent(a, b),
        (KvValue::List(a), KvValue::List(b)) => a == b,
        (KvValue::Set(a), KvValue::Set(b)) => a == b,
        (KvValue::ZSet(a), KvValue::ZSet(b)) => a == b,
        (KvValue::Hash(a), KvValue::Hash(b)) => hashes_match_for_dump(a, b, wall_range_ms),
        (KvValue::Stream(a), KvValue::Stream(b)) => streams_match_for_dump(a, b),
        _ => false,
    }
}

/// Validates a `DUMP key` reply against `state` by verifying the RDB footer/CRC64 and decoding
/// the exact value.
pub fn check_dump_reply(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return ReplyMatch::Mismatch("DUMP missing key".into());
    };
    let entry = state.get(db, key);
    if reply.is_nil() {
        return if is_plausibly_expired(entry, wall_range_ms) {
            ReplyMatch::Match
        } else {
            ReplyMatch::Mismatch("DUMP: got Nil for definitely alive key".into())
        };
    }
    let Some(bulk) = reply.as_bulk() else {
        return ReplyMatch::Mismatch(format!("DUMP: expected Bulk or Nil, got {reply:?}"));
    };
    if !is_plausibly_alive(entry, wall_range_ms) {
        return ReplyMatch::Mismatch("DUMP: got Bulk payload for absent/expired key".into());
    }
    let decoded = match decode_dump_payload(bulk.as_bytes()) {
        Ok(v) => v,
        Err(e) => return ReplyMatch::Mismatch(format!("DUMP: invalid RDB payload: {e}")),
    };
    let expected = &entry.unwrap().value;
    if dump_value_matches_state(&decoded, expected, wall_range_ms) {
        ReplyMatch::Match
    } else {
        ReplyMatch::Mismatch(format!(
            "DUMP: decoded {} payload does not match expected {} state",
            decoded.type_name(),
            expected.type_name()
        ))
    }
}

/// Validates a mutated `RESTORE` write reply (`+OK`).
pub fn check_restore_write_reply(reply: &RespValue) -> ReplyMatch {
    if resp_is_ok(reply) {
        ReplyMatch::Match
    } else {
        ReplyMatch::Mismatch(format!("RESTORE: expected +OK, got {reply:?}"))
    }
}

/// Validates an unpropagated `RESTORE` reply (`+OK` when `ABSTTL` timestamp is already expired
/// and no existing key was deleted via `REPLACE`, `src/cluster.c:286-298`).
pub fn is_valid_restore_noop(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    if !resp_is_ok(reply) {
        return false;
    }
    let Ok(parsed) = parse_restore_args(args) else {
        return false;
    };
    if decode_dump_payload(parsed.payload).is_err() {
        return false;
    }
    // Already-expired ABSTTL on an absent/expired target key returns +OK with zero propagation.
    let key_absent = is_plausibly_expired(state.get(db, parsed.key), wall_range_ms);
    parsed.absttl && parsed.ttl > 0 && parsed.ttl <= wall_range_ms.1 && key_absent
}

/// Returns `true` if `-BUSYKEY` is justified for `RESTORE` (`!REPLACE` and target key plausibly alive).
pub fn is_valid_busykey(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let Ok(parsed) = parse_restore_args(args) else {
        return false;
    };
    !parsed.replace && is_plausibly_alive(state.get(db, parsed.key), wall_range_ms)
}

/// Returns `true` if `-ERR` is justified for `RESTORE` (bad syntax/TTL/options or bad RDB payload).
pub fn is_valid_restore_err(args: &[ByteStr], wall_range_ms: (i64, i64)) -> bool {
    let Ok(parsed) = parse_restore_args(args) else {
        return true;
    };
    if !parsed.absttl && parsed.ttl > i64::MAX.saturating_sub(wall_range_ms.1) {
        return true;
    }
    decode_dump_payload(parsed.payload).is_err()
}
