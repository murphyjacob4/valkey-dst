// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Valkey XMODEM CRC16, cluster hash-slot calculation (`src/cluster.c`),
//! deterministic 3-char hash-tag preimage table, and command slot extraction.

use dst_schema::ByteStr;
use std::sync::OnceLock;

/// Number of Valkey Cluster hash slots (`0..16384`).
pub const NUM_HASH_SLOTS: usize = 16384;

const ALNUM: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[rustfmt::skip]
const CRC16_TAB: [u16; 256] = [
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb16b, 0xc18c, 0xd1ad, 0xe1ce, 0xf1ef,
    0x1231, 0x0210, 0x3273, 0x2252, 0x52b5, 0x4294, 0x72f7, 0x62d6,
    0x9339, 0x8318, 0xb37b, 0xa35a, 0xd3bd, 0xc39c, 0xf3ff, 0xe3de,
    0x2462, 0x3443, 0x0420, 0x1401, 0x64e6, 0x74c7, 0x44a4, 0x5485,
    0xa56a, 0xb54b, 0x8528, 0x9509, 0xe5ee, 0xf5cf, 0xc5ac, 0xd58d,
    0x3653, 0x2672, 0x1611, 0x0630, 0x76d7, 0x66f6, 0x5695, 0x46b4,
    0xb75b, 0xa77a, 0x9719, 0x8738, 0xf7df, 0xe7fe, 0xd79d, 0xc7bc,
    0x48c4, 0x58e5, 0x6886, 0x78a7, 0x0840, 0x1861, 0x2802, 0x3823,
    0xc9cc, 0xd9ed, 0xe98e, 0xf9af, 0x8948, 0x9969, 0xa90a, 0xb92b,
    0x5af5, 0x4ad4, 0x7ab7, 0x6a96, 0x1a71, 0x0a50, 0x3a33, 0x2a12,
    0xdbfd, 0xcbdc, 0xfbbf, 0xeb9e, 0x9b79, 0x8b58, 0xbb3b, 0xab1a,
    0x6ca6, 0x7c87, 0x4ce4, 0x5cc5, 0x2c22, 0x3c03, 0x0c60, 0x1c41,
    0xedae, 0xfd8f, 0xcdec, 0xddcd, 0xad2a, 0xbd0b, 0x8d68, 0x9d49,
    0x7e97, 0x6eb6, 0x5ed5, 0x4ef4, 0x3e13, 0x2e32, 0x1e51, 0x0e70,
    0xff9f, 0xefbe, 0xdfdd, 0xcffc, 0xbf1b, 0xaf3a, 0x9f59, 0x8f78,
    0x9188, 0x81a9, 0xb1ca, 0xa1eb, 0xd10c, 0xc12d, 0xf14e, 0xe16f,
    0x1080, 0x00a1, 0x30c2, 0x20e3, 0x5004, 0x4025, 0x7046, 0x6067,
    0x83b9, 0x9398, 0xa3fb, 0xb3da, 0xc33d, 0xd31c, 0xe37f, 0xf35e,
    0x02b1, 0x1290, 0x22f3, 0x32d2, 0x4235, 0x5214, 0x6277, 0x7256,
    0xb5ea, 0xa5cb, 0x95a8, 0x8589, 0xf56e, 0xe54f, 0xd52c, 0xc50d,
    0x34e2, 0x24c3, 0x14a0, 0x0481, 0x7466, 0x6447, 0x5424, 0x4405,
    0xa7db, 0xb7fa, 0x8799, 0x97b8, 0xe75f, 0xf77e, 0xc71d, 0xd73c,
    0x26d3, 0x36f2, 0x0691, 0x16b0, 0x6657, 0x7676, 0x4615, 0x5634,
    0xd94c, 0xc96d, 0xf90e, 0xe92f, 0x99c8, 0x89e9, 0xb98a, 0xa9ab,
    0x5844, 0x4865, 0x7806, 0x6827, 0x18c0, 0x08e1, 0x3882, 0x28a3,
    0xcb7d, 0xdb5c, 0xeb3f, 0xfb1e, 0x8bf9, 0x9bd8, 0xabbb, 0xbb9a,
    0x4a75, 0x5a54, 0x6a37, 0x7a16, 0x0af1, 0x1ad0, 0x2ab3, 0x3a92,
    0xfd2e, 0xed0f, 0xdd6c, 0xcd4d, 0xbdaa, 0xad8b, 0x9de8, 0x8dc9,
    0x7c26, 0x6c07, 0x5c64, 0x4c45, 0x3ca2, 0x2c83, 0x1ce0, 0x0cc1,
    0xef1f, 0xff3e, 0xcf5d, 0xdf7c, 0xaf9b, 0xbfba, 0x8fd9, 0x9ff8,
    0x6e17, 0x7e36, 0x4e55, 0x5e74, 0x2e93, 0x3eb2, 0x0ed1, 0x1ef0,
];

/// Computes Valkey's XMODEM CRC16 (`src/crc16.c`).
pub fn crc16(buf: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in buf {
        crc = (crc << 8) ^ CRC16_TAB[((crc >> 8) as u8 ^ b) as usize];
    }
    crc
}

/// Computes Valkey Cluster hash slot `0..16384` matching `keyHashSlot` (`src/cluster.c:58-77`).
pub fn key_hash_slot(key: &[u8]) -> u16 {
    let Some(s) = key.iter().position(|&b| b == b'{') else {
        return crc16(key) & 0x3FFF;
    };
    let Some(rel_e) = key[s + 1..].iter().position(|&b| b == b'}') else {
        return crc16(key) & 0x3FFF;
    };
    if rel_e == 0 {
        return crc16(key) & 0x3FFF;
    }
    crc16(&key[s + 1..s + 1 + rel_e]) & 0x3FFF
}

/// Deterministic canonical `[0-9A-Za-z]{3}` hash-tag preimage table for all 16,384 slots.
#[derive(Debug, Clone)]
pub struct HashTagTable {
    tags: Vec<[u8; 3]>,
}

impl Default for HashTagTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HashTagTable {
    /// Builds the canonical lexicographically-smallest `[0-9A-Za-z]{3}` preimage table.
    pub fn new() -> Self {
        let mut tags = vec![[0u8; 3]; NUM_HASH_SLOTS];
        let mut filled = 0usize;
        'outer: for &a in ALNUM {
            for &b in ALNUM {
                for &c in ALNUM {
                    let cand = [a, b, c];
                    let slot = (crc16(&cand) & 0x3FFF) as usize;
                    if tags[slot][0] == 0 {
                        tags[slot] = cand;
                        filled += 1;
                        if filled == NUM_HASH_SLOTS {
                            break 'outer;
                        }
                    }
                }
            }
        }
        debug_assert_eq!(filled, NUM_HASH_SLOTS);
        Self { tags }
    }

    /// Returns a shared lazily-initialized process-wide table.
    pub fn global() -> &'static Self {
        static TABLE: OnceLock<HashTagTable> = OnceLock::new();
        TABLE.get_or_init(Self::new)
    }

    /// Returns the canonical 3-byte ASCII hash tag for `slot` (`slot & 0x3FFF`).
    pub fn tag_for_slot(&self, slot: u16) -> &str {
        let bytes = &self.tags[(slot as usize) & 0x3FFF];
        std::str::from_utf8(bytes).expect("ALNUM tags are valid ASCII")
    }
}

fn uniform_slot<'a>(keys: impl IntoIterator<Item = &'a [u8]>) -> Option<u16> {
    let mut slot: Option<u16> = None;
    for k in keys {
        let s = key_hash_slot(k);
        match slot {
            None => slot = Some(s),
            Some(prev) if prev != s => return None,
            Some(_) => {}
        }
    }
    slot
}

fn parse_usize_arg(arg: &ByteStr) -> Option<usize> {
    arg.as_str()?.parse::<usize>().ok()
}

/// Classification of a command's Valkey Cluster hash-slot footprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdSlotKind {
    /// Command touches zero keys (e.g., `PING`, `PUBLISH`, `FLUSHDB`, `WAIT`).
    Keyless,
    /// Command touches one or more keys that all hash to the same slot.
    SingleSlot(u16),
    /// Command touches keys spanning two or more distinct hash slots.
    CrossSlot,
}

/// Returns the sorted argument indices (`>= 1`, into `argv`) that represent Valkey keys
/// (or sharded Pub/Sub slot channels for `SPUBLISH`), matching Valkey's `COMMAND` key
/// specifications.
///
/// Returns an empty `Vec` for keyless commands (`PING`, `PUBLISH`, `FLUSHDB`, `WAIT`,
/// `SCAN`, `MULTI`, `EXEC`, etc.) or malformed/unrecognized commands.
pub fn extract_cmd_key_indices(argv: &[ByteStr]) -> Vec<usize> {
    let Some(cmd_raw) = argv.first().map(ByteStr::as_bytes) else {
        return Vec::new();
    };
    if cmd_raw.is_empty() || cmd_raw.len() > 32 {
        return Vec::new();
    }
    let mut upper = [0u8; 32];
    for (dst, &b) in upper.iter_mut().zip(cmd_raw.iter()) {
        *dst = b.to_ascii_uppercase();
    }
    let Ok(cmd) = std::str::from_utf8(&upper[..cmd_raw.len()]) else {
        return Vec::new();
    };

    match cmd {
        // Single-key commands with key at argv[1].
        "SET" | "GET" | "GETDEL" | "GETEX" | "GETSET" | "SETEX" | "PSETEX" | "SETNX" | "APPEND"
        | "STRLEN" | "SETRANGE" | "GETRANGE" | "SUBSTR" | "INCR" | "DECR" | "INCRBY" | "DECRBY"
        | "INCRBYFLOAT" | "SETBIT" | "GETBIT" | "BITCOUNT" | "BITPOS" | "BITFIELD"
        | "BITFIELD_RO" | "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "EXPIRETIME"
        | "PEXPIRETIME" | "TTL" | "PTTL" | "PERSIST" | "TYPE" | "DUMP" | "RESTORE" | "MOVE"
        | "SORT_RO" | "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" | "LPOP" | "RPOP" | "LLEN"
        | "LRANGE" | "LTRIM" | "LINDEX" | "LSET" | "LREM" | "LINSERT" | "LPOS" | "HSET"
        | "HSETNX" | "HSETEX" | "HMSET" | "HGET" | "HMGET" | "HGETALL" | "HDEL" | "HEXISTS"
        | "HLEN" | "HKEYS" | "HVALS" | "HINCRBY" | "HINCRBYFLOAT" | "HSTRLEN" | "HRANDFIELD"
        | "HSCAN" | "HEXPIRE" | "HPEXPIRE" | "HEXPIREAT" | "HPEXPIREAT" | "HEXPIRETIME"
        | "HPEXPIRETIME" | "HTTL" | "HPTTL" | "HPERSIST" | "HGETEX" | "HGETDEL" | "SADD"
        | "SREM" | "SMEMBERS" | "SISMEMBER" | "SMISMEMBER" | "SCARD" | "SPOP" | "SRANDMEMBER"
        | "SSCAN" | "ZADD" | "ZREM" | "ZINCRBY" | "ZSCORE" | "ZMSCORE" | "ZRANK" | "ZREVRANK"
        | "ZCARD" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE"
        | "ZREVRANGEBYSCORE" | "ZRANGEBYLEX" | "ZREVRANGEBYLEX" | "ZPOPMIN" | "ZPOPMAX"
        | "ZREMRANGEBYRANK" | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "ZRANDMEMBER" | "ZSCAN"
        | "XADD" | "XLEN" | "XRANGE" | "XREVRANGE" | "XDEL" | "XTRIM" | "XACK" | "XPENDING"
        | "XCLAIM" | "XAUTOCLAIM" | "PFADD" | "GEOADD" | "GEODIST" | "GEOHASH" | "GEOPOS"
        | "GEOSEARCH" | "SPUBLISH" => {
            if argv.len() >= 2 {
                vec![1]
            } else {
                Vec::new()
            }
        }

        // Subcommand-addressed single-key commands with key at argv[2].
        "XGROUP" => {
            if argv.len() >= 3 {
                let sub = argv[1].as_bytes();
                if sub.eq_ignore_ascii_case(b"CREATE")
                    || sub.eq_ignore_ascii_case(b"CREATECONSUMER")
                    || sub.eq_ignore_ascii_case(b"DELCONSUMER")
                    || sub.eq_ignore_ascii_case(b"DESTROY")
                    || sub.eq_ignore_ascii_case(b"SETID")
                {
                    return vec![2];
                }
            }
            Vec::new()
        }
        "XINFO" => {
            if argv.len() >= 3 {
                let sub = argv[1].as_bytes();
                if sub.eq_ignore_ascii_case(b"STREAM")
                    || sub.eq_ignore_ascii_case(b"GROUPS")
                    || sub.eq_ignore_ascii_case(b"CONSUMERS")
                {
                    return vec![2];
                }
            }
            Vec::new()
        }
        "OBJECT" => {
            if argv.len() >= 3 {
                let sub = argv[1].as_bytes();
                if sub.eq_ignore_ascii_case(b"ENCODING")
                    || sub.eq_ignore_ascii_case(b"REFCOUNT")
                    || sub.eq_ignore_ascii_case(b"IDLETIME")
                    || sub.eq_ignore_ascii_case(b"FREQ")
                {
                    return vec![2];
                }
            }
            Vec::new()
        }
        "MEMORY" => {
            if argv.len() >= 3 && argv[1].as_bytes().eq_ignore_ascii_case(b"USAGE") {
                vec![2]
            } else {
                Vec::new()
            }
        }

        // Two-key commands at argv[1] and argv[2].
        "COPY" | "RENAME" | "RENAMENX" | "LMOVE" | "BLMOVE" | "RPOPLPUSH" | "BRPOPLPUSH"
        | "SMOVE" | "ZRANGESTORE" | "GEOSEARCHSTORE" | "LCS" => {
            if argv.len() >= 3 {
                vec![1, 2]
            } else {
                Vec::new()
            }
        }

        // All trailing arguments argv[1..] are keys.
        "DEL" | "UNLINK" | "EXISTS" | "MGET" | "TOUCH" | "WATCH" | "PFCOUNT" | "PFMERGE"
        | "SDIFF" | "SINTER" | "SUNION" | "SDIFFSTORE" | "SINTERSTORE" | "SUNIONSTORE" => {
            if argv.len() >= 2 {
                (1..argv.len()).collect()
            } else {
                Vec::new()
            }
        }

        // Interleaved <key> <val> pairs starting at argv[1].
        "MSET" | "MSETNX" => {
            if argv.len() >= 3 {
                (1..argv.len()).step_by(2).collect()
            } else {
                Vec::new()
            }
        }

        // MSETEX <numkeys> <k1> <v1> ...
        "MSETEX" => {
            let Some(numkeys) = argv.get(1).and_then(parse_usize_arg) else {
                return Vec::new();
            };
            if numkeys == 0 || argv.len() < 2 + numkeys.saturating_mul(2) {
                return Vec::new();
            }
            (0..numkeys).map(|i| 2 + i * 2).collect()
        }

        // Script commands: <cmd> <script/sha/fn> <numkeys> <key1>...
        "EVAL" | "EVAL_RO" | "EVALSHA" | "EVALSHA_RO" | "FCALL" | "FCALL_RO" => {
            let Some(numkeys) = argv.get(2).and_then(parse_usize_arg) else {
                return Vec::new();
            };
            if numkeys == 0 || argv.len() < 3 + numkeys {
                return Vec::new();
            }
            (3..3 + numkeys).collect()
        }

        // <cmd> <numkeys> <key1>...
        "ZUNION" | "ZINTER" | "ZDIFF" | "SINTERCARD" | "LMPOP" | "ZMPOP" => {
            let Some(numkeys) = argv.get(1).and_then(parse_usize_arg) else {
                return Vec::new();
            };
            if numkeys == 0 || argv.len() < 2 + numkeys {
                return Vec::new();
            }
            (2..2 + numkeys).collect()
        }

        // <cmd> <timeout> <numkeys> <key1>...
        "BLMPOP" | "BZMPOP" => {
            let Some(numkeys) = argv.get(2).and_then(parse_usize_arg) else {
                return Vec::new();
            };
            if numkeys == 0 || argv.len() < 3 + numkeys {
                return Vec::new();
            }
            (3..3 + numkeys).collect()
        }

        // <cmd> <dest> <numkeys> <key1>...
        "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" => {
            let Some(numkeys) = argv.get(2).and_then(parse_usize_arg) else {
                return Vec::new();
            };
            if argv.len() < 3 + numkeys {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(1 + numkeys);
            out.push(1);
            out.extend(3..3 + numkeys);
            out
        }

        // Blocking pop: <cmd> <key1> [<key2>...] <timeout>
        "BLPOP" | "BRPOP" | "BZPOPMIN" | "BZPOPMAX" => {
            if argv.len() >= 3 {
                (1..argv.len() - 1).collect()
            } else {
                Vec::new()
            }
        }

        // BITOP <op> <destkey> <srckey>...
        "BITOP" => {
            if argv.len() >= 3 {
                (2..argv.len()).collect()
            } else {
                Vec::new()
            }
        }

        // Stream read: XREAD [COUNT n] [BLOCK ms] STREAMS k1 ... id1 ...
        //              XREADGROUP GROUP g c [COUNT n] [BLOCK ms] [NOACK] STREAMS k1 ... id1 ...
        "XREAD" | "XREADGROUP" => {
            let mut idx = 1usize;
            while idx < argv.len() {
                let tok = argv[idx].as_bytes();
                if tok.eq_ignore_ascii_case(b"STREAMS") {
                    let rem = argv.len().saturating_sub(idx + 1);
                    if rem < 2 || !rem.is_multiple_of(2) {
                        return Vec::new();
                    }
                    let nkeys = rem / 2;
                    return (idx + 1..idx + 1 + nkeys).collect();
                } else if tok.eq_ignore_ascii_case(b"GROUP") {
                    idx += 3;
                } else if tok.eq_ignore_ascii_case(b"COUNT") || tok.eq_ignore_ascii_case(b"BLOCK") {
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            Vec::new()
        }

        // SORT key [BY pat] [LIMIT off cnt] [GET pat]... [ASC|DESC] [ALPHA] [STORE dst]
        "SORT" => {
            if argv.len() < 2 {
                return Vec::new();
            }
            let mut store_dst_idx: Option<usize> = None;
            let mut idx = 2usize;
            while idx < argv.len() {
                let tok = argv[idx].as_bytes();
                if tok.eq_ignore_ascii_case(b"BY") || tok.eq_ignore_ascii_case(b"GET") {
                    idx += 2;
                } else if tok.eq_ignore_ascii_case(b"LIMIT") {
                    idx += 3;
                } else if tok.eq_ignore_ascii_case(b"STORE") {
                    if idx + 1 < argv.len() {
                        store_dst_idx = Some(idx + 1);
                    }
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            match store_dst_idx {
                Some(dst_idx) => vec![1, dst_idx],
                None => vec![1],
            }
        }

        // Keyless or unrecognized commands.
        _ => Vec::new(),
    }
}

/// Classifies `argv` as keyless, single-slot, or cross-slot using [`extract_cmd_key_indices`].
pub fn classify_cmd_slot(argv: &[ByteStr]) -> CmdSlotKind {
    let key_indices = extract_cmd_key_indices(argv);
    if key_indices.is_empty() {
        return CmdSlotKind::Keyless;
    }
    match uniform_slot(key_indices.into_iter().map(|i| argv[i].as_bytes())) {
        Some(s) => CmdSlotKind::SingleSlot(s),
        None => CmdSlotKind::CrossSlot,
    }
}

/// Extracts the single Valkey Cluster hash slot for standard commands.
///
/// Returns `None` for keyless commands (`PING`, `FLUSHDB`, `WAIT`, `SCAN`, `MULTI`,
/// `EXEC`, etc.) or multi-key commands whose keys span multiple slots.
pub fn compute_cmd_slot(argv: &[ByteStr]) -> Option<u16> {
    match classify_cmd_slot(argv) {
        CmdSlotKind::SingleSlot(s) => Some(s),
        CmdSlotKind::Keyless | CmdSlotKind::CrossSlot => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bs(items: &[&str]) -> Vec<ByteStr> {
        items.iter().map(|&s| ByteStr::from(s)).collect()
    }

    #[test]
    fn crc16_matches_xmodem_test_vector() {
        assert_eq!(crc16(b"123456789"), 0x31C3);
        assert_eq!(crc16(b""), 0x0000);
    }

    #[test]
    fn key_hash_slot_follows_valkey_brace_rules() {
        // Basic hash tag extraction.
        assert_eq!(
            key_hash_slot(b"{user1000}.following"),
            key_hash_slot(b"user1000")
        );
        assert_eq!(
            key_hash_slot(b"{user1000}.followers"),
            key_hash_slot(b"user1000")
        );
        // Only the first `{` and first `}` after it count.
        assert_eq!(key_hash_slot(b"foo{{bar}}zap"), key_hash_slot(b"{bar"));
        assert_eq!(key_hash_slot(b"foo{bar}{zap}"), key_hash_slot(b"bar"));
        // Empty `{}` hashes the entire key.
        assert_eq!(key_hash_slot(b"foo{}bar"), crc16(b"foo{}bar") & 0x3FFF);
        // Unclosed `{` hashes the entire key.
        assert_eq!(key_hash_slot(b"foo{bar"), crc16(b"foo{bar") & 0x3FFF);
        // `}` before `{` is ignored.
        assert_eq!(key_hash_slot(b"a}b{tag}c"), key_hash_slot(b"tag"));
    }

    #[test]
    fn hash_tag_table_covers_all_16384_slots_deterministically() {
        let table = HashTagTable::global();
        for slot in 0..NUM_HASH_SLOTS as u16 {
            let tag = table.tag_for_slot(slot);
            assert_eq!(tag.len(), 3);
            assert!(tag.bytes().all(|b| b.is_ascii_alphanumeric()));
            let key = format!("{{{tag}}}:k:0");
            assert_eq!(key_hash_slot(key.as_bytes()), slot);
        }
    }

    #[test]
    fn compute_cmd_slot_covers_single_multi_eval_and_keyless() {
        let tag = HashTagTable::global().tag_for_slot(42);
        let k1 = format!("{{{tag}}}:a");
        let k2 = format!("{{{tag}}}:b");
        let other = format!("{{{}}}:c", HashTagTable::global().tag_for_slot(43));

        assert_eq!(compute_cmd_slot(&bs(&["set", &k1, "v"])), Some(42));
        assert_eq!(compute_cmd_slot(&bs(&["MGET", &k1, &k2])), Some(42));
        assert_eq!(compute_cmd_slot(&bs(&["MGET", &k1, &other])), None);
        assert_eq!(
            compute_cmd_slot(&bs(&["MSET", &k1, "1", &k2, "2"])),
            Some(42)
        );
        assert_eq!(
            compute_cmd_slot(&bs(&["MSET", &k1, "1", &other, "2"])),
            None
        );
        assert_eq!(compute_cmd_slot(&bs(&["COPY", &k1, &k2])), Some(42));
        assert_eq!(
            compute_cmd_slot(&bs(&["LMOVE", &k1, &k2, "LEFT", "RIGHT"])),
            Some(42)
        );
        assert_eq!(compute_cmd_slot(&bs(&["SUNIONSTORE", &k1, &k2])), Some(42));
        assert_eq!(
            compute_cmd_slot(&bs(&["EVAL", "return 1", "2", &k1, &k2, "arg1"])),
            Some(42)
        );
        assert_eq!(
            compute_cmd_slot(&bs(&["EVAL_RO", "return 1", "2", &k1, &other])),
            None
        );
        assert_eq!(compute_cmd_slot(&bs(&["EVAL", "return 1", "0"])), None);
        assert_eq!(
            compute_cmd_slot(&bs(&["ZUNIONSTORE", &k1, "1", &k2])),
            Some(42)
        );

        for keyless in [
            vec!["PING"],
            vec!["FLUSHDB"],
            vec!["FLUSHALL"],
            vec!["SWAPDB", "0", "1"],
            vec!["WAIT", "1", "100"],
            vec!["WAITAOF", "1", "0", "100"],
            vec!["BGSAVE"],
            vec!["BGREWRITEAOF"],
            vec!["SCAN", "0"],
            vec!["INFO", "server"],
            vec!["MULTI"],
            vec!["EXEC"],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&keyless)),
                None,
                "expected None for {keyless:?}"
            );
        }
    }

    #[test]
    fn compute_cmd_slot_covers_all_12_hash_field_expiration_commands() {
        let tag = HashTagTable::global().tag_for_slot(137);
        let hk = format!("{{{tag}}}:h:0");

        let cmds: &[Vec<&str>] = &[
            vec!["HEXPIRE", &hk, "5", "FIELDS", "1", "f0"],
            vec!["HPEXPIRE", &hk, "2500", "NX", "FIELDS", "1", "f0"],
            vec!["HEXPIREAT", &hk, "946684920", "FIELDS", "1", "f0"],
            vec!["HPEXPIREAT", &hk, "946684920000", "GT", "FIELDS", "1", "f0"],
            vec!["HPERSIST", &hk, "FIELDS", "1", "f0"],
            vec!["HTTL", &hk, "FIELDS", "1", "f0"],
            vec!["HPTTL", &hk, "FIELDS", "1", "f0"],
            vec!["HEXPIRETIME", &hk, "FIELDS", "1", "f0"],
            vec!["HPEXPIRETIME", &hk, "FIELDS", "1", "f0"],
            vec!["HSETEX", &hk, "EX", "10", "FIELDS", "1", "f0", "v0"],
            vec!["HGETEX", &hk, "PERSIST", "FIELDS", "1", "f0"],
            vec!["HGETDEL", &hk, "FIELDS", "1", "f0"],
        ];
        for argv in cmds {
            assert_eq!(
                compute_cmd_slot(&bs(argv)),
                Some(137),
                "expected slot 137 for {argv:?}"
            );
        }
    }

    #[test]
    fn compute_cmd_slot_covers_lua_scripts_and_valkey_functions() {
        let tag = HashTagTable::global().tag_for_slot(255);
        let k1 = format!("{{{tag}}}:s:0");
        let k2 = format!("{{{tag}}}:h:0");
        let k3 = format!("{{{tag}}}:l:0");
        let other = format!("{{{}}}:s:1", HashTagTable::global().tag_for_slot(256));
        let sha = "e7734d67e2c36722ea2f59b9e0a7880a7cad3cb4";

        // Same-slot script & function invocations return the uniform slot.
        for argv in [
            vec!["EVAL", "return 1", "1", &k1, "arg1"],
            vec!["EVALSHA", sha, "2", &k1, &k2],
            vec!["EVAL_RO", "return 1", "2", &k1, &k2],
            vec!["EVALSHA_RO", sha, "2", &k1, &k2],
            vec![
                "FCALL",
                "dst_multi_rmw",
                "3",
                &k1,
                &k2,
                &k3,
                "v1",
                "f0",
                "v2",
            ],
            vec!["FCALL_RO", "dst_ro_get2", "2", &k1, &k2],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&argv)),
                Some(255),
                "expected slot 255 for {argv:?}"
            );
        }

        // Cross-slot, zero-key, truncated, and keyless management commands return None.
        for argv in [
            vec!["EVALSHA", sha, "2", &k1, &other],
            vec!["EVALSHA_RO", sha, "2", &k1, &other],
            vec!["FCALL", "dst_partial_err", "2", &k1, &other, "v1"],
            vec!["FCALL_RO", "dst_ro_get2", "2", &k1, &other],
            vec!["FCALL", "dst_get_set", "0"],
            vec!["FCALL", "dst_get_set", "2", &k1],
            vec!["FUNCTION", "LOAD", "REPLACE", "#!lua name=dstlib\n"],
            vec!["FUNCTION", "DELETE", "dsttmp"],
            vec!["FUNCTION", "FLUSH", "SYNC"],
            vec!["FUNCTION", "FLUSH", "ASYNC"],
            vec!["FUNCTION", "LIST", "WITHCODE"],
            vec!["SCRIPT", "LOAD", "return 1"],
            vec!["SCRIPT", "FLUSH"],
            vec!["SCRIPT", "FLUSH", "SYNC"],
            vec!["SCRIPT", "EXISTS", sha],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&argv)),
                None,
                "expected None for {argv:?}"
            );
        }
    }

    #[test]
    fn compute_cmd_slot_covers_all_8_blocking_commands_and_client_pause() {
        let tag = HashTagTable::global().tag_for_slot(512);
        let k1 = format!("{{{tag}}}:l:0");
        let k2 = format!("{{{tag}}}:l:1");
        let other = format!("{{{}}}:l:2", HashTagTable::global().tag_for_slot(513));

        for argv in [
            vec!["BLPOP", &k1, "0.5"],
            vec!["BLPOP", &k1, &k2, "1"],
            vec!["BRPOP", &k1, &k2, "0.3"],
            vec!["BLMOVE", &k1, &k2, "LEFT", "RIGHT", "0.5"],
            vec!["BZPOPMIN", &k1, "0.5"],
            vec!["BZPOPMIN", &k1, &k2, "1"],
            vec!["BZPOPMAX", &k1, &k2, "0.5"],
            vec!["BZMPOP", "0.5", "1", &k1, "MIN", "COUNT", "2"],
            vec!["BZMPOP", "0.5", "2", &k1, &k2, "MAX"],
            vec!["XREAD", "COUNT", "2", "BLOCK", "500", "STREAMS", &k1, "$"],
            vec!["XREAD", "BLOCK", "300", "STREAMS", &k1, &k2, "0-0", "$"],
            vec![
                "XREADGROUP",
                "GROUP",
                "g1",
                "c1",
                "COUNT",
                "2",
                "BLOCK",
                "500",
                "STREAMS",
                &k1,
                ">",
            ],
            vec![
                "XREADGROUP",
                "GROUP",
                "STREAMS",
                "c1",
                "NOACK",
                "BLOCK",
                "300",
                "STREAMS",
                &k1,
                &k2,
                ">",
                ">",
            ],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&argv)),
                Some(512),
                "expected slot 512 for {argv:?}"
            );
        }

        for argv in [
            vec!["BLPOP", &k1, &other, "0.5"],
            vec!["BLMOVE", &k1, &other, "LEFT", "RIGHT", "0.5"],
            vec!["BZPOPMIN", &k1, &other, "0.5"],
            vec!["BZMPOP", "0.5", "2", &k1, &other, "MIN"],
            vec!["XREAD", "BLOCK", "500", "STREAMS", &k1, &other, "$", "$"],
            vec!["XREAD", "BLOCK", "500", "STREAMS", &k1],
            vec![
                "XREADGROUP",
                "GROUP",
                "g1",
                "c1",
                "BLOCK",
                "500",
                "STREAMS",
                &k1,
                &other,
                ">",
                ">",
            ],
            vec!["CLIENT", "PAUSE", "500", "WRITE"],
            vec!["CLIENT", "PAUSE", "500", "ALL"],
            vec!["CLIENT", "UNPAUSE"],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&argv)),
                None,
                "expected None for {argv:?}"
            );
        }
    }

    #[test]
    fn compute_cmd_slot_covers_m5_extended_types_and_serialization() {
        let table = HashTagTable::new();
        let t1 = table.tag_for_slot(1024);
        let t2 = table.tag_for_slot(2048);
        let k1 = format!("{{{t1}}}:a");
        let k2 = format!("{{{t1}}}:b");
        let k3 = format!("{{{t1}}}:c");
        let other = format!("{{{t2}}}:x");

        for argv in [
            vec!["SETBIT", &k1, "12", "1"],
            vec!["GETBIT", &k1, "12"],
            vec!["BITCOUNT", &k1, "0", "8", "BIT"],
            vec!["BITPOS", &k1, "1", "0", "4"],
            vec!["BITOP", "AND", &k1, &k2, &k3],
            vec!["BITOP", "NOT", &k1, &k2],
            vec![
                "BITFIELD", &k1, "OVERFLOW", "SAT", "INCRBY", "u8", "#0", "5",
            ],
            vec!["BITFIELD_RO", &k1, "GET", "u8", "#0"],
            vec!["GEOADD", &k1, "-122.4194", "37.7749", "m0"],
            vec!["GEODIST", &k1, "m0", "m1", "km"],
            vec!["GEOPOS", &k1, "m0"],
            vec!["GEOHASH", &k1, "m0"],
            vec![
                "GEOSEARCH",
                &k1,
                "FROMMEMBER",
                "m0",
                "BYRADIUS",
                "50",
                "km",
                "ASC",
            ],
            vec![
                "GEOSEARCHSTORE",
                &k1,
                &k2,
                "FROMMEMBER",
                "m0",
                "BYRADIUS",
                "50",
                "km",
                "STOREDIST",
            ],
            vec!["PFADD", &k1, "e0", "e1"],
            vec!["PFCOUNT", &k1],
            vec!["PFCOUNT", &k1, &k2],
            vec!["PFMERGE", &k1, &k2, &k3],
            vec!["DUMP", &k1],
            vec!["RESTORE", &k1, "0", "__DUMP_PAYLOAD__", "REPLACE"],
            vec!["COPY", &k1, &k2, "REPLACE"],
            vec!["SORT", &k1, "ALPHA", "DESC", "LIMIT", "0", "5"],
            vec!["SORT", &k1, "ALPHA", "LIMIT", "0", "5", "STORE", &k2],
            vec!["SORT_RO", &k1, "ASC", "LIMIT", "0", "5"],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&argv)),
                Some(1024),
                "expected slot 1024 for {argv:?}"
            );
        }

        for argv in [
            vec!["BITOP", "OR", &k1, &other],
            vec!["PFCOUNT", &k1, &other],
            vec!["PFMERGE", &k1, &other],
            vec![
                "GEOSEARCHSTORE",
                &k1,
                &other,
                "FROMMEMBER",
                "m0",
                "BYRADIUS",
                "50",
                "km",
            ],
            vec!["COPY", &k1, &other, "REPLACE"],
            vec!["SORT", &k1, "ALPHA", "STORE", &other],
        ] {
            assert_eq!(
                compute_cmd_slot(&bs(&argv)),
                None,
                "expected None for cross-slot {argv:?}"
            );
        }
    }

    #[test]
    fn extract_cmd_key_indices_and_classify_cmd_slot_cover_all_shapes() {
        let table = HashTagTable::global();
        let t1 = table.tag_for_slot(777);
        let t2 = table.tag_for_slot(778);
        let k1 = format!("{{{t1}}}:a");
        let k2 = format!("{{{t1}}}:b");
        let k3 = format!("{{{t1}}}:c");
        let other = format!("{{{t2}}}:z");

        assert_eq!(extract_cmd_key_indices(&bs(&["SET", &k1, "v"])), vec![1]);
        assert_eq!(
            extract_cmd_key_indices(&bs(&["XGROUP", "CREATE", &k1, "g1", "0", "MKSTREAM"])),
            vec![2]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["MSET", &k1, "v1", &k2, "v2"])),
            vec![1, 3]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["BITOP", "XOR", &k1, &k2, &k3])),
            vec![2, 3, 4]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&[
                "SORT", &k1, "ALPHA", "LIMIT", "0", "4", "STORE", &k2
            ])),
            vec![1, 7]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["SORT", &k1, "DESC", "LIMIT", "0", "4"])),
            vec![1]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["BLPOP", &k1, &k2, "0.5"])),
            vec![1, 2]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["BZMPOP", "0.5", "2", &k1, &k2, "MIN", "COUNT", "2"])),
            vec![3, 4]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["ZUNIONSTORE", &k1, "2", &k2, &k3])),
            vec![1, 3, 4]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&[
                "XREADGROUP",
                "GROUP",
                "g1",
                "c1",
                "COUNT",
                "2",
                "BLOCK",
                "300",
                "STREAMS",
                &k1,
                &k2,
                ">",
                ">"
            ])),
            vec![9, 10]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["PUBLISH", "ch:0", "msg"])),
            Vec::<usize>::new()
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["SPUBLISH", &k1, "msg"])),
            vec![1]
        );

        assert_eq!(
            classify_cmd_slot(&bs(&["PUBLISH", "ch:0", "msg"])),
            CmdSlotKind::Keyless
        );
        assert_eq!(
            classify_cmd_slot(&bs(&["MGET", &k1, &k2])),
            CmdSlotKind::SingleSlot(777)
        );
        assert_eq!(
            classify_cmd_slot(&bs(&["MGET", &k1, &other])),
            CmdSlotKind::CrossSlot
        );
        assert_eq!(
            classify_cmd_slot(&bs(&["XGROUP", "CREATE", &k1, "g1", "0", "MKSTREAM"])),
            CmdSlotKind::SingleSlot(777)
        );
    }
}
