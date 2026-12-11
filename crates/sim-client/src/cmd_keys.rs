// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Valkey command key-position extraction (`COMMAND` key specs), used by dynamic
//! `MULTI/EXEC` (`WATCH` key picking) and dynamic `EVAL` / `EVAL_RO` (`KEYS[]` packing).

use dst_schema::ByteStr;

fn parse_usize_arg(arg: &ByteStr) -> Option<usize> {
    arg.as_str()?.parse::<usize>().ok()
}

/// Returns the sorted argument indices (`>= 1`, into `argv`) that represent Valkey keys
/// (or sharded Pub/Sub channels for `SPUBLISH`), matching Valkey's `COMMAND` key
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

#[cfg(test)]
mod tests {
    use super::*;

    fn bs(items: &[&str]) -> Vec<ByteStr> {
        items.iter().map(|&s| ByteStr::from(s)).collect()
    }

    #[test]
    fn extract_cmd_key_indices_covers_all_shapes() {
        assert_eq!(extract_cmd_key_indices(&bs(&["SET", "k:a", "v"])), vec![1]);
        assert_eq!(
            extract_cmd_key_indices(&bs(&["XGROUP", "CREATE", "k:a", "g1", "0", "MKSTREAM"])),
            vec![2]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["MSET", "k:a", "v1", "k:b", "v2"])),
            vec![1, 3]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["BITOP", "XOR", "k:a", "k:b", "k:c"])),
            vec![2, 3, 4]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&[
                "SORT", "k:a", "ALPHA", "LIMIT", "0", "4", "STORE", "k:b"
            ])),
            vec![1, 7]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["SORT", "k:a", "DESC", "LIMIT", "0", "4"])),
            vec![1]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["BLPOP", "k:a", "k:b", "0.5"])),
            vec![1, 2]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&[
                "BZMPOP", "0.5", "2", "k:a", "k:b", "MIN", "COUNT", "2"
            ])),
            vec![3, 4]
        );
        assert_eq!(
            extract_cmd_key_indices(&bs(&["ZUNIONSTORE", "k:a", "2", "k:b", "k:c"])),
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
                "k:a",
                "k:b",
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
            extract_cmd_key_indices(&bs(&["SPUBLISH", "k:a", "msg"])),
            vec![1]
        );
    }
}
