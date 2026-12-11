// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `SORT` and `SORT_RO` command family model matching Valkey 9.2 `src/sort.c`.

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::{
    parse_valkey_i64, DbId, KeyAccess, KvEntry, KvState, KvValue, ModelError, OrderedF64,
    ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug)]
struct ParsedSort<'a> {
    key: &'a [u8],
    desc: bool,
    alpha: bool,
    limit_start: i64,
    limit_count: i64,
    by_pattern: Option<&'a [u8]>,
    dontsort: bool,
    get_patterns: Vec<&'a [u8]>,
    store_key: Option<&'a [u8]>,
}

fn parse_sort_args<'a>(args: &'a [ByteStr], readonly: bool) -> Result<ParsedSort<'a>, ModelError> {
    if args.is_empty() {
        return Err(ModelError::InvalidArity(
            if readonly { "SORT_RO" } else { "SORT" }.into(),
        ));
    }
    let key = args[0].as_bytes();
    let mut desc = false;
    let mut alpha = false;
    let mut limit_start = 0i64;
    let mut limit_count = -1i64;
    let mut by_pattern: Option<&'a [u8]> = None;
    let mut dontsort = false;
    let mut get_patterns: Vec<&'a [u8]> = Vec::new();
    let mut store_key: Option<&'a [u8]> = None;

    let mut j = 1usize;
    while j < args.len() {
        let left = args.len() - j - 1;
        let Some(tok) = args[j].as_str() else {
            return Err(ModelError::InvalidArgument("SORT syntax error".into()));
        };
        if tok.eq_ignore_ascii_case("ASC") {
            desc = false;
            j += 1;
        } else if tok.eq_ignore_ascii_case("DESC") {
            desc = true;
            j += 1;
        } else if tok.eq_ignore_ascii_case("ALPHA") {
            alpha = true;
            j += 1;
        } else if tok.eq_ignore_ascii_case("LIMIT") && left >= 2 {
            limit_start = parse_valkey_i64(args[j + 1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("SORT invalid LIMIT offset".into()))?;
            limit_count = parse_valkey_i64(args[j + 2].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("SORT invalid LIMIT count".into()))?;
            j += 3;
        } else if !readonly && tok.eq_ignore_ascii_case("STORE") && left >= 1 {
            store_key = Some(args[j + 1].as_bytes());
            j += 2;
        } else if tok.eq_ignore_ascii_case("BY") && left >= 1 {
            let pat = args[j + 1].as_bytes();
            by_pattern = Some(pat);
            dontsort = !pat.contains(&b'*');
            j += 2;
        } else if tok.eq_ignore_ascii_case("GET") && left >= 1 {
            get_patterns.push(args[j + 1].as_bytes());
            j += 2;
        } else {
            return Err(ModelError::InvalidArgument("SORT syntax error".into()));
        }
    }

    Ok(ParsedSort {
        key,
        desc,
        alpha,
        limit_start,
        limit_count,
        by_pattern,
        dontsort,
        get_patterns,
        store_key,
    })
}

/// Returns `true` iff a `SORT` command parses cleanly and does NOT have a `STORE` clause.
pub fn sort_is_pure_read(args: &[ByteStr]) -> bool {
    parse_sort_args(args, false).is_ok_and(|p| p.store_key.is_none())
}

/// Returns the destination key of `SORT key ... STORE dst`, if a `STORE` clause is present.
pub(crate) fn parse_sort_store_dst(args: &[ByteStr]) -> Option<&[u8]> {
    parse_sort_args(args, false).ok().and_then(|p| p.store_key)
}

/// Extracts accessed keys for `SORT` / `SORT_RO`.
pub fn extract_sort_keys(cmd_upper: &str, args: &[ByteStr]) -> KeyAccess {
    let readonly = cmd_upper == "SORT_RO";
    let Ok(parsed) = parse_sort_args(args, readonly) else {
        return args
            .first()
            .map(|k| {
                if readonly {
                    KeyAccess::ReadKeys(vec![k.as_bytes().to_vec()])
                } else {
                    KeyAccess::WriteKeys(vec![k.as_bytes().to_vec()])
                }
            })
            .unwrap_or(KeyAccess::Keyless);
    };
    let uses_dynamic_keys = parsed.by_pattern.is_some_and(|p| p.contains(&b'*'))
        || parsed
            .get_patterns
            .iter()
            .any(|p| *p != b"#" && p.contains(&b'*'));
    if uses_dynamic_keys {
        return KeyAccess::AllKeysInDb;
    }
    match parsed.store_key {
        Some(dst) => KeyAccess::WriteKeys(vec![parsed.key.to_vec(), dst.to_vec()]),
        None => KeyAccess::ReadKeys(vec![parsed.key.to_vec()]),
    }
}

/// Port of `lookupKeyByPattern` (`src/sort.c:68`).
fn lookup_key_by_pattern(
    state: &KvState,
    db: DbId,
    pattern: &[u8],
    subst: &[u8],
    wall_range_ms: Option<(i64, i64)>,
) -> Option<Vec<u8>> {
    if pattern == b"#" {
        return Some(subst.to_vec());
    }
    let star_pos = pattern.iter().position(|&b| b == b'*')?;
    let after_star = &pattern[star_pos + 1..];
    let (postfix, field) = if let Some(arrow_rel) = after_star.windows(2).position(|w| w == b"->") {
        let field_bytes = &after_star[arrow_rel + 2..];
        if field_bytes.is_empty() {
            (after_star, None)
        } else {
            (&after_star[..arrow_rel], Some(field_bytes))
        }
    } else {
        (after_star, None)
    };

    let mut key = Vec::with_capacity(star_pos + subst.len() + postfix.len());
    key.extend_from_slice(&pattern[..star_pos]);
    key.extend_from_slice(subst);
    key.extend_from_slice(postfix);

    let entry = state.get(db, &key)?;
    if let Some(wr) = wall_range_ms {
        if !is_plausibly_alive(Some(entry), wr) {
            return None;
        }
    }

    match (&entry.value, field) {
        (KvValue::Hash(h), Some(f)) => {
            let fe = h.get(f)?;
            if let Some(wr) = wall_range_ms {
                if fe.expire_at_ms.is_some_and(|exp| exp < wr.0) {
                    return None;
                }
            }
            Some(fe.value.clone())
        }
        (KvValue::String(s), None) => Some(s.clone()),
        _ => None,
    }
}

fn parse_sort_score(bytes: &[u8]) -> Option<OrderedF64> {
    // Match `valkey_strtod_sds`: skip leading ASCII whitespace, reject trailing garbage and NaN.
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace())?;
    OrderedF64::parse_valkey(&bytes[start..])
}

type SortRow = Vec<Option<Vec<u8>>>;

#[derive(Clone, Debug)]
enum SortResult {
    /// Deterministic output sequence (`None` elements represent missing `GET` lookups).
    Ordered(SortRow),
    /// Contiguous partitions where each `(pool, take_len)` block contains `take_len` rows drawn
    /// without replacement from `pool` (used for unordered `SET` with constant `BY`, and for
    /// read-only `SORT`/`SORT_RO ... ALPHA` where Valkey uses locale-dependent `strcoll`).
    PartitionedUnordered {
        row_width: usize,
        partitions: Vec<(Vec<SortRow>, usize)>,
    },
}

#[derive(Clone, Debug)]
struct SortItem {
    obj: Vec<u8>,
    score: OrderedF64,
    cmpobj: Option<Vec<u8>>,
}

fn build_sort_row(
    state: &KvState,
    db: DbId,
    obj: &[u8],
    get_patterns: &[&[u8]],
    wall_range_ms: Option<(i64, i64)>,
) -> Vec<Option<Vec<u8>>> {
    if get_patterns.is_empty() {
        vec![Some(obj.to_vec())]
    } else {
        get_patterns
            .iter()
            .map(|pat| lookup_key_by_pattern(state, db, pat, obj, wall_range_ms))
            .collect()
    }
}

/// Evaluates `SORT` / `SORT_RO` against `state` assuming `src_entry` is either present (`Some`) or
/// absent (`None`).
fn eval_sort(
    state: &KvState,
    db: DbId,
    src_entry: Option<&KvEntry>,
    parsed: &ParsedSort<'_>,
    wall_range_ms: Option<(i64, i64)>,
) -> Result<SortResult, ModelError> {
    let (mut elements, is_set) = match src_entry {
        None => (Vec::new(), false),
        Some(KvEntry {
            value: KvValue::List(l),
            ..
        }) => (l.iter().cloned().collect(), false),
        Some(KvEntry {
            value: KvValue::Set(s),
            ..
        }) => (s.iter().cloned().collect(), true),
        Some(KvEntry {
            value: KvValue::ZSet(z),
            ..
        }) => (z.ordered().iter().map(|(_, m)| m.clone()).collect(), false),
        Some(_) => return Err(ModelError::WrongType),
    };

    let mut dontsort = parsed.dontsort;
    let mut alpha = parsed.alpha;
    let mut by_pattern = parsed.by_pattern;

    // `src/sort.c:319`: sorting a set with constant BY + STORE forces ALPHA sort for replication.
    if dontsort && is_set && parsed.store_key.is_some() {
        dontsort = false;
        alpha = true;
        by_pattern = None;
    }

    let vectorlen = elements.len() as i64;
    let mut start = parsed.limit_start.clamp(0, vectorlen);
    let limit_count = parsed.limit_count.clamp(-1, vectorlen);
    let mut end = if limit_count < 0 {
        vectorlen - 1
    } else {
        start + limit_count - 1
    };
    if start >= vectorlen {
        start = vectorlen - 1;
        end = vectorlen - 2;
    }
    if end >= vectorlen {
        end = vectorlen - 1;
    }

    let slice_len = if end >= start {
        (end - start + 1) as usize
    } else {
        0
    };
    let row_width = parsed.get_patterns.len().max(1);

    if dontsort && is_set && parsed.store_key.is_none() {
        let pool: Vec<Vec<Option<Vec<u8>>>> = elements
            .iter()
            .map(|obj| build_sort_row(state, db, obj, &parsed.get_patterns, wall_range_ms))
            .collect();
        return Ok(SortResult::PartitionedUnordered {
            row_width,
            partitions: vec![(pool, slice_len)],
        });
    }

    // `src/sort.c:174-189`: read-only `SORT`/`SORT_RO ... ALPHA` uses `strcoll()` / `LC_COLLATE`
    // (whereas `SORT ... ALPHA ... STORE` uses binary `compareStringObjects()` for replication
    // determinism). Verify exact multiset membership + `GET` values + locale-independent
    // NULL-vs-non-NULL `BY` partition boundaries across all host locales.
    if !dontsort && alpha && parsed.store_key.is_none() {
        let slice_start = if slice_len == 0 { 0 } else { start as usize };
        let slice_end_excl = slice_start + slice_len;
        if let Some(pat) = by_pattern {
            let mut null_pool = Vec::new();
            let mut non_null_pool = Vec::new();
            for obj in &elements {
                let by_val = lookup_key_by_pattern(state, db, pat, obj, wall_range_ms);
                let row = build_sort_row(state, db, obj, &parsed.get_patterns, wall_range_ms);
                if by_val.is_none() {
                    null_pool.push(row);
                } else {
                    non_null_pool.push(row);
                }
            }
            let (first_pool, second_pool) = if parsed.desc {
                (non_null_pool, null_pool)
            } else {
                (null_pool, non_null_pool)
            };
            let first_len = first_pool.len();
            let first_take = slice_end_excl
                .min(first_len)
                .saturating_sub(slice_start.min(first_len));
            let second_take = slice_len - first_take;
            let mut partitions = Vec::new();
            if first_take > 0 {
                partitions.push((first_pool, first_take));
            }
            if second_take > 0 {
                partitions.push((second_pool, second_take));
            }
            return Ok(SortResult::PartitionedUnordered {
                row_width,
                partitions,
            });
        } else {
            let pool: Vec<Vec<Option<Vec<u8>>>> = elements
                .iter()
                .map(|obj| build_sort_row(state, db, obj, &parsed.get_patterns, wall_range_ms))
                .collect();
            return Ok(SortResult::PartitionedUnordered {
                row_width,
                partitions: vec![(pool, slice_len)],
            });
        }
    }

    let ordered_objs: Vec<Vec<u8>> = if dontsort {
        if parsed.desc {
            elements.reverse();
        }
        if slice_len == 0 {
            Vec::new()
        } else {
            elements[start as usize..=end as usize].to_vec()
        }
    } else {
        let mut vec_items = Vec::with_capacity(elements.len());
        for obj in elements {
            let by_val_opt = match by_pattern {
                Some(pat) => lookup_key_by_pattern(state, db, pat, &obj, wall_range_ms),
                None => Some(obj.clone()),
            };
            let mut score = OrderedF64::new(0.0).unwrap();
            let mut cmpobj = None;
            if let Some(by_val) = by_val_opt {
                if alpha {
                    if by_pattern.is_some() {
                        cmpobj = Some(by_val);
                    }
                } else {
                    score = parse_sort_score(&by_val).ok_or_else(|| {
                        ModelError::InvalidArgument(
                            "One or more scores can't be converted into double".into(),
                        )
                    })?;
                }
            }
            vec_items.push(SortItem { obj, score, cmpobj });
        }

        let has_by = by_pattern.is_some();
        let desc = parsed.desc;
        vec_items.sort_by(|a, b| {
            let cmp = if !alpha {
                a.score.cmp(&b.score).then_with(|| a.obj.cmp(&b.obj))
            } else if has_by {
                match (&a.cmpobj, &b.cmpobj) {
                    (None, None) => Ordering::Equal,
                    (None, Some(_)) => Ordering::Less,
                    (Some(_), None) => Ordering::Greater,
                    (Some(ca), Some(cb)) => ca.cmp(cb),
                }
            } else {
                a.obj.cmp(&b.obj)
            };
            if desc {
                cmp.reverse()
            } else {
                cmp
            }
        });

        if slice_len == 0 {
            Vec::new()
        } else {
            vec_items[start as usize..=end as usize]
                .iter()
                .map(|it| it.obj.clone())
                .collect()
        }
    };

    let mut out = Vec::new();
    for obj in &ordered_objs {
        if parsed.get_patterns.is_empty() {
            out.push(Some(obj.clone()));
        } else {
            for pat in &parsed.get_patterns {
                out.push(lookup_key_by_pattern(state, db, pat, obj, wall_range_ms));
            }
        }
    }
    Ok(SortResult::Ordered(out))
}

/// Applies a propagated `SORT ... STORE dst` command onto `state`.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    let parsed = parse_sort_args(args, false)?;
    let Some(dst) = parsed.store_key else {
        return Ok(vec![parsed.key.to_vec()]);
    };
    let src_entry = state.get(db, parsed.key);
    let SortResult::Ordered(items) = eval_sort(state, db, src_entry, &parsed, None)? else {
        return Err(ModelError::InvalidArgument(
            "unexpected unordered SORT STORE result".into(),
        ));
    };
    if items.is_empty() {
        state.remove_entry(db, dst);
    } else {
        // `src/sort.c:574`: missing `GET` lookups store empty string `""` in `STORE` list.
        let list: VecDeque<Vec<u8>> = items.into_iter().map(Option::unwrap_or_default).collect();
        state.set_value(db, dst.to_vec(), KvValue::List(list), None);
    }
    Ok(vec![parsed.key.to_vec(), dst.to_vec()])
}

fn check_sort_array(result: &SortResult, elements: &[RespValue]) -> bool {
    match result {
        SortResult::Ordered(expected) => {
            if elements.len() != expected.len() {
                return false;
            }
            elements
                .iter()
                .zip(expected.iter())
                .all(|(got, exp)| match exp {
                    None => got.is_nil(),
                    Some(b) => got
                        .as_bulk()
                        .is_some_and(|gb| gb.as_bytes() == b.as_slice()),
                })
        }
        SortResult::PartitionedUnordered {
            row_width,
            partitions,
        } => {
            let total_rows: usize = partitions.iter().map(|(_, take)| *take).sum();
            if elements.len() != total_rows * row_width {
                return false;
            }
            let mut elem_pos = 0usize;
            for (pool, take) in partitions {
                let mut avail: BTreeMap<&[Option<Vec<u8>>], usize> = BTreeMap::new();
                for row in pool {
                    *avail.entry(row.as_slice()).or_insert(0) += 1;
                }
                let block_end = elem_pos + take * row_width;
                for chunk in elements[elem_pos..block_end].chunks_exact(*row_width) {
                    let mut row: Vec<Option<Vec<u8>>> = Vec::with_capacity(*row_width);
                    for v in chunk {
                        if v.is_nil() {
                            row.push(None);
                        } else if let Some(b) = v.as_bulk() {
                            row.push(Some(b.as_bytes().to_vec()));
                        } else {
                            return false;
                        }
                    }
                    let Some(cnt) = avail.get_mut(row.as_slice()) else {
                        return false;
                    };
                    if *cnt == 0 {
                        return false;
                    }
                    *cnt -= 1;
                }
                elem_pos = block_end;
            }
            true
        }
    }
}

/// Validates read-only `SORT` (without `STORE`) and `SORT_RO` replies.
pub fn check_read_reply(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let readonly = cmd_upper == "SORT_RO";
    let Ok(parsed) = parse_sort_args(args, readonly) else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: failed to parse args"));
    };
    let RespValue::Array { elements } = reply else {
        return ReplyMatch::Mismatch(format!("{cmd_upper}: expected Array, got {reply:?}"));
    };
    let entry = state.get(db, parsed.key);
    let ok_absent = is_plausibly_expired(entry, wall_range_ms) && elements.is_empty();
    let ok_alive = is_plausibly_alive(entry, wall_range_ms)
        && eval_sort(state, db, entry, &parsed, Some(wall_range_ms))
            .is_ok_and(|res| check_sort_array(&res, elements));
    if ok_alive || ok_absent {
        ReplyMatch::Match
    } else {
        ReplyMatch::Mismatch(format!(
            "{cmd_upper}: reply {elements:?} does not match state"
        ))
    }
}

/// Validates mutated `SORT ... STORE dst` replies.
pub fn check_write_reply(
    prev_state: &KvState,
    _next_state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> ReplyMatch {
    let Ok(parsed) = parse_sort_args(args, false) else {
        return ReplyMatch::Mismatch("SORT: failed to parse args".into());
    };
    if parsed.store_key.is_none() {
        return check_read_reply(prev_state, db, "SORT", args, reply, wall_range_ms);
    }
    let Some(got) = reply.as_int() else {
        return ReplyMatch::Mismatch(format!("SORT STORE: expected Int, got {reply:?}"));
    };
    let entry = prev_state.get(db, parsed.key);
    let ok_absent = is_plausibly_expired(entry, wall_range_ms) && got == 0;
    let ok_alive = is_plausibly_alive(entry, wall_range_ms)
        && eval_sort(prev_state, db, entry, &parsed, Some(wall_range_ms)).is_ok_and(
            |res| matches!(res, SortResult::Ordered(items) if items.len() as i64 == got),
        );
    if ok_alive || ok_absent {
        ReplyMatch::Match
    } else {
        ReplyMatch::Mismatch(format!("SORT STORE: got {got}, does not match pre-state"))
    }
}

/// Validates unpropagated `SORT ... STORE dst` no-op replies (0 output items and `dst` absent).
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    let Ok(parsed) = parse_sort_args(args, false) else {
        return false;
    };
    let Some(dst) = parsed.store_key else {
        return check_read_reply(state, db, "SORT", args, reply, wall_range_ms).is_match();
    };
    if reply.as_int() != Some(0) {
        return false;
    }
    if !is_plausibly_expired(state.get(db, dst), wall_range_ms) {
        return false;
    }
    let entry = state.get(db, parsed.key);
    let ok_absent = is_plausibly_expired(entry, wall_range_ms);
    let ok_empty = is_plausibly_alive(entry, wall_range_ms)
        && eval_sort(state, db, entry, &parsed, Some(wall_range_ms))
            .is_ok_and(|res| matches!(res, SortResult::Ordered(items) if items.is_empty()));
    ok_absent || ok_empty
}

/// Returns `true` if `-WRONGTYPE` is justified for `SORT`/`SORT_RO`
/// (plausibly alive key whose type is not `list`, `set`, or `zset`).
pub fn is_valid_wrongtype(
    state: &KvState,
    db: DbId,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let Some(key) = args.first().map(ByteStr::as_bytes) else {
        return false;
    };
    let entry = state.get(db, key);
    is_plausibly_alive(entry, wall_range_ms)
        && !matches!(
            &entry.unwrap().value,
            KvValue::List(_) | KvValue::Set(_) | KvValue::ZSet(_)
        )
}

/// Returns `true` if `-ERR` is justified for `SORT`/`SORT_RO` (syntax error or non-numeric score).
pub fn is_valid_err(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    let readonly = cmd_upper == "SORT_RO";
    let Ok(parsed) = parse_sort_args(args, readonly) else {
        return true;
    };
    let entry = state.get(db, parsed.key);
    is_plausibly_alive(entry, wall_range_ms)
        && matches!(
            eval_sort(state, db, entry, &parsed, Some(wall_range_ms)),
            Err(ModelError::InvalidArgument(_))
        )
}
