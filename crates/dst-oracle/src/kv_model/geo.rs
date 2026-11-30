// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Geospatial command family model (`GEOADD`, `GEODIST`, `GEOPOS`, `GEOHASH`, `GEOSEARCH`,
//! `GEOSEARCHSTORE`) backed by `KvValue::ZSet`, matching Valkey 9.2
//! `src/geo.c`, `src/geohash.c`, and `src/geohash_helper.c`.

use super::expiry::{is_plausibly_alive, is_plausibly_expired};
use super::zset::ZSetModel;
use super::{
    parse_valkey_i64, resp_as_ordered_f64, DbId, KvEntry, KvState, KvValue, ModelError, OrderedF64,
    ReplyMatch,
};
use dst_schema::{ByteStr, RespValue};
use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::PI;

pub const GEO_STEP_MAX: u8 = 26;
pub const GEO_LAT_MIN: f64 = -85.05112878;
pub const GEO_LAT_MAX: f64 = 85.05112878;
pub const GEO_LONG_MIN: f64 = -180.0;
pub const GEO_LONG_MAX: f64 = 180.0;

/// Earth's quadratic mean radius for WGS-84 (`src/geohash_helper.c:50`).
pub const EARTH_RADIUS_IN_METERS: f64 = 6_372_797.560_856;
const MERCATOR_MAX: f64 = 20_037_726.37;
const D_R: f64 = PI / 180.0;
const GEO_ALPHABET: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GeoHashBits {
    pub bits: u64,
    pub step: u8,
}

impl GeoHashBits {
    fn is_zero(self) -> bool {
        self.bits == 0 && self.step == 0
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct GeoHashRange {
    min: f64,
    max: f64,
}

impl GeoHashRange {
    fn is_zero(self) -> bool {
        self.min == 0.0 && self.max == 0.0
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct GeoHashArea {
    longitude: GeoHashRange,
    latitude: GeoHashRange,
}

#[derive(Clone, Copy, Debug, Default)]
struct GeoHashNeighbors {
    north: GeoHashBits,
    east: GeoHashBits,
    west: GeoHashBits,
    south: GeoHashBits,
    north_east: GeoHashBits,
    south_east: GeoHashBits,
    north_west: GeoHashBits,
    south_west: GeoHashBits,
}

#[derive(Clone, Copy, Debug, Default)]
struct GeoHashRadius {
    hash: GeoHashBits,
    neighbors: GeoHashNeighbors,
}

#[inline]
fn deg_rad(ang: f64) -> f64 {
    ang * D_R
}

#[inline]
fn rad_deg(ang: f64) -> f64 {
    ang / D_R
}

/// Exact port of `interleave64` (`src/geohash.c:52`).
fn interleave64(xlo: u32, ylo: u32) -> u64 {
    const B: [u64; 5] = [
        0x5555_5555_5555_5555,
        0x3333_3333_3333_3333,
        0x0F0F_0F0F_0F0F_0F0F,
        0x00FF_00FF_00FF_00FF,
        0x0000_FFFF_0000_FFFF,
    ];
    const S: [u32; 5] = [1, 2, 4, 8, 16];

    let mut x = xlo as u64;
    let mut y = ylo as u64;

    x = (x | (x << S[4])) & B[4];
    y = (y | (y << S[4])) & B[4];

    x = (x | (x << S[3])) & B[3];
    y = (y | (y << S[3])) & B[3];

    x = (x | (x << S[2])) & B[2];
    y = (y | (y << S[2])) & B[2];

    x = (x | (x << S[1])) & B[1];
    y = (y | (y << S[1])) & B[1];

    x = (x | (x << S[0])) & B[0];
    y = (y | (y << S[0])) & B[0];

    x | (y << 1)
}

/// Exact port of `deinterleave64` (`src/geohash.c:81`).
fn deinterleave64(interleaved: u64) -> u64 {
    const B: [u64; 6] = [
        0x5555_5555_5555_5555,
        0x3333_3333_3333_3333,
        0x0F0F_0F0F_0F0F_0F0F,
        0x00FF_00FF_00FF_00FF,
        0x0000_FFFF_0000_FFFF,
        0x0000_0000_FFFF_FFFF,
    ];
    const S: [u32; 6] = [0, 1, 2, 4, 8, 16];

    let mut x = interleaved;
    let mut y = interleaved >> 1;

    x = (x | (x >> S[0])) & B[0];
    y = (y | (y >> S[0])) & B[0];

    x = (x | (x >> S[1])) & B[1];
    y = (y | (y >> S[1])) & B[1];

    x = (x | (x >> S[2])) & B[2];
    y = (y | (y >> S[2])) & B[2];

    x = (x | (x >> S[3])) & B[3];
    y = (y | (y >> S[3])) & B[3];

    x = (x | (x >> S[4])) & B[4];
    y = (y | (y >> S[4])) & B[4];

    x = (x | (x >> S[5])) & B[5];
    y = (y | (y >> S[5])) & B[5];

    x | (y << 32)
}

fn geohash_coord_range() -> (GeoHashRange, GeoHashRange) {
    (
        GeoHashRange {
            min: GEO_LONG_MIN,
            max: GEO_LONG_MAX,
        },
        GeoHashRange {
            min: GEO_LAT_MIN,
            max: GEO_LAT_MAX,
        },
    )
}

fn geohash_encode(
    long_range: GeoHashRange,
    lat_range: GeoHashRange,
    longitude: f64,
    latitude: f64,
    step: u8,
) -> Option<GeoHashBits> {
    if step == 0 || step > 32 || lat_range.is_zero() || long_range.is_zero() {
        return None;
    }
    if !(GEO_LONG_MIN..=GEO_LONG_MAX).contains(&longitude)
        || !(GEO_LAT_MIN..=GEO_LAT_MAX).contains(&latitude)
    {
        return None;
    }
    if latitude < lat_range.min
        || latitude > lat_range.max
        || longitude < long_range.min
        || longitude > long_range.max
    {
        return None;
    }
    let scale = (1u64 << step) as f64;
    let lat_offset = ((latitude - lat_range.min) / (lat_range.max - lat_range.min)) * scale;
    let long_offset = ((longitude - long_range.min) / (long_range.max - long_range.min)) * scale;
    Some(GeoHashBits {
        bits: interleave64(lat_offset as u32, long_offset as u32),
        step,
    })
}

/// Encodes `(longitude, latitude)` into Valkey's 52-bit WGS84 Mercator geohash score.
pub fn geohash_encode_wgs84_52(longitude: f64, latitude: f64) -> Option<u64> {
    let (long_range, lat_range) = geohash_coord_range();
    let hash = geohash_encode(long_range, lat_range, longitude, latitude, GEO_STEP_MAX)?;
    Some(geohash_align_52bits(hash))
}

/// Aligns a `GeoHashBits` value to 52 bits (`src/geohash_helper.c:282`).
pub fn geohash_align_52bits(hash: GeoHashBits) -> u64 {
    hash.bits << (52 - (hash.step as u32) * 2)
}

fn geohash_decode(
    long_range: GeoHashRange,
    lat_range: GeoHashRange,
    hash: GeoHashBits,
) -> Option<GeoHashArea> {
    if hash.is_zero() || lat_range.is_zero() || long_range.is_zero() {
        return None;
    }
    let step = hash.step;
    let hash_sep = deinterleave64(hash.bits);
    let lat_scale = lat_range.max - lat_range.min;
    let long_scale = long_range.max - long_range.min;

    let ilato = hash_sep as u32;
    let ilono = (hash_sep >> 32) as u32;
    let denom = (1u64 << step) as f64;

    Some(GeoHashArea {
        latitude: GeoHashRange {
            min: lat_range.min + ((ilato as f64) / denom) * lat_scale,
            max: lat_range.min + (((ilato as u64 + 1) as f64) / denom) * lat_scale,
        },
        longitude: GeoHashRange {
            min: long_range.min + ((ilono as f64) / denom) * long_scale,
            max: long_range.min + (((ilono as u64 + 1) as f64) / denom) * long_scale,
        },
    })
}

/// Decodes a 52-bit ZSet geohash score into `(longitude, latitude)` (`src/geo.c:100`).
pub fn decode_geohash_wgs84(score: f64) -> Option<(f64, f64)> {
    if !score.is_finite() || score < 0.0 {
        return None;
    }
    let hash = GeoHashBits {
        bits: score as u64,
        step: GEO_STEP_MAX,
    };
    let (long_range, lat_range) = geohash_coord_range();
    let area = geohash_decode(long_range, lat_range, hash)?;
    let lon = ((area.longitude.min + area.longitude.max) / 2.0).clamp(GEO_LONG_MIN, GEO_LONG_MAX);
    let lat = ((area.latitude.min + area.latitude.max) / 2.0).clamp(GEO_LAT_MIN, GEO_LAT_MAX);
    Some((lon, lat))
}

/// Computes Valkey's 11-character base32 `GEOHASH` string from a ZSet score (`src/geo.c:900`).
pub fn geohash_base32_from_score(score: f64) -> Option<String> {
    let (lon, lat) = decode_geohash_wgs84(score)?;
    let std_lon = GeoHashRange {
        min: -180.0,
        max: 180.0,
    };
    let std_lat = GeoHashRange {
        min: -90.0,
        max: 90.0,
    };
    let hash = geohash_encode(std_lon, std_lat, lon, lat, GEO_STEP_MAX)?;
    let mut buf = [0u8; 11];
    for (i, slot) in buf.iter_mut().enumerate() {
        let idx = if i == 10 {
            0usize
        } else {
            ((hash.bits >> (52 - (i + 1) * 5)) & 0x1f) as usize
        };
        *slot = GEO_ALPHABET[idx];
    }
    std::str::from_utf8(&buf).ok().map(ToOwned::to_owned)
}

/// Exact port of `geohashGetLatDistance` (`src/geohash_helper.c:293`).
pub fn geohash_get_lat_distance(lat1d: f64, lat2d: f64) -> f64 {
    EARTH_RADIUS_IN_METERS * deg_rad(lat2d - lat1d).abs()
}

/// Exact port of `geohashGetDistance` (`src/geohash_helper.c:298`).
pub fn geohash_get_distance(lon1d: f64, lat1d: f64, lon2d: f64, lat2d: f64) -> f64 {
    let lon1r = deg_rad(lon1d);
    let lon2r = deg_rad(lon2d);
    let v = ((lon2r - lon1r) / 2.0).sin();
    const GEO_EPSILON: f64 = 1e-15;
    if v.abs() <= GEO_EPSILON {
        return geohash_get_lat_distance(lat1d, lat2d);
    }
    let lat1r = deg_rad(lat1d);
    let lat2r = deg_rad(lat2d);
    let u = ((lat2r - lat1r) / 2.0).sin();
    let a = u * u + lat1r.cos() * lat2r.cos() * v * v;
    2.0 * EARTH_RADIUS_IN_METERS * a.sqrt().asin()
}

fn geohash_move_x(hash: &mut GeoHashBits, d: i8) {
    if d == 0 {
        return;
    }
    let shift = 64 - (hash.step as u32) * 2;
    let mut x = hash.bits & 0xaaaa_aaaa_aaaa_aaaa;
    let y = hash.bits & 0x5555_5555_5555_5555;
    let zz = 0x5555_5555_5555_5555u64 >> shift;
    if d > 0 {
        x = x.wrapping_add(zz.wrapping_add(1));
    } else {
        x |= zz;
        x = x.wrapping_sub(zz.wrapping_add(1));
    }
    x &= 0xaaaa_aaaa_aaaa_aaaau64 >> shift;
    hash.bits = x | y;
}

fn geohash_move_y(hash: &mut GeoHashBits, d: i8) {
    if d == 0 {
        return;
    }
    let shift = 64 - (hash.step as u32) * 2;
    let x = hash.bits & 0xaaaa_aaaa_aaaa_aaaa;
    let mut y = hash.bits & 0x5555_5555_5555_5555;
    let zz = 0xaaaa_aaaa_aaaa_aaaau64 >> shift;
    if d > 0 {
        y = y.wrapping_add(zz.wrapping_add(1));
    } else {
        y |= zz;
        y = y.wrapping_sub(zz.wrapping_add(1));
    }
    y &= 0x5555_5555_5555_5555u64 >> shift;
    hash.bits = x | y;
}

fn geohash_neighbors(hash: GeoHashBits) -> GeoHashNeighbors {
    let mut n = GeoHashNeighbors {
        north: hash,
        east: hash,
        west: hash,
        south: hash,
        north_east: hash,
        south_east: hash,
        north_west: hash,
        south_west: hash,
    };
    geohash_move_x(&mut n.east, 1);
    geohash_move_x(&mut n.west, -1);
    geohash_move_y(&mut n.south, -1);
    geohash_move_y(&mut n.north, 1);
    geohash_move_x(&mut n.north_west, -1);
    geohash_move_y(&mut n.north_west, 1);
    geohash_move_x(&mut n.north_east, 1);
    geohash_move_y(&mut n.north_east, 1);
    geohash_move_x(&mut n.south_east, 1);
    geohash_move_y(&mut n.south_east, -1);
    geohash_move_x(&mut n.south_west, -1);
    geohash_move_y(&mut n.south_west, -1);
    n
}

fn geohash_estimate_steps_by_radius(mut range_meters: f64, lat: f64) -> u8 {
    if range_meters == 0.0 {
        return 26;
    }
    let mut step = 1i32;
    while range_meters < MERCATOR_MAX {
        range_meters *= 2.0;
        step += 1;
    }
    step -= 2;
    if !(-66.0..=66.0).contains(&lat) {
        step -= 1;
        if !(-80.0..=80.0).contains(&lat) {
            step -= 1;
        }
    }
    step.clamp(1, 26) as u8
}

#[derive(Clone, Copy, Debug)]
enum SearchShape {
    Radius { radius: f64 },
    Box { width: f64, height: f64 },
}

#[derive(Clone, Copy, Debug)]
struct ResolvedShape {
    lon: f64,
    lat: f64,
    conversion: f64,
    shape: SearchShape,
}

impl ResolvedShape {
    fn bounding_box(&self) -> [f64; 4] {
        let (width, height) = match self.shape {
            SearchShape::Radius { radius } => (self.conversion * radius, self.conversion * radius),
            SearchShape::Box { width, height } => (
                self.conversion * width / 2.0,
                self.conversion * height / 2.0,
            ),
        };
        let lat_delta = rad_deg(height / EARTH_RADIUS_IN_METERS);
        let long_delta_top =
            rad_deg(width / EARTH_RADIUS_IN_METERS / deg_rad(self.lat + lat_delta).cos());
        let long_delta_bottom =
            rad_deg(width / EARTH_RADIUS_IN_METERS / deg_rad(self.lat - lat_delta).cos());
        let southern = self.lat < 0.0;
        let min_lon = if southern {
            self.lon - long_delta_bottom
        } else {
            self.lon - long_delta_top
        };
        let max_lon = if southern {
            self.lon + long_delta_bottom
        } else {
            self.lon + long_delta_top
        };
        [min_lon, self.lat - lat_delta, max_lon, self.lat + lat_delta]
    }

    fn areas_wgs84(&self) -> GeoHashRadius {
        let [min_lon, min_lat, max_lon, max_lat] = self.bounding_box();
        let mut radius_meters = match self.shape {
            SearchShape::Radius { radius } => radius,
            SearchShape::Box { width, height } => {
                ((width / 2.0) * (width / 2.0) + (height / 2.0) * (height / 2.0)).sqrt()
            }
        };
        radius_meters *= self.conversion;
        let mut steps = geohash_estimate_steps_by_radius(radius_meters, self.lat);
        let (long_range, lat_range) = geohash_coord_range();
        let mut hash =
            geohash_encode(long_range, lat_range, self.lon, self.lat, steps).unwrap_or_default();
        let mut neighbors = geohash_neighbors(hash);
        let mut area = geohash_decode(long_range, lat_range, hash).unwrap_or_default();

        let mut decrease_step = false;
        if let Some(north) = geohash_decode(long_range, lat_range, neighbors.north) {
            if north.latitude.max < max_lat {
                decrease_step = true;
            }
        }
        if let Some(south) = geohash_decode(long_range, lat_range, neighbors.south) {
            if south.latitude.min > min_lat {
                decrease_step = true;
            }
        }
        if let Some(east) = geohash_decode(long_range, lat_range, neighbors.east) {
            if east.longitude.max < max_lon {
                decrease_step = true;
            }
        }
        if let Some(west) = geohash_decode(long_range, lat_range, neighbors.west) {
            if west.longitude.min > min_lon {
                decrease_step = true;
            }
        }
        if steps > 1 && decrease_step {
            steps -= 1;
            hash = geohash_encode(long_range, lat_range, self.lon, self.lat, steps)
                .unwrap_or_default();
            neighbors = geohash_neighbors(hash);
            area = geohash_decode(long_range, lat_range, hash).unwrap_or_default();
        }
        if steps >= 2 {
            if area.latitude.min < min_lat {
                neighbors.south = GeoHashBits::default();
                neighbors.south_west = GeoHashBits::default();
                neighbors.south_east = GeoHashBits::default();
            }
            if area.latitude.max > max_lat {
                neighbors.north = GeoHashBits::default();
                neighbors.north_east = GeoHashBits::default();
                neighbors.north_west = GeoHashBits::default();
            }
            if area.longitude.min < min_lon {
                neighbors.west = GeoHashBits::default();
                neighbors.south_west = GeoHashBits::default();
                neighbors.north_west = GeoHashBits::default();
            }
            if area.longitude.max > max_lon {
                neighbors.east = GeoHashBits::default();
                neighbors.south_east = GeoHashBits::default();
                neighbors.north_east = GeoHashBits::default();
            }
        }
        GeoHashRadius { hash, neighbors }
    }

    /// Tests whether a ZSet `score` falls within this search shape, returning
    /// `(lon, lat, distance_in_meters)`.
    fn within(&self, score: f64) -> Option<(f64, f64, f64)> {
        let (x2, y2) = decode_geohash_wgs84(score)?;
        match self.shape {
            SearchShape::Radius { radius } => {
                let dist = geohash_get_distance(self.lon, self.lat, x2, y2);
                if dist <= radius * self.conversion {
                    Some((x2, y2, dist))
                } else {
                    None
                }
            }
            SearchShape::Box { width, height } => {
                let lat_dist = geohash_get_lat_distance(y2, self.lat);
                if lat_dist > (height * self.conversion) / 2.0 {
                    return None;
                }
                let lon_dist = geohash_get_distance(x2, y2, self.lon, y2);
                if lon_dist > (width * self.conversion) / 2.0 {
                    return None;
                }
                let dist = geohash_get_distance(self.lon, self.lat, x2, y2);
                Some((x2, y2, dist))
            }
        }
    }
}

#[derive(Clone, Debug)]
struct GeoPoint {
    member: Vec<u8>,
    score: u64,
    lon: f64,
    lat: f64,
    /// Raw Haversine distance in meters (`gp->dist` prior to unit conversion in `src/geo.c:804,839`).
    dist_m: f64,
    /// Distance converted into the query's requested unit (`dist_m / conversion`).
    dist: f64,
}

fn scores_of_geohash_box(mut hash: GeoHashBits) -> (u64, u64) {
    let min = geohash_align_52bits(hash);
    hash.bits = hash.bits.wrapping_add(1);
    let max = geohash_align_52bits(hash);
    (min, max)
}

fn collect_matching_points(zset: &ZSetModel, shape: &ResolvedShape, limit: usize) -> Vec<GeoPoint> {
    let radius = shape.areas_wgs84();
    let boxes = [
        radius.hash,
        radius.neighbors.north,
        radius.neighbors.south,
        radius.neighbors.east,
        radius.neighbors.west,
        radius.neighbors.north_east,
        radius.neighbors.north_west,
        radius.neighbors.south_east,
        radius.neighbors.south_west,
    ];
    let mut out = Vec::new();
    let mut last_processed: usize = 0;

    for (i, &b) in boxes.iter().enumerate() {
        if b.is_zero() {
            continue;
        }
        // Match `src/geo.c:417` literally (`if (last_processed && ...)`).
        if last_processed != 0 && boxes[last_processed] == b {
            continue;
        }
        if limit > 0 && out.len() >= limit {
            break;
        }
        let (min_bits, max_bits) = scores_of_geohash_box(b);
        let min_f = min_bits as f64;
        let max_f = max_bits as f64;
        for (score_ord, member) in zset.ordered() {
            let s = score_ord.get();
            if s < min_f {
                continue;
            }
            if s >= max_f {
                break;
            }
            if let Some((lon, lat, dist_m)) = shape.within(s) {
                out.push(GeoPoint {
                    member: member.clone(),
                    score: s as u64,
                    lon,
                    lat,
                    dist_m,
                    dist: dist_m / shape.conversion,
                });
                if limit > 0 && out.len() >= limit {
                    break;
                }
            }
        }
        last_processed = i;
    }
    out
}

/// Safe port of Valkey's `pqsort()` (`src/pqsort.c`) so `GEOSEARCHSTORE ... COUNT k` selects the
/// exact same distance-tie subset as Valkey 9.2 (`src/geo.c:779`).
fn pqsort_med3<T>(
    a: &[T],
    i: usize,
    j: usize,
    k: usize,
    cmp: &impl Fn(&T, &T) -> std::cmp::Ordering,
) -> usize {
    use std::cmp::Ordering;
    if cmp(&a[i], &a[j]) == Ordering::Less {
        if cmp(&a[j], &a[k]) == Ordering::Less {
            j
        } else if cmp(&a[i], &a[k]) == Ordering::Less {
            k
        } else {
            i
        }
    } else if cmp(&a[j], &a[k]) == Ordering::Greater {
        j
    } else if cmp(&a[i], &a[k]) == Ordering::Less {
        i
    } else {
        k
    }
}

fn pqsort_vecswap<T>(arr: &mut [T], mut a: usize, mut b: usize, count: usize) {
    for _ in 0..count {
        arr.swap(a, b);
        a += 1;
        b += 1;
    }
}

fn pqsort_inner<T>(
    arr: &mut [T],
    mut base: usize,
    mut n: usize,
    lrange: usize,
    rrange: usize,
    cmp: &impl Fn(&T, &T) -> std::cmp::Ordering,
) {
    use std::cmp::Ordering;
    loop {
        if n < 7 {
            for pm in (base + 1)..(base + n) {
                let mut pl = pm;
                while pl > base && cmp(&arr[pl - 1], &arr[pl]) == Ordering::Greater {
                    arr.swap(pl, pl - 1);
                    pl -= 1;
                }
            }
            return;
        }
        let mut pm = base + n / 2;
        if n > 7 {
            let mut pl = base;
            let mut pn = base + n - 1;
            if n > 40 {
                let d = n / 8;
                pl = pqsort_med3(arr, pl, pl + d, pl + 2 * d, cmp);
                pm = pqsort_med3(arr, pm - d, pm, pm + d, cmp);
                pn = pqsort_med3(arr, pn - 2 * d, pn - d, pn, cmp);
            }
            pm = pqsort_med3(arr, pl, pm, pn, cmp);
        }
        arr.swap(base, pm);
        let mut pa = base + 1;
        let mut pb = base + 1;
        let mut pc = base + n - 1;
        let mut pd = base + n - 1;

        loop {
            while pb <= pc {
                let c = cmp(&arr[pb], &arr[base]);
                if c == Ordering::Greater {
                    break;
                }
                if c == Ordering::Equal {
                    arr.swap(pa, pb);
                    pa += 1;
                }
                pb += 1;
            }
            while pb <= pc {
                let c = cmp(&arr[pc], &arr[base]);
                if c == Ordering::Less {
                    break;
                }
                if c == Ordering::Equal {
                    arr.swap(pc, pd);
                    pd -= 1;
                }
                pc -= 1;
            }
            if pb > pc {
                break;
            }
            arr.swap(pb, pc);
            pb += 1;
            pc -= 1;
        }

        let pn = base + n;
        let r1 = (pa - base).min(pb - pa);
        pqsort_vecswap(arr, base, pb - r1, r1);
        let r2 = (pd - pc).min(pn - pd - 1);
        pqsort_vecswap(arr, pb, pn - r2, r2);

        let left_len = pb - pa;
        if left_len > 1 {
            let l = base;
            let r = base + left_len - 1;
            if !((lrange < l && rrange < l) || (lrange > r && rrange > r)) {
                pqsort_inner(arr, base, left_len, lrange, rrange, cmp);
            }
        }
        let right_len = pd - pc;
        if right_len > 1 {
            base = pn - right_len;
            n = right_len;
            let l = base;
            let r = base + right_len - 1;
            if !((lrange < l && rrange < l) || (lrange > r && rrange > r)) {
                continue;
            }
        }
        return;
    }
}

fn valkey_pqsort<T>(
    arr: &mut [T],
    lrange: usize,
    rrange: usize,
    cmp: impl Fn(&T, &T) -> std::cmp::Ordering,
) {
    if arr.len() > 1 {
        pqsort_inner(arr, 0, arr.len(), lrange, rrange, &cmp);
    }
}

fn sort_gp_asc(a: &GeoPoint, b: &GeoPoint) -> std::cmp::Ordering {
    if a.dist_m > b.dist_m {
        std::cmp::Ordering::Greater
    } else if a.dist_m < b.dist_m {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Equal
    }
}

fn sort_gp_desc(a: &GeoPoint, b: &GeoPoint) -> std::cmp::Ordering {
    sort_gp_asc(a, b).reverse()
}

fn parse_unit(arg: &ByteStr) -> Option<f64> {
    let s = arg.as_str()?;
    if s.eq_ignore_ascii_case("m") {
        Some(1.0)
    } else if s.eq_ignore_ascii_case("km") {
        Some(1000.0)
    } else if s.eq_ignore_ascii_case("ft") {
        Some(0.3048)
    } else if s.eq_ignore_ascii_case("mi") {
        Some(1609.34)
    } else {
        None
    }
}

fn parse_lon_lat(lon_arg: &ByteStr, lat_arg: &ByteStr) -> Option<(f64, f64)> {
    let lon = OrderedF64::parse_valkey(lon_arg.as_bytes())?.get();
    let lat = OrderedF64::parse_valkey(lat_arg.as_bytes())?.get();
    if !(GEO_LONG_MIN..=GEO_LONG_MAX).contains(&lon) || !(GEO_LAT_MIN..=GEO_LAT_MAX).contains(&lat)
    {
        return None;
    }
    Some((lon, lat))
}

#[derive(Clone, Copy, Debug, Default)]
struct GeoAddFlags {
    nx: bool,
    xx: bool,
    ch: bool,
}

type GeoAddParsed<'a> = (GeoAddFlags, Vec<(OrderedF64, &'a [u8])>);

fn parse_geoadd_args(args: &[ByteStr]) -> Result<GeoAddParsed<'_>, ModelError> {
    if args.len() < 4 {
        return Err(ModelError::InvalidArity("GEOADD".into()));
    }
    let mut flags = GeoAddFlags::default();
    let mut idx = 1usize;
    while idx < args.len() {
        let Some(tok) = args[idx].as_str() else {
            break;
        };
        if tok.eq_ignore_ascii_case("NX") {
            flags.nx = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("XX") {
            flags.xx = true;
            idx += 1;
        } else if tok.eq_ignore_ascii_case("CH") {
            flags.ch = true;
            idx += 1;
        } else {
            break;
        }
    }
    if flags.nx && flags.xx {
        return Err(ModelError::InvalidArgument(
            "GEOADD: NX and XX are mutually exclusive".into(),
        ));
    }
    let rest = &args[idx..];
    if rest.is_empty() || !rest.len().is_multiple_of(3) {
        return Err(ModelError::InvalidArity("GEOADD lon lat member".into()));
    }
    let mut pairs = Vec::with_capacity(rest.len() / 3);
    for triple in rest.chunks_exact(3) {
        let (lon, lat) = parse_lon_lat(&triple[0], &triple[1])
            .ok_or_else(|| ModelError::InvalidArgument("invalid longitude,latitude pair".into()))?;
        let bits = geohash_encode_wgs84_52(lon, lat)
            .ok_or_else(|| ModelError::InvalidArgument("geohash encode failed".into()))?;
        let score = OrderedF64::new(bits as f64).unwrap();
        pairs.push((score, triple[2].as_bytes()));
    }
    Ok((flags, pairs))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GeoSort {
    None,
    Asc,
    Desc,
}

#[derive(Clone, Debug)]
enum GeoOrigin<'a> {
    Member(&'a [u8]),
    LonLat(f64, f64),
}

#[derive(Clone, Debug)]
struct ParsedGeoSearch<'a> {
    origin: GeoOrigin<'a>,
    shape: SearchShape,
    conversion: f64,
    sort: GeoSort,
    count: usize,
    any: bool,
    withdist: bool,
    withhash: bool,
    withcoord: bool,
    storedist: bool,
}

fn parse_geosearch_args<'a>(
    args: &'a [ByteStr],
    is_store: bool,
) -> Result<ParsedGeoSearch<'a>, ModelError> {
    let base = if is_store { 2usize } else { 1usize };
    if args.len() < base {
        return Err(ModelError::InvalidArity(
            if is_store {
                "GEOSEARCHSTORE"
            } else {
                "GEOSEARCH"
            }
            .into(),
        ));
    }

    let mut origin: Option<GeoOrigin<'a>> = None;
    let mut shape: Option<(SearchShape, f64)> = None;
    let mut sort = GeoSort::None;
    let mut count = 0usize;
    let mut any = false;
    let mut withdist = false;
    let mut withhash = false;
    let mut withcoord = false;
    let mut storedist = false;

    let mut i = base;
    while i < args.len() {
        let rem = args.len() - i - 1;
        let Some(tok) = args[i].as_str() else {
            return Err(ModelError::InvalidArgument("GEOSEARCH syntax error".into()));
        };
        if tok.eq_ignore_ascii_case("WITHDIST") {
            withdist = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("WITHHASH") {
            withhash = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("WITHCOORD") {
            withcoord = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("ANY") {
            any = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("ASC") {
            sort = GeoSort::Asc;
            i += 1;
        } else if tok.eq_ignore_ascii_case("DESC") {
            sort = GeoSort::Desc;
            i += 1;
        } else if tok.eq_ignore_ascii_case("COUNT") && rem >= 1 {
            let c = parse_valkey_i64(args[i + 1].as_bytes())
                .ok_or_else(|| ModelError::InvalidArgument("GEOSEARCH invalid COUNT".into()))?;
            if c <= 0 {
                return Err(ModelError::InvalidArgument("COUNT must be > 0".into()));
            }
            count = c as usize;
            i += 2;
        } else if is_store && tok.eq_ignore_ascii_case("STOREDIST") {
            storedist = true;
            i += 1;
        } else if tok.eq_ignore_ascii_case("FROMMEMBER") && rem >= 1 && origin.is_none() {
            origin = Some(GeoOrigin::Member(args[i + 1].as_bytes()));
            i += 2;
        } else if tok.eq_ignore_ascii_case("FROMLONLAT") && rem >= 2 && origin.is_none() {
            let (lon, lat) = parse_lon_lat(&args[i + 1], &args[i + 2]).ok_or_else(|| {
                ModelError::InvalidArgument("GEOSEARCH invalid FROMLONLAT".into())
            })?;
            origin = Some(GeoOrigin::LonLat(lon, lat));
            i += 3;
        } else if tok.eq_ignore_ascii_case("BYRADIUS") && rem >= 2 && shape.is_none() {
            let r = OrderedF64::parse_valkey(args[i + 1].as_bytes())
                .map(OrderedF64::get)
                .ok_or_else(|| ModelError::InvalidArgument("need numeric radius".into()))?;
            if r < 0.0 || !r.is_finite() {
                return Err(ModelError::InvalidArgument(
                    "radius cannot be negative".into(),
                ));
            }
            let conv = parse_unit(&args[i + 2])
                .ok_or_else(|| ModelError::InvalidArgument("unsupported unit".into()))?;
            shape = Some((SearchShape::Radius { radius: r }, conv));
            i += 3;
        } else if tok.eq_ignore_ascii_case("BYBOX") && rem >= 3 && shape.is_none() {
            let w = OrderedF64::parse_valkey(args[i + 1].as_bytes())
                .map(OrderedF64::get)
                .ok_or_else(|| ModelError::InvalidArgument("need numeric width".into()))?;
            let h = OrderedF64::parse_valkey(args[i + 2].as_bytes())
                .map(OrderedF64::get)
                .ok_or_else(|| ModelError::InvalidArgument("need numeric height".into()))?;
            if w < 0.0 || h < 0.0 || !w.is_finite() || !h.is_finite() {
                return Err(ModelError::InvalidArgument(
                    "height or width cannot be negative".into(),
                ));
            }
            let conv = parse_unit(&args[i + 3])
                .ok_or_else(|| ModelError::InvalidArgument("unsupported unit".into()))?;
            shape = Some((
                SearchShape::Box {
                    width: w,
                    height: h,
                },
                conv,
            ));
            i += 4;
        } else {
            return Err(ModelError::InvalidArgument("GEOSEARCH syntax error".into()));
        }
    }

    if is_store && (withdist || withhash || withcoord) {
        return Err(ModelError::InvalidArgument(
            "GEOSEARCHSTORE is not compatible with WITH* options".into(),
        ));
    }
    let origin = origin.ok_or_else(|| {
        ModelError::InvalidArgument("FROMMEMBER or FROMLONLAT must be specified".into())
    })?;
    let (shape_kind, conversion) = shape
        .ok_or_else(|| ModelError::InvalidArgument("BYRADIUS or BYBOX must be specified".into()))?;
    if any && count == 0 {
        return Err(ModelError::InvalidArgument(
            "ANY requires COUNT argument".into(),
        ));
    }
    Ok(ParsedGeoSearch {
        origin,
        shape: shape_kind,
        conversion,
        sort,
        count,
        any,
        withdist,
        withhash,
        withcoord,
        storedist,
    })
}

fn resolve_shape(zset: &ZSetModel, parsed: &ParsedGeoSearch<'_>) -> Result<ResolvedShape, String> {
    let (lon, lat) = match parsed.origin {
        GeoOrigin::LonLat(x, y) => (x, y),
        GeoOrigin::Member(m) => {
            let Some(score) = zset.score(m) else {
                return Err("member does not exist".into());
            };
            decode_geohash_wgs84(score.get())
                .ok_or_else(|| "failed to decode geohash".to_owned())?
        }
    };
    Ok(ResolvedShape {
        lon,
        lat,
        conversion: parsed.conversion,
        shape: parsed.shape,
    })
}

fn eval_geosearch_store_points(
    zset: &ZSetModel,
    parsed: &ParsedGeoSearch<'_>,
) -> Result<Vec<GeoPoint>, ModelError> {
    let resolved = resolve_shape(zset, parsed).map_err(ModelError::InvalidArgument)?;
    let eff_sort = if parsed.count != 0 && parsed.sort == GeoSort::None && !parsed.any {
        GeoSort::Asc
    } else {
        parsed.sort
    };
    let mut pts =
        collect_matching_points(zset, &resolved, if parsed.any { parsed.count } else { 0 });
    let result_length = pts.len();
    let returned_items = if parsed.count == 0 || result_length < parsed.count {
        result_length
    } else {
        parsed.count
    };
    // Match `src/geo.c:768-781`: when `returned_items < result_length`, Valkey runs its own
    // `pqsort` (`src/pqsort.c`) with distance-only comparator; when `returned_items == result_length`,
    // every element is inserted into the destination ZSet so sort tie order does not affect ZSet state.
    if returned_items < result_length && returned_items > 0 {
        match eff_sort {
            GeoSort::Asc => valkey_pqsort(&mut pts, 0, returned_items - 1, sort_gp_asc),
            GeoSort::Desc => valkey_pqsort(&mut pts, 0, returned_items - 1, sort_gp_desc),
            GeoSort::None => {}
        }
        pts.truncate(returned_items);
    }
    Ok(pts)
}

fn dist_approx_eq(observed: f64, expected: f64) -> bool {
    if !observed.is_finite() || !expected.is_finite() {
        return false;
    }
    // Valkey's `addReplyDoubleDistance` formats to 4 decimal places (`0.0001`).
    let tol = 2e-4_f64.max(1e-9 * expected.abs());
    (observed - expected).abs() <= tol
}

fn coord_approx_eq(observed: f64, expected: f64) -> bool {
    if !observed.is_finite() || !expected.is_finite() {
        return false;
    }
    let tol = 1e-6_f64.max(1e-9 * expected.abs());
    (observed - expected).abs() <= tol
}

fn check_geosearch_reply_for_zset(
    zset: &ZSetModel,
    parsed: &ParsedGeoSearch<'_>,
    elements: &[RespValue],
) -> Result<(), String> {
    let resolved = resolve_shape(zset, parsed)?;
    let all_matching = collect_matching_points(zset, &resolved, 0);
    let expected_len = if parsed.count == 0 {
        all_matching.len()
    } else {
        all_matching.len().min(parsed.count)
    };
    if elements.len() != expected_len {
        return Err(format!(
            "GEOSEARCH len {} != expected {expected_len}",
            elements.len()
        ));
    }

    let by_member: BTreeMap<&[u8], &GeoPoint> = all_matching
        .iter()
        .map(|p| (p.member.as_slice(), p))
        .collect();
    let has_opts = parsed.withdist || parsed.withhash || parsed.withcoord;
    let opt_count =
        usize::from(parsed.withdist) + usize::from(parsed.withhash) + usize::from(parsed.withcoord);

    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut returned_dists: Vec<f64> = Vec::with_capacity(elements.len());

    for item in elements {
        let (member_bytes, sub_elems) = if has_opts {
            let RespValue::Array { elements: sub } = item else {
                return Err(format!("GEOSEARCH item expected Array, got {item:?}"));
            };
            if sub.len() != 1 + opt_count {
                return Err(format!(
                    "GEOSEARCH item array len {} != {}",
                    sub.len(),
                    1 + opt_count
                ));
            }
            let Some(mb) = sub[0].as_bulk() else {
                return Err("GEOSEARCH item[0] is not Bulk".into());
            };
            (mb.as_bytes(), &sub[1..])
        } else {
            let Some(mb) = item.as_bulk() else {
                return Err(format!("GEOSEARCH item expected Bulk, got {item:?}"));
            };
            (mb.as_bytes(), &[][..])
        };

        if !seen.insert(member_bytes) {
            return Err("GEOSEARCH duplicate member in reply".into());
        }
        let Some(gp) = by_member.get(member_bytes) else {
            return Err(format!(
                "GEOSEARCH returned member {:?} not in search area",
                ByteStr::from(member_bytes).to_lossy_string()
            ));
        };

        let mut pos = 0usize;
        if parsed.withdist {
            let Some(d) = resp_as_ordered_f64(&sub_elems[pos]).map(OrderedF64::get) else {
                return Err("GEOSEARCH WITHDIST value is not float".into());
            };
            if !dist_approx_eq(d, gp.dist) {
                return Err(format!("GEOSEARCH WITHDIST {d} != expected {}", gp.dist));
            }
            pos += 1;
        }
        if parsed.withhash {
            if sub_elems[pos].as_int() != Some(gp.score as i64) {
                return Err(format!(
                    "GEOSEARCH WITHHASH {:?} != expected {}",
                    sub_elems[pos], gp.score
                ));
            }
            pos += 1;
        }
        if parsed.withcoord {
            let RespValue::Array { elements: xy } = &sub_elems[pos] else {
                return Err("GEOSEARCH WITHCOORD is not Array".into());
            };
            if xy.len() != 2 {
                return Err("GEOSEARCH WITHCOORD len != 2".into());
            }
            let (Some(lon), Some(lat)) = (
                resp_as_ordered_f64(&xy[0]).map(OrderedF64::get),
                resp_as_ordered_f64(&xy[1]).map(OrderedF64::get),
            ) else {
                return Err("GEOSEARCH WITHCOORD values are not float".into());
            };
            if !coord_approx_eq(lon, gp.lon) || !coord_approx_eq(lat, gp.lat) {
                return Err(format!(
                    "GEOSEARCH WITHCOORD ({lon}, {lat}) != expected ({}, {})",
                    gp.lon, gp.lat
                ));
            }
        }
        returned_dists.push(gp.dist);
    }

    let eff_sort = if parsed.count != 0 && parsed.sort == GeoSort::None && !parsed.any {
        GeoSort::Asc
    } else {
        parsed.sort
    };

    const DIST_TIE_EPS: f64 = 1e-9;
    match eff_sort {
        GeoSort::Asc => {
            for w in returned_dists.windows(2) {
                if w[0] > w[1] + DIST_TIE_EPS {
                    return Err(format!("GEOSEARCH ASC out of order: {} > {}", w[0], w[1]));
                }
            }
            if !parsed.any && parsed.count > 0 && expected_len > 0 {
                let mut all_dists: Vec<f64> = all_matching.iter().map(|p| p.dist).collect();
                all_dists.sort_by(f64::total_cmp);
                let cutoff = all_dists[expected_len - 1];
                if let Some(&max_ret) = returned_dists.last() {
                    if max_ret > cutoff + DIST_TIE_EPS {
                        return Err(format!(
                            "GEOSEARCH ASC COUNT missed closer member (max_ret={max_ret}, cutoff={cutoff})"
                        ));
                    }
                }
            }
        }
        GeoSort::Desc => {
            for w in returned_dists.windows(2) {
                if w[0] + DIST_TIE_EPS < w[1] {
                    return Err(format!("GEOSEARCH DESC out of order: {} < {}", w[0], w[1]));
                }
            }
            if !parsed.any && parsed.count > 0 && expected_len > 0 {
                let mut all_dists: Vec<f64> = all_matching.iter().map(|p| p.dist).collect();
                all_dists.sort_by(|a, b| b.total_cmp(a));
                let cutoff = all_dists[expected_len - 1];
                if let Some(&min_ret) = returned_dists.last() {
                    if min_ret + DIST_TIE_EPS < cutoff {
                        return Err(format!(
                            "GEOSEARCH DESC COUNT missed farther member (min_ret={min_ret}, cutoff={cutoff})"
                        ));
                    }
                }
            }
        }
        GeoSort::None => {}
    }

    Ok(())
}

fn simulate_geoadd(
    zset: &mut ZSetModel,
    flags: GeoAddFlags,
    pairs: &[(OrderedF64, &[u8])],
) -> (usize, usize) {
    let mut added = 0usize;
    let mut changed = 0usize;
    for &(score, member) in pairs {
        if let Some(old_score) = zset.score(member) {
            if flags.nx {
                continue;
            }
            if score != old_score {
                zset.insert(member.to_vec(), score);
                changed += 1;
            }
        } else {
            if flags.xx {
                continue;
            }
            zset.insert(member.to_vec(), score);
            added += 1;
        }
    }
    (added, changed)
}

/// Applies a propagated Geo command (`GEOADD` or `GEOSEARCHSTORE`) onto `state`.
/// Note: Valkey 9.2 rewrites `GEOADD` to `ZADD` before propagation (`src/geo.c:510`),
/// while `GEOSEARCHSTORE` propagates verbatim.
pub fn apply_propagated(
    state: &mut KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
) -> Result<Vec<Vec<u8>>, ModelError> {
    match cmd_upper {
        "GEOADD" => {
            let (flags, pairs) = parse_geoadd_args(args)?;
            let key = args[0].as_bytes();
            let mut zset = match state.get(db, key) {
                None => ZSetModel::new(),
                Some(KvEntry {
                    value: KvValue::ZSet(z),
                    ..
                }) => z.clone(),
                Some(_) => return Err(ModelError::WrongType),
            };
            let exp = state.get(db, key).and_then(|e| e.expire_at_ms);
            let (added, changed) = simulate_geoadd(&mut zset, flags, &pairs);
            if !zset.is_empty() && (added > 0 || changed > 0 || state.get(db, key).is_some()) {
                state.set_value(db, key.to_vec(), KvValue::ZSet(zset), exp);
            }
            Ok(vec![key.to_vec()])
        }
        "GEOSEARCHSTORE" => {
            let parsed = parse_geosearch_args(args, true)?;
            let dst = args[0].as_bytes();
            let src = args[1].as_bytes();
            let src_zset = match state.get(db, src) {
                None => {
                    state.remove_entry(db, dst);
                    return Ok(vec![dst.to_vec(), src.to_vec()]);
                }
                Some(KvEntry {
                    value: KvValue::ZSet(z),
                    ..
                }) => z,
                Some(_) => return Err(ModelError::WrongType),
            };
            let pts = eval_geosearch_store_points(src_zset, &parsed)?;
            if pts.is_empty() {
                state.remove_entry(db, dst);
            } else {
                let mut out_zset = ZSetModel::new();
                for pt in pts {
                    let s = if parsed.storedist {
                        pt.dist
                    } else {
                        pt.score as f64
                    };
                    let ord = OrderedF64::new(s).ok_or_else(|| {
                        ModelError::InvalidArgument("GEOSEARCHSTORE NaN score".into())
                    })?;
                    out_zset.insert(pt.member, ord);
                }
                state.set_value(db, dst.to_vec(), KvValue::ZSet(out_zset), None);
            }
            Ok(vec![dst.to_vec(), src.to_vec()])
        }
        _ => Err(ModelError::UnknownCommand(cmd_upper.to_owned())),
    }
}

/// Validates read-only Geo command replies (`GEODIST`, `GEOPOS`, `GEOHASH`, `GEOSEARCH`).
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
    let alive_zset = if alive {
        match &entry.unwrap().value {
            KvValue::ZSet(z) => Some(z),
            _ => None,
        }
    } else {
        None
    };

    match cmd_upper {
        "GEODIST" => {
            if args.len() < 3 || args.len() > 4 {
                return ReplyMatch::Mismatch("GEODIST invalid arity".into());
            }
            let to_meter = if args.len() == 4 {
                let Some(u) = parse_unit(&args[3]) else {
                    return ReplyMatch::Mismatch("GEODIST invalid unit".into());
                };
                u
            } else {
                1.0
            };
            let m1 = args[1].as_bytes();
            let m2 = args[2].as_bytes();
            let ok_absent = absent && reply.is_nil();
            let ok_alive = alive_zset.is_some_and(|z| {
                match (
                    z.score(m1).and_then(|s| decode_geohash_wgs84(s.get())),
                    z.score(m2).and_then(|s| decode_geohash_wgs84(s.get())),
                ) {
                    (Some((x1, y1)), Some((x2, y2))) => {
                        let expected = geohash_get_distance(x1, y1, x2, y2) / to_meter;
                        resp_as_ordered_f64(reply)
                            .is_some_and(|got| dist_approx_eq(got.get(), expected))
                    }
                    _ => reply.is_nil(),
                }
            });
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("GEODIST: reply {reply:?} does not match state"))
            }
        }
        "GEOPOS" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("GEOPOS: expected Array, got {reply:?}"));
            };
            let members = &args[1..];
            if elements.len() != members.len() {
                return ReplyMatch::Mismatch(format!(
                    "GEOPOS: len {} != {}",
                    elements.len(),
                    members.len()
                ));
            }
            let ok_absent = absent && elements.iter().all(RespValue::is_nil);
            let ok_alive = alive_zset.is_some_and(|z| {
                members.iter().zip(elements.iter()).all(|(m, elem)| {
                    match z
                        .score(m.as_bytes())
                        .and_then(|s| decode_geohash_wgs84(s.get()))
                    {
                        None => elem.is_nil(),
                        Some((exp_lon, exp_lat)) => match elem {
                            RespValue::Array { elements: xy } if xy.len() == 2 => {
                                resp_as_ordered_f64(&xy[0])
                                    .is_some_and(|x| coord_approx_eq(x.get(), exp_lon))
                                    && resp_as_ordered_f64(&xy[1])
                                        .is_some_and(|y| coord_approx_eq(y.get(), exp_lat))
                            }
                            _ => false,
                        },
                    }
                })
            });
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("GEOPOS: reply {elements:?} does not match state"))
            }
        }
        "GEOHASH" => {
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("GEOHASH: expected Array, got {reply:?}"));
            };
            let members = &args[1..];
            if elements.len() != members.len() {
                return ReplyMatch::Mismatch(format!(
                    "GEOHASH: len {} != {}",
                    elements.len(),
                    members.len()
                ));
            }
            let ok_absent = absent && elements.iter().all(RespValue::is_nil);
            let ok_alive = alive_zset.is_some_and(|z| {
                members.iter().zip(elements.iter()).all(|(m, elem)| {
                    match z
                        .score(m.as_bytes())
                        .and_then(|s| geohash_base32_from_score(s.get()))
                    {
                        None => elem.is_nil(),
                        Some(exp_hash) => elem
                            .as_bulk()
                            .is_some_and(|b| b.as_bytes() == exp_hash.as_bytes()),
                    }
                })
            });
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("GEOHASH: reply {elements:?} does not match state"))
            }
        }
        "GEOSEARCH" => {
            let Ok(parsed) = parse_geosearch_args(args, false) else {
                return ReplyMatch::Mismatch("GEOSEARCH: failed to parse args".into());
            };
            let RespValue::Array { elements } = reply else {
                return ReplyMatch::Mismatch(format!("GEOSEARCH: expected Array, got {reply:?}"));
            };
            let ok_absent = absent && elements.is_empty();
            let mut last_err = String::new();
            let ok_alive = alive_zset.is_some_and(|z| {
                match check_geosearch_reply_for_zset(z, &parsed, elements) {
                    Ok(()) => true,
                    Err(e) => {
                        last_err = e;
                        false
                    }
                }
            });
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(if last_err.is_empty() {
                    format!("GEOSEARCH: reply {reply:?} does not match state")
                } else {
                    last_err
                })
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported geo read {cmd_upper}")),
    }
}

/// Validates mutated Geo write replies (`GEOADD`, `GEOSEARCHSTORE`).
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
        "GEOADD" => {
            let Ok((flags, pairs)) = parse_geoadd_args(args) else {
                return ReplyMatch::Mismatch("GEOADD: failed to parse args".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!("GEOADD: expected Int, got {reply:?}"));
            };
            let entry = prev_state.get(db, args[0].as_bytes());
            let ok_alive = is_plausibly_alive(entry, wall_range_ms)
                && matches!(&entry.unwrap().value, KvValue::ZSet(z) if {
                    let mut sim = z.clone();
                    let (added, changed) = simulate_geoadd(&mut sim, flags, &pairs);
                    let exp = if flags.ch { added + changed } else { added };
                    got == exp as i64
                });
            let ok_absent = is_plausibly_expired(entry, wall_range_ms) && {
                let mut sim = ZSetModel::new();
                let (added, changed) = simulate_geoadd(&mut sim, flags, &pairs);
                let exp = if flags.ch { added + changed } else { added };
                got == exp as i64
            };
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!("GEOADD: got {got}, does not match pre-state"))
            }
        }
        "GEOSEARCHSTORE" => {
            let Ok(parsed) = parse_geosearch_args(args, true) else {
                return ReplyMatch::Mismatch("GEOSEARCHSTORE: failed to parse args".into());
            };
            let Some(got) = reply.as_int() else {
                return ReplyMatch::Mismatch(format!(
                    "GEOSEARCHSTORE: expected Int, got {reply:?}"
                ));
            };
            let src_entry = prev_state.get(db, args[1].as_bytes());
            let ok_absent = is_plausibly_expired(src_entry, wall_range_ms) && got == 0;
            let ok_alive = is_plausibly_alive(src_entry, wall_range_ms)
                && matches!(&src_entry.unwrap().value, KvValue::ZSet(z) if {
                    eval_geosearch_store_points(z, &parsed)
                        .is_ok_and(|pts| pts.len() as i64 == got)
                });
            if ok_alive || ok_absent {
                ReplyMatch::Match
            } else {
                ReplyMatch::Mismatch(format!(
                    "GEOSEARCHSTORE: got {got}, does not match pre-state"
                ))
            }
        }
        _ => ReplyMatch::Mismatch(format!("unsupported geo write {cmd_upper}")),
    }
}

/// Validates non-mutating (unpropagated) write replies for `GEOADD` and `GEOSEARCHSTORE`.
pub fn is_valid_noop(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    reply: &RespValue,
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "GEOADD" => {
            if reply.as_int() != Some(0) {
                return false;
            }
            let Ok((flags, pairs)) = parse_geoadd_args(args) else {
                return false;
            };
            let entry = state.get(db, args[0].as_bytes());
            let ok_alive = is_plausibly_alive(entry, wall_range_ms)
                && matches!(&entry.unwrap().value, KvValue::ZSet(z) if {
                    let mut sim = z.clone();
                    let (added, changed) = simulate_geoadd(&mut sim, flags, &pairs);
                    added == 0 && changed == 0
                });
            let ok_absent = is_plausibly_expired(entry, wall_range_ms) && {
                let mut sim = ZSetModel::new();
                let (added, changed) = simulate_geoadd(&mut sim, flags, &pairs);
                added == 0 && changed == 0
            };
            ok_alive || ok_absent
        }
        "GEOSEARCHSTORE" => {
            if reply.as_int() != Some(0) {
                return false;
            }
            let Ok(parsed) = parse_geosearch_args(args, true) else {
                return false;
            };
            let dst_absent = is_plausibly_expired(state.get(db, args[0].as_bytes()), wall_range_ms);
            if !dst_absent {
                return false;
            }
            let src_entry = state.get(db, args[1].as_bytes());
            let ok_src_absent = is_plausibly_expired(src_entry, wall_range_ms);
            let ok_src_empty_match = is_plausibly_alive(src_entry, wall_range_ms)
                && matches!(&src_entry.unwrap().value, KvValue::ZSet(z) if {
                    eval_geosearch_store_points(z, &parsed).is_ok_and(|pts| pts.is_empty())
                });
            ok_src_absent || ok_src_empty_match
        }
        _ => false,
    }
}

/// Returns `true` if `-ERR` is a valid semantic error for a Geo command.
pub fn is_valid_err(
    state: &KvState,
    db: DbId,
    cmd_upper: &str,
    args: &[ByteStr],
    wall_range_ms: (i64, i64),
) -> bool {
    match cmd_upper {
        "GEOADD" => parse_geoadd_args(args).is_err(),
        "GEODIST" => {
            args.len() < 3 || args.len() > 4 || (args.len() == 4 && parse_unit(&args[3]).is_none())
        }
        "GEOPOS" | "GEOHASH" => args.is_empty(),
        "GEOSEARCH" | "GEOSEARCHSTORE" => {
            let is_store = cmd_upper == "GEOSEARCHSTORE";
            let Ok(parsed) = parse_geosearch_args(args, is_store) else {
                return true;
            };
            if let GeoOrigin::Member(m) = parsed.origin {
                let src_key = args[usize::from(is_store)].as_bytes();
                let entry = state.get(db, src_key);
                if is_plausibly_alive(entry, wall_range_ms) {
                    if let KvValue::ZSet(z) = &entry.unwrap().value {
                        if z.score(m)
                            .and_then(|s| decode_geohash_wgs84(s.get()))
                            .is_none()
                        {
                            return true;
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}
