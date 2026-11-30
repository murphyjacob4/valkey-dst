// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Per-node piecewise-linear `sim_us <-> wall_ms` clock model reconstructed from
//! `simfaults_trace.jsonl` and `Boot` wall-clock anchors.

use dst_schema::{ClockTarget, SimFaultsEventKind, SimFaultsTraceRecord};
use std::collections::{BTreeMap, BTreeSet};

/// Shadow v3.3.0 simulated epoch (`2000-01-01T00:00:00Z`) in milliseconds.
pub const SHADOW_EPOCH_MS: i64 = 946_684_800_000;

/// Tolerance window (`24h`) for recognizing a Shadow-epoch `Boot` wall-clock anchor.
const SHADOW_EPOCH_TOLERANCE_MS: i64 = 86_400_000;

/// Minimum effective clock rate (`1_000 / 1_000_000 = 0.1%`), preventing time reversal
/// under extreme negative `ClockSkew` values.
const MIN_SCALE_PPM: i64 = 1_000;

/// Nominal clock rate (`1.0x`) in parts per million.
const NOMINAL_SCALE_PPM: i64 = 1_000_000;

/// Half-open linear segment `[start_us, end_us)` mapping simulation microseconds to
/// virtual realtime wall microseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ClockSegment {
    start_us: u64,
    end_us: u64,
    start_wall_us: i128,
    skew_rem: i128,
    scale_ppm: i64,
}

impl ClockSegment {
    /// Evaluates virtual realtime wall microseconds at `sim_us` (`start_us <= sim_us <= end_us`).
    fn wall_us_at(&self, sim_us: u64) -> i128 {
        let dt = (sim_us.saturating_sub(self.start_us)) as i128;
        if dt == 0 || self.scale_ppm == NOMINAL_SCALE_PPM {
            return self.start_wall_us + dt;
        }
        let delta_ppm = (self.scale_ppm - NOMINAL_SCALE_PPM) as i128;
        let num = dt * delta_ppm + self.skew_rem;
        let extra = num / (NOMINAL_SCALE_PPM as i128);
        self.start_wall_us + dt + extra
    }

    /// Evaluates `(wall_us, next_skew_rem)` at `sim_us` (`start_us <= sim_us <= end_us`).
    fn advance_to(&self, sim_us: u64) -> (i128, i128) {
        let dt = (sim_us.saturating_sub(self.start_us)) as i128;
        if dt == 0 || self.scale_ppm == NOMINAL_SCALE_PPM {
            return (self.start_wall_us + dt, self.skew_rem);
        }
        let delta_ppm = (self.scale_ppm - NOMINAL_SCALE_PPM) as i128;
        let num = dt * delta_ppm + self.skew_rem;
        let extra = num / (NOMINAL_SCALE_PPM as i128);
        let next_rem = num % (NOMINAL_SCALE_PPM as i128);
        (self.start_wall_us + dt + extra, next_rem)
    }
}

/// Instantaneous jump sample at `t_us`, retaining pre-jump and intermediate values so
/// `[invoke_us, complete_us]` range scans cover all observable wall times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JumpSample {
    t_us: u64,
    min_wall_us: i128,
    max_wall_us: i128,
}

#[derive(Clone, Copy, Debug)]
enum PointEvent {
    SetWallMs(i64),
    StepUs(i64),
}

#[derive(Clone, Copy, Debug)]
struct SkewWindow {
    start_us: u64,
    end_us: u64,
    ppm: i32,
}

/// Per-node piecewise-linear clock model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeClockModel {
    base_wall_ms: i64,
    segments: Vec<ClockSegment>,
    jumps: Vec<JumpSample>,
    pauses: Vec<(u64, u64)>,
}

impl NodeClockModel {
    /// Constructs a `NodeClockModel` anchored at `base_wall_ms` (`sim_us == 0`) from
    /// all `SimFaultsTraceRecord`s belonging to a single node.
    pub fn from_events(base_wall_ms: i64, raw_events: &[&SimFaultsTraceRecord]) -> Self {
        let mut events: Vec<&SimFaultsTraceRecord> = raw_events.to_vec();
        events.sort_by_key(|ev| ev.t_us);

        let mut point_events: BTreeMap<u64, Vec<PointEvent>> = BTreeMap::new();
        let mut skews: Vec<SkewWindow> = Vec::new();
        let mut breakpoints: BTreeSet<u64> = BTreeSet::new();
        breakpoints.insert(0);

        let mut pauses: Vec<(u64, u64)> = Vec::new();
        let mut open_pause: Option<(u64, Option<u64>)> = None;

        for ev in &events {
            match ev.event {
                SimFaultsEventKind::ClockSet => {
                    if ev.clock != Some(ClockTarget::Monotonic) {
                        if let Some(w) = ev.wall_ms {
                            point_events
                                .entry(ev.t_us)
                                .or_default()
                                .push(PointEvent::SetWallMs(w));
                            breakpoints.insert(ev.t_us);
                        }
                    }
                }
                SimFaultsEventKind::ClockStep => {
                    if matches!(ev.clock, Some(ClockTarget::Realtime | ClockTarget::Both)) {
                        if let Some(d) = ev.delta_us {
                            point_events
                                .entry(ev.t_us)
                                .or_default()
                                .push(PointEvent::StepUs(d));
                            breakpoints.insert(ev.t_us);
                        }
                    }
                }
                SimFaultsEventKind::ClockSkew => {
                    if matches!(ev.clock, Some(ClockTarget::Realtime | ClockTarget::Both)) {
                        if let Some(ppm) = ev.ppm {
                            let start_us = ev
                                .start_ms
                                .map(|m| m.saturating_mul(1_000))
                                .unwrap_or(ev.t_us);
                            let end_us = ev
                                .end_ms
                                .map(|m| m.saturating_mul(1_000))
                                .unwrap_or(u64::MAX);
                            if start_us < end_us {
                                skews.push(SkewWindow {
                                    start_us,
                                    end_us,
                                    ppm,
                                });
                                breakpoints.insert(start_us);
                                if end_us < u64::MAX {
                                    breakpoints.insert(end_us);
                                }
                            }
                        }
                    }
                }
                SimFaultsEventKind::PauseEnter => match &mut open_pause {
                    None => open_pause = Some((ev.t_us, ev.end_ms)),
                    Some((_, cur_end)) => {
                        if let Some(e) = ev.end_ms {
                            *cur_end = Some(cur_end.map_or(e, |prev| prev.max(e)));
                        }
                    }
                },
                SimFaultsEventKind::PauseExit => {
                    if let Some((enter_us, _)) = open_pause.take() {
                        pauses.push((enter_us, ev.t_us.max(enter_us)));
                    } else if let Some(dur) = ev.duration_us {
                        pauses.push((ev.t_us.saturating_sub(dur), ev.t_us));
                    } else if let Some(start_ms) = ev.start_ms {
                        let start_us = start_ms.saturating_mul(1_000);
                        pauses.push((start_us.min(ev.t_us), ev.t_us));
                    }
                }
                SimFaultsEventKind::PartitionApply
                | SimFaultsEventKind::PartitionHeal
                | SimFaultsEventKind::FdCloseWhileInEpoll
                | SimFaultsEventKind::FdEpollSummary => {}
            }
        }

        if let Some((enter_us, end_ms)) = open_pause {
            let exit_us = end_ms
                .map(|m| m.saturating_mul(1_000).max(enter_us))
                .unwrap_or(u64::MAX);
            pauses.push((enter_us, exit_us));
        }

        let bp_vec: Vec<u64> = breakpoints.into_iter().collect();
        let mut segments: Vec<ClockSegment> = Vec::with_capacity(bp_vec.len());
        let mut jumps = Vec::new();

        let mut cur_wall_us: i128 = (base_wall_ms as i128) * 1_000;
        let mut cur_rem: i128 = 0;

        for (idx, &t_us) in bp_vec.iter().enumerate() {
            if let Some(prev_seg) = segments.last() {
                let (w, rem) = prev_seg.advance_to(t_us);
                cur_wall_us = w;
                cur_rem = rem;
            }

            if let Some(pevs) = point_events.get(&t_us) {
                let mut min_w = cur_wall_us;
                let mut max_w = cur_wall_us;
                for &pev in pevs {
                    match pev {
                        PointEvent::SetWallMs(w_ms) => {
                            cur_wall_us = (w_ms as i128) * 1_000;
                            cur_rem = 0;
                        }
                        PointEvent::StepUs(delta_us) => {
                            cur_wall_us += delta_us as i128;
                        }
                    }
                    min_w = min_w.min(cur_wall_us);
                    max_w = max_w.max(cur_wall_us);
                }
                jumps.push(JumpSample {
                    t_us,
                    min_wall_us: min_w,
                    max_wall_us: max_w,
                });
            }

            let next_t = bp_vec.get(idx + 1).copied().unwrap_or(u64::MAX);
            let scale_ppm = active_scale_ppm(&skews, t_us);
            segments.push(ClockSegment {
                start_us: t_us,
                end_us: next_t,
                start_wall_us: cur_wall_us,
                skew_rem: cur_rem,
                scale_ppm,
            });
        }

        Self {
            base_wall_ms,
            segments,
            jumps,
            pauses,
        }
    }

    /// Returns the base `t = 0` wall-clock origin in milliseconds.
    pub fn base_wall_ms(&self) -> i64 {
        self.base_wall_ms
    }

    /// Returns the recorded `(enter_us, exit_us)` pause intervals for this node.
    pub fn pause_intervals(&self) -> &[(u64, u64)] {
        &self.pauses
    }

    /// Returns virtual realtime wall-clock milliseconds at `sim_us` (post any events at `sim_us`).
    pub fn wall_ms_at(&self, sim_us: u64) -> i64 {
        let idx = self
            .segments
            .partition_point(|seg| seg.start_us <= sim_us)
            .saturating_sub(1);
        let wall_us = self.segments[idx].wall_us_at(sim_us);
        wall_us_to_ms(wall_us)
    }

    /// Returns `(min_wall_ms - 1, max_wall_ms + 1)` over all virtual wall-clock timestamps
    /// observable during `[invoke_us, complete_us]`, including pre-jump and post-jump states
    /// across any intermediate `ClockSet`/`ClockStep`/`ClockSkew` breakpoints.
    pub fn wall_clock_range_ms(&self, invoke_us: u64, complete_us: u64) -> (i64, i64) {
        let (lo_us, hi_us) = if invoke_us <= complete_us {
            (invoke_us, complete_us)
        } else {
            (complete_us, invoke_us)
        };

        let mut min_us = i128::MAX;
        let mut max_us = i128::MIN;

        let first_idx = self
            .segments
            .partition_point(|seg| seg.start_us <= lo_us)
            .saturating_sub(1);

        for seg in &self.segments[first_idx..] {
            if seg.start_us > hi_us {
                break;
            }
            let a = lo_us.max(seg.start_us);
            let b = hi_us.min(seg.end_us);
            if a <= b {
                // Every segment has `scale_ppm >= MIN_SCALE_PPM > 0`, so its endpoints
                // are the exact minimum and maximum over `[a, b]`.
                let wa = seg.wall_us_at(a);
                let wb = seg.wall_us_at(b);
                min_us = min_us.min(wa).min(wb);
                max_us = max_us.max(wa).max(wb);
            }
        }

        let jump_start = self.jumps.partition_point(|j| j.t_us < lo_us);
        for j in &self.jumps[jump_start..] {
            if j.t_us > hi_us {
                break;
            }
            min_us = min_us.min(j.min_wall_us);
            max_us = max_us.max(j.max_wall_us);
        }

        let min_ms = wall_us_to_ms(min_us);
        let max_ms = wall_us_to_ms(max_us);
        (min_ms.saturating_sub(1), max_ms.saturating_add(1))
    }

    /// Returns the maximum forward virtual wall-clock advance (in milliseconds, plus `2 ms`
    /// truncation slack) observable across any ordered pair `invoke_us <= t1 <= t2 <= complete_us`.
    ///
    /// Unlike `wall_clock_range_ms().1 - wall_clock_range_ms().0`, this respects chronological
    /// order across backward `ClockStep`/`ClockSet` jumps so a backward jump never inflates
    /// elapsed wall time.
    pub fn max_wall_advance_ms(&self, invoke_us: u64, complete_us: u64) -> i64 {
        if complete_us < invoke_us {
            return 0;
        }

        let first_idx = self
            .segments
            .partition_point(|seg| seg.start_us <= invoke_us)
            .saturating_sub(1);

        let mut min_seen = i128::MAX;
        let mut best_adv: i128 = 0;
        let mut observe = |w: i128| {
            if min_seen != i128::MAX {
                best_adv = best_adv.max(w - min_seen);
            }
            min_seen = min_seen.min(w);
        };

        // If `invoke_us` lands exactly on a jump breakpoint, the pre-jump wall time at
        // `invoke_us` is also observable before the jump takes effect.
        if first_idx > 0 && self.segments[first_idx].start_us == invoke_us {
            observe(self.segments[first_idx - 1].wall_us_at(invoke_us));
        }

        for seg in &self.segments[first_idx..] {
            if seg.start_us > complete_us {
                break;
            }
            let a = invoke_us.max(seg.start_us);
            let b = complete_us.min(seg.end_us);
            if a <= b {
                observe(seg.wall_us_at(a));
                if b > a {
                    observe(seg.wall_us_at(b));
                }
            }
        }

        let adv_ms = ((best_adv.max(0) + 999) / 1_000).min(i64::MAX as i128) as i64;
        adv_ms.saturating_add(2)
    }
}

/// Multi-node clock model mapping `node_id -> NodeClockModel`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClockModel {
    nodes: BTreeMap<String, NodeClockModel>,
}

impl ClockModel {
    /// Creates an empty clock model (all unknown nodes default to `SHADOW_EPOCH_MS` with no faults).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a per-node clock model from `simfaults_trace` and per-node `(boot_t_us, boot_wall_ms)`
    /// anchors extracted from `node_trace.jsonl` `Boot` lifecycle records.
    pub fn from_traces(
        simfaults_trace: &[SimFaultsTraceRecord],
        boot_anchors: &BTreeMap<String, (u64, i64)>,
    ) -> Self {
        let mut by_node: BTreeMap<String, Vec<&SimFaultsTraceRecord>> = BTreeMap::new();
        for ev in simfaults_trace {
            by_node.entry(ev.node_id.clone()).or_default().push(ev);
        }
        for node_id in boot_anchors.keys() {
            by_node.entry(node_id.clone()).or_default();
        }

        let mut nodes = BTreeMap::new();
        for (node_id, evs) in by_node {
            let base_wall_ms = resolve_base_wall_ms(boot_anchors.get(&node_id).copied());
            nodes.insert(node_id, NodeClockModel::from_events(base_wall_ms, &evs));
        }

        Self { nodes }
    }

    /// Returns the clock model for `node_id`, if present.
    pub fn node(&self, node_id: &str) -> Option<&NodeClockModel> {
        self.nodes.get(node_id)
    }

    /// Returns virtual realtime wall-clock milliseconds for `node_id` at `sim_us`.
    pub fn wall_ms_at(&self, node_id: &str, sim_us: u64) -> i64 {
        match self.nodes.get(node_id) {
            Some(m) => m.wall_ms_at(sim_us),
            None => SHADOW_EPOCH_MS.saturating_add((sim_us / 1_000) as i64),
        }
    }

    /// Returns `[w_lo_ms, w_hi_ms]` (including `±1 ms` truncation slack) over `[invoke_us, complete_us]`.
    pub fn wall_clock_range_ms(
        &self,
        node_id: &str,
        invoke_us: u64,
        complete_us: u64,
    ) -> (i64, i64) {
        match self.nodes.get(node_id) {
            Some(m) => m.wall_clock_range_ms(invoke_us, complete_us),
            None => {
                let (lo_us, hi_us) = if invoke_us <= complete_us {
                    (invoke_us, complete_us)
                } else {
                    (complete_us, invoke_us)
                };
                let lo_ms = SHADOW_EPOCH_MS
                    .saturating_add((lo_us / 1_000) as i64)
                    .saturating_sub(1);
                let hi_ms = SHADOW_EPOCH_MS
                    .saturating_add((hi_us / 1_000) as i64)
                    .saturating_add(1);
                (lo_ms, hi_ms)
            }
        }
    }

    /// Returns the maximum forward virtual wall-clock advance (in milliseconds, plus `2 ms`
    /// truncation slack) observable across any ordered pair `invoke_us <= t1 <= t2 <= complete_us`.
    pub fn max_wall_advance_ms(&self, node_id: &str, invoke_us: u64, complete_us: u64) -> i64 {
        match self.nodes.get(node_id) {
            Some(m) => m.max_wall_advance_ms(invoke_us, complete_us),
            None => {
                if complete_us < invoke_us {
                    return 0;
                }
                let dt_us = complete_us - invoke_us;
                let dt_ms = (dt_us as u128).div_ceil(1_000).min(i64::MAX as u128) as i64;
                dt_ms.saturating_add(2)
            }
        }
    }

    /// Returns the recorded `(enter_us, exit_us)` pause intervals for `node_id`.
    pub fn pause_intervals(&self, node_id: &str) -> &[(u64, u64)] {
        match self.nodes.get(node_id) {
            Some(m) => m.pause_intervals(),
            None => &[],
        }
    }
}

fn resolve_base_wall_ms(anchor: Option<(u64, i64)>) -> i64 {
    let Some((boot_t_us, boot_wall_ms)) = anchor else {
        return SHADOW_EPOCH_MS;
    };
    let elapsed_ms = (boot_t_us / 1_000) as i64;
    let shadow_expected = SHADOW_EPOCH_MS.saturating_add(elapsed_ms);
    if boot_wall_ms.abs_diff(shadow_expected) <= SHADOW_EPOCH_TOLERANCE_MS as u64 {
        SHADOW_EPOCH_MS
    } else {
        boot_wall_ms.saturating_sub(elapsed_ms)
    }
}

fn active_scale_ppm(skews: &[SkewWindow], at_us: u64) -> i64 {
    let mut total_ppm: i128 = 0;
    for s in skews {
        if s.start_us <= at_us && at_us < s.end_us {
            total_ppm += s.ppm as i128;
        }
    }
    let scale = (NOMINAL_SCALE_PPM as i128) + total_ppm;
    scale.clamp(MIN_SCALE_PPM as i128, i64::MAX as i128) as i64
}

fn wall_us_to_ms(wall_us: i128) -> i64 {
    wall_us
        .div_euclid(1_000)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_event(t_us: u64, node_id: &str, event: SimFaultsEventKind) -> SimFaultsTraceRecord {
        SimFaultsTraceRecord {
            t_us,
            node_id: node_id.to_owned(),
            event,
            clock: None,
            wall_ms: None,
            delta_us: None,
            ppm: None,
            start_ms: None,
            end_ms: None,
            freeze_monotonic: None,
            duration_us: None,
            src: None,
            dst: None,
            port: None,
            mode: None,
            direction: None,
            fd: None,
            open_accepted_tcp_fds: None,
            open_connect_tcp_fds: None,
            epoll_registered_fds: None,
            total_accepts: None,
            total_closes: None,
            close_while_in_epoll_count: None,
        }
    }

    #[test]
    fn shadow_epoch_default_and_native_boot_anchor() {
        let mut anchors = BTreeMap::new();
        // Close to Shadow epoch (50ms after t=0, within 24h) -> snaps to SHADOW_EPOCH_MS.
        anchors.insert("n1".to_owned(), (50_000, SHADOW_EPOCH_MS + 52));
        // Native host epoch (2026) -> anchors directly from boot_wall_ms - boot_t_us/1000.
        let host_origin_ms = 1_780_000_000_000i64;
        anchors.insert("n2".to_owned(), (120_000, host_origin_ms + 120));

        let model = ClockModel::from_traces(&[], &anchors);
        assert_eq!(model.wall_ms_at("n1", 0), SHADOW_EPOCH_MS);
        assert_eq!(model.wall_ms_at("n1", 5_500_000), SHADOW_EPOCH_MS + 5_500);
        assert_eq!(model.wall_ms_at("n2", 0), host_origin_ms);
        assert_eq!(model.wall_ms_at("n2", 500_000), host_origin_ms + 500);
        // Unknown node defaults to SHADOW_EPOCH_MS.
        assert_eq!(model.wall_ms_at("n3", 2_000), SHADOW_EPOCH_MS + 2);
        assert_eq!(
            model.wall_clock_range_ms("n1", 10_000, 15_000),
            (SHADOW_EPOCH_MS + 9, SHADOW_EPOCH_MS + 16)
        );
    }

    #[test]
    fn forward_and_backward_clock_step_and_monotonic_ignored() {
        let mut step_fwd = mk_event(1_000_000, "n1", SimFaultsEventKind::ClockStep);
        step_fwd.clock = Some(ClockTarget::Realtime);
        step_fwd.delta_us = Some(5_000_000); // +5000 ms

        let mut step_mono = mk_event(2_000_000, "n1", SimFaultsEventKind::ClockStep);
        step_mono.clock = Some(ClockTarget::Monotonic);
        step_mono.delta_us = Some(99_000_000); // ignored for realtime

        let mut step_bwd = mk_event(3_000_000, "n1", SimFaultsEventKind::ClockStep);
        step_bwd.clock = Some(ClockTarget::Both);
        step_bwd.delta_us = Some(-10_000_000); // -10000 ms

        let model = ClockModel::from_traces(&[step_bwd, step_fwd, step_mono], &BTreeMap::new());

        assert_eq!(model.wall_ms_at("n1", 999_000), SHADOW_EPOCH_MS + 999);
        assert_eq!(model.wall_ms_at("n1", 1_000_000), SHADOW_EPOCH_MS + 6_000);
        assert_eq!(model.wall_ms_at("n1", 2_500_000), SHADOW_EPOCH_MS + 7_500);
        assert_eq!(model.wall_ms_at("n1", 3_000_000), SHADOW_EPOCH_MS - 2_000);
        assert_eq!(model.wall_ms_at("n1", 4_000_000), SHADOW_EPOCH_MS - 1_000);

        // Window spanning the backward jump at 3_000_000 us:
        // [2_500_000, 3_000_000) covers +7500..+8000ms; [3_000_000, 3_500_000] covers -2000..-1500ms.
        assert_eq!(
            model.wall_clock_range_ms("n1", 2_500_000, 3_500_000),
            (SHADOW_EPOCH_MS - 2_001, SHADOW_EPOCH_MS + 8_001)
        );
    }

    #[test]
    fn clock_set_and_multi_segment_range() {
        let target_wall = SHADOW_EPOCH_MS + 60_000;
        let mut set_ev = mk_event(2_000_000, "n1", SimFaultsEventKind::ClockSet);
        set_ev.clock = Some(ClockTarget::Realtime);
        set_ev.wall_ms = Some(target_wall);

        let mut step_ev = mk_event(4_000_000, "n1", SimFaultsEventKind::ClockStep);
        step_ev.clock = Some(ClockTarget::Realtime);
        step_ev.delta_us = Some(-30_000_000); // -30_000 ms

        let model = ClockModel::from_traces(&[set_ev, step_ev], &BTreeMap::new());

        assert_eq!(model.wall_ms_at("n1", 1_500_000), SHADOW_EPOCH_MS + 1_500);
        assert_eq!(model.wall_ms_at("n1", 2_000_000), target_wall);
        assert_eq!(model.wall_ms_at("n1", 3_000_000), target_wall + 1_000);
        assert_eq!(model.wall_ms_at("n1", 4_000_000), target_wall - 28_000);

        // Window spanning both ClockSet (+60s) and ClockStep (-30s):
        // min is at 1_000_000 (+1_000ms), max is right before 4_000_000 (+62_000ms).
        assert_eq!(
            model.wall_clock_range_ms("n1", 1_000_000, 5_000_000),
            (SHADOW_EPOCH_MS + 999, SHADOW_EPOCH_MS + 62_001)
        );
    }

    #[test]
    fn clock_skew_positive_negative_and_clamped() {
        // +500_000 ppm (1.5x) over [1000ms, 3000ms] -> advances 3000ms in 2000ms sim time.
        let mut skew_pos = mk_event(1_000_000, "n1", SimFaultsEventKind::ClockSkew);
        skew_pos.clock = Some(ClockTarget::Realtime);
        skew_pos.ppm = Some(500_000);
        skew_pos.start_ms = Some(1_000);
        skew_pos.end_ms = Some(3_000);

        // -500_000 ppm (0.5x) over [5000ms, 7000ms] -> advances 1000ms in 2000ms sim time.
        let mut skew_neg = mk_event(5_000_000, "n1", SimFaultsEventKind::ClockSkew);
        skew_neg.clock = Some(ClockTarget::Both);
        skew_neg.ppm = Some(-500_000);
        skew_neg.start_ms = Some(5_000);
        skew_neg.end_ms = Some(7_000);

        // Extreme negative skew (-2_000_000 ppm) clamped to 1_000/1_000_000 (0.1%) over [10000ms, 11000ms].
        let mut skew_clamp = mk_event(10_000_000, "n1", SimFaultsEventKind::ClockSkew);
        skew_clamp.clock = Some(ClockTarget::Realtime);
        skew_clamp.ppm = Some(-2_000_000);
        skew_clamp.start_ms = Some(10_000);
        skew_clamp.end_ms = Some(11_000);

        let model = ClockModel::from_traces(&[skew_pos, skew_neg, skew_clamp], &BTreeMap::new());

        assert_eq!(model.wall_ms_at("n1", 1_000_000), SHADOW_EPOCH_MS + 1_000);
        assert_eq!(model.wall_ms_at("n1", 2_000_000), SHADOW_EPOCH_MS + 2_500);
        assert_eq!(model.wall_ms_at("n1", 3_000_000), SHADOW_EPOCH_MS + 4_000);
        assert_eq!(model.wall_ms_at("n1", 5_000_000), SHADOW_EPOCH_MS + 6_000);
        assert_eq!(model.wall_ms_at("n1", 7_000_000), SHADOW_EPOCH_MS + 7_000);
        assert_eq!(model.wall_ms_at("n1", 10_000_000), SHADOW_EPOCH_MS + 10_000);
        // 1000 ms at 0.1% rate -> +1 ms.
        assert_eq!(model.wall_ms_at("n1", 11_000_000), SHADOW_EPOCH_MS + 10_001);
        assert_eq!(model.wall_ms_at("n1", 12_000_000), SHADOW_EPOCH_MS + 11_001);
    }

    #[test]
    fn pause_intervals_recorded() {
        let mut p1_enter = mk_event(1_000_000, "n1", SimFaultsEventKind::PauseEnter);
        p1_enter.start_ms = Some(1_000);
        p1_enter.end_ms = Some(1_500);
        let mut p1_exit = mk_event(1_500_000, "n1", SimFaultsEventKind::PauseExit);
        p1_exit.duration_us = Some(500_000);

        let mut p2_enter = mk_event(4_000_000, "n1", SimFaultsEventKind::PauseEnter);
        p2_enter.end_ms = Some(4_200);

        let model = ClockModel::from_traces(&[p1_enter, p1_exit, p2_enter], &BTreeMap::new());
        assert_eq!(
            model.pause_intervals("n1"),
            &[(1_000_000, 1_500_000), (4_000_000, 4_200_000)]
        );
        assert_eq!(model.pause_intervals("other"), &[]);
    }

    #[test]
    fn max_wall_advance_respects_forward_and_backward_jumps() {
        let mut fwd = mk_event(1_010_000, "n1", SimFaultsEventKind::ClockStep);
        fwd.clock = Some(ClockTarget::Realtime);
        fwd.delta_us = Some(5_000_000); // +5000 ms

        let mut bwd = mk_event(2_010_000, "n1", SimFaultsEventKind::ClockStep);
        bwd.clock = Some(ClockTarget::Realtime);
        bwd.delta_us = Some(-5_000_000); // -5000 ms

        let model = ClockModel::from_traces(&[fwd, bwd], &BTreeMap::new());
        // Normal 50ms interval: 50ms + 2ms slack = 52ms.
        assert_eq!(model.max_wall_advance_ms("n1", 100_000, 150_000), 52);
        // Interval spanning +5000ms forward jump: 20ms + 5000ms + 2ms = 5022ms.
        assert_eq!(model.max_wall_advance_ms("n1", 1_000_000, 1_020_000), 5_022);
        // Interval spanning -5000ms backward jump: only 10ms forward in each half -> 12ms.
        assert_eq!(model.max_wall_advance_ms("n1", 2_000_000, 2_020_000), 12);
    }
}
