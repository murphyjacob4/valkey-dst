// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `NoFdOrEventLoopLeak` safety invariant (M8): detects file-descriptor leaks, epoll
//! close-while-registered bugs, leaked `ae` / `AE_HIGH_PRIORITY` event-loop registrations,
//! stuck client/TLS pending lists, and post-quiesce event-loop busy-spins across ALL runs
//! (and especially under adversarial TLS handshake churn and socket I/O faults).
//!
//! Combines two independent telemetry layers:
//! - **Layer A (`simfaults_trace.jsonl`)**: `FdCloseWhileInEpoll` immediate safety events
//!   and periodic/exit `FdEpollSummary` FD & kernel-epoll counters from `libsimfaults_preload.so`.
//! - **Layer B (`node_trace.jsonl`)**: boot-baseline and periodic `EventLoopState` snapshots
//!   from `DST_TRACE_EVENTLOOP_STATE()` inside `valkey-server`.

use crate::durability::{EventLoopStateSample, NodeTimeline};
use crate::plugin::{CheckContext, Invariant, InvariantCategory, Violation, ViolationSink};
use dst_schema::{
    ByteStr, EndpointSelector, LifecycleEvent, NodeTracePayload, SimFaultsEventKind,
    SimFaultsTraceRecord, SupervisorEventKind, TopologyMode, WorkerTargetPolicy,
};
use std::collections::BTreeSet;

/// Grace margin after `sim-client`'s `clean_shutdown()` (`stop_time_ms`) for TCP FINs to
/// reach `valkey-server` and be processed via `freeClient()` + `close()`.
const POST_SHUTDOWN_SETTLE_US: u64 = 50_000;

/// Small slack for transient in-flight ops when evaluating `clients_to_close` and
/// `tls_pending_list_len` inside the pre-shutdown drain window (Regime 2).
const IN_FLIGHT_OP_SLACK_US: u64 = 10_000;

/// Minimum interval between consecutive idle `EventLoopState` samples before checking the
/// `ae_poll_wakeups` rate for a busy-spin.
const BUSY_SPIN_MIN_DT_US: u64 = 150_000;

/// Minimum raw wakeup count delta inside an idle interval before flagging a busy-spin.
const BUSY_SPIN_MIN_DELTA: u64 = 500;

/// Maximum legitimate idle `ae_poll_wakeups` per second after quiesce (normal idle runs are
/// ~10-200/s across Standalone/Replication/Cluster; level-triggered EOF/TLS spins hit 10k+/s).
const BUSY_SPIN_MAX_WAKEUPS_PER_SEC: u128 = 2_000;

/// Fallback boot-idle FD registration baseline when only a single `EventLoopState` or
/// `FdEpollSummary` sample is present on the final boot (e.g. minimal synthetic tests or
/// late-reboot runs). Covers IPv4/IPv6 data + TLS + cluster listeners and internal pipes.
const SINGLE_SAMPLE_IDLE_FD_BASELINE: u32 = 8;

/// Safety invariant enforcing zero FD leaks, zero epoll close-while-registered bugs,
/// clean post-quiesce `ae` / TLS state convergence, and zero idle event-loop busy-spins.
pub struct NoFdOrEventLoopLeak;

impl Invariant for NoFdOrEventLoopLeak {
    fn name(&self) -> &'static str {
        "NoFdOrEventLoopLeak"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        // Part A: Immediate unconditional safety check on `FdCloseWhileInEpoll`
        // (active even on `no_quiesce` runs and dead nodes).
        check_fd_close_while_in_epoll(self.name(), self.category(), ctx, out);

        // Parts B & C require a quiesced run.
        if ctx.workload.timing.no_quiesce || ctx.schedule.quiesce.no_quiesce {
            return;
        }

        let stop_time_us = effective_stop_time_us(ctx);
        let drain_start_us =
            stop_time_us.saturating_sub(ctx.workload.timing.drain_lead_ms.saturating_mul(1_000));
        let tls_fault_stop_us = ctx
            .workload
            .timing
            .fault_stop_ms
            .saturating_mul(1_000)
            .min(drain_start_us);

        let mut node_ids: BTreeSet<String> = BTreeSet::new();
        for spec in &ctx.schedule.topology.nodes {
            node_ids.insert(spec.node_id.clone());
        }
        for nid in ctx.nodes.keys() {
            node_ids.insert(nid.clone());
        }
        for nid in ctx.run.simfaults_traces.keys() {
            node_ids.insert(nid.clone());
        }

        let peer_count = ctx.schedule.topology.nodes.len().saturating_sub(1) as u32;
        let (peer_inbound_max, peer_total_max) =
            peer_fd_bounds(ctx.schedule.topology.mode, peer_count);

        for node_id in &node_ids {
            let Some(tl) = ctx.nodes.get(node_id) else {
                continue;
            };
            let Some(final_boot) = tl.boots.last() else {
                continue;
            };
            if !node_alive_at_quiesce(
                ctx,
                node_id,
                final_boot.boot_id,
                final_boot.end_t_us,
                stop_time_us,
            ) {
                continue;
            }

            let mut boot_el: Vec<&EventLoopStateSample> = tl
                .eventloop_states
                .iter()
                .filter(|s| s.boot_id == final_boot.boot_id)
                .collect();
            boot_el.sort_by_key(|s| (s.t_us, s.seq));

            let mut boot_sf: Vec<&SimFaultsTraceRecord> = ctx
                .run
                .simfaults_traces
                .get(node_id)
                .map(|recs| {
                    recs.iter()
                        .filter(|r| {
                            r.event == SimFaultsEventKind::FdEpollSummary
                                && r.t_us >= final_boot.t_us
                        })
                        .collect()
                })
                .unwrap_or_default();
            boot_sf.sort_by_key(|r| r.t_us);

            // Part B: Post-quiesce FD, client, epoll, ae, and TLS pending-list convergence.
            check_post_quiesce_convergence(
                self.name(),
                self.category(),
                ctx,
                node_id,
                final_boot.boot_id,
                &boot_el,
                &boot_sf,
                stop_time_us,
                drain_start_us,
                peer_inbound_max,
                peer_total_max,
                out,
            );

            // Part C: Post-quiesce idle event-loop busy-spin detection.
            let idle_start_us =
                drain_start_us.max(tls_fault_stop_us.saturating_add(POST_SHUTDOWN_SETTLE_US));
            check_idle_eventloop_busy_spin(
                self.name(),
                self.category(),
                ctx,
                node_id,
                tl,
                final_boot.boot_id,
                &boot_el,
                idle_start_us,
                out,
            );
        }
    }
}

fn check_fd_close_while_in_epoll(
    inv_name: &'static str,
    category: InvariantCategory,
    ctx: &CheckContext<'_>,
    out: &mut ViolationSink,
) {
    for (node_id, recs) in &ctx.run.simfaults_traces {
        let mut sorted: Vec<(usize, &SimFaultsTraceRecord)> = recs.iter().enumerate().collect();
        sorted.sort_by_key(|&(idx, r)| (r.t_us, idx));

        let mut saw_explicit_event = false;
        for &(_, rec) in &sorted {
            if rec.event == SimFaultsEventKind::FdCloseWhileInEpoll {
                saw_explicit_event = true;
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` closed fd {:?} while still registered in epoll at t_us={}",
                        rec.fd, rec.t_us
                    ),
                    node_id: Some(node_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "fd_close_while_in_epoll",
                        "t_us": rec.t_us,
                        "fd": rec.fd,
                        "epoll_registered_fds": rec.epoll_registered_fds,
                        "close_while_in_epoll_count": rec.close_while_in_epoll_count,
                    }),
                });
            }
        }

        // Belt-and-suspenders: if summary reports a non-zero cumulative count without an
        // individual event record, still flag the safety violation.
        if !saw_explicit_event {
            if let Some(&(_, rec)) = sorted.iter().rev().find(|&&(_, r)| {
                r.event == SimFaultsEventKind::FdEpollSummary
                    && r.close_while_in_epoll_count.unwrap_or(0) > 0
            }) {
                let count = rec.close_while_in_epoll_count.unwrap_or(0);
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` fd_epoll_summary reports close_while_in_epoll_count={count} at t_us={}",
                        rec.t_us
                    ),
                    node_id: Some(node_id.clone()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "fd_close_while_in_epoll",
                        "t_us": rec.t_us,
                        "fd": rec.fd,
                        "epoll_registered_fds": rec.epoll_registered_fds,
                        "close_while_in_epoll_count": count,
                        "source": "fd_epoll_summary",
                    }),
                });
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RegimeBounds {
    regime: &'static str,
    is_post_shutdown: bool,
    expected_open_accepted: u32,
    expected_clients: u32,
}

fn compute_regime_bounds(
    ctx: &CheckContext<'_>,
    node_id: &str,
    sample_t_us: u64,
    stop_time_us: u64,
    peer_inbound_max: u32,
    peer_total_max: u32,
) -> RegimeBounds {
    let is_post_shutdown =
        stop_time_us > 0 && sample_t_us >= stop_time_us.saturating_add(POST_SHUTDOWN_SETTLE_US);
    if is_post_shutdown {
        RegimeBounds {
            regime: "post_shutdown",
            is_post_shutdown: true,
            expected_open_accepted: peer_inbound_max.saturating_add(2),
            expected_clients: peer_total_max.saturating_add(2),
        }
    } else {
        let workers = expected_worker_conns_for_node(ctx, node_id);
        let observers = expected_observer_conns_for_node(ctx, node_id);
        let client_conns = workers.saturating_add(observers);
        RegimeBounds {
            regime: "drain_window",
            is_post_shutdown: false,
            expected_open_accepted: client_conns
                .saturating_add(peer_inbound_max)
                .saturating_add(3),
            expected_clients: client_conns
                .saturating_add(peer_total_max)
                .saturating_add(3),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_post_quiesce_convergence(
    inv_name: &'static str,
    category: InvariantCategory,
    ctx: &CheckContext<'_>,
    node_id: &str,
    boot_id: u32,
    boot_el: &[&EventLoopStateSample],
    boot_sf: &[&SimFaultsTraceRecord],
    stop_time_us: u64,
    drain_start_us: u64,
    peer_inbound_max: u32,
    peer_total_max: u32,
    out: &mut ViolationSink,
) {
    let baseline_el = if boot_el.len() >= 2 {
        boot_el.first().copied()
    } else {
        None
    };

    // Layer A (`FdEpollSummary` from `libsimfaults_preload.so`).
    if let Some(&final_sf) = boot_sf.last() {
        if final_sf.t_us >= drain_start_us {
            let bounds = compute_regime_bounds(
                ctx,
                node_id,
                final_sf.t_us,
                stop_time_us,
                peer_inbound_max,
                peer_total_max,
            );

            if let Some(open_acc) = final_sf.open_accepted_tcp_fds {
                if open_acc > bounds.expected_open_accepted {
                    out.emit(Violation {
                        invariant: inv_name,
                        category,
                        message: format!(
                            "node `{node_id}` boot_id={boot_id} leaked accepted TCP FDs at quiesce ({}): open_accepted_tcp_fds={open_acc} > expected_max={} (total_accepts={:?}, total_closes={:?})",
                            bounds.regime,
                            bounds.expected_open_accepted,
                            final_sf.total_accepts,
                            final_sf.total_closes
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "leaked_accepted_tcp_fds",
                            "boot_id": boot_id,
                            "t_us": final_sf.t_us,
                            "regime": bounds.regime,
                            "open_accepted_tcp_fds": open_acc,
                            "expected_max": bounds.expected_open_accepted,
                            "open_connect_tcp_fds": final_sf.open_connect_tcp_fds,
                            "total_accepts": final_sf.total_accepts,
                            "total_closes": final_sf.total_closes,
                        }),
                    });
                }
            }

            if let Some(epoll_fds) = final_sf.epoll_registered_fds {
                let base_epoll = if boot_sf.len() >= 2 {
                    let first = boot_sf[0];
                    first
                        .epoll_registered_fds
                        .unwrap_or(SINGLE_SAMPLE_IDLE_FD_BASELINE)
                        .saturating_sub(first.open_accepted_tcp_fds.unwrap_or(0))
                } else {
                    baseline_el.map_or(SINGLE_SAMPLE_IDLE_FD_BASELINE, |el| el.ae_registered_fds)
                };
                let max_epoll = base_epoll
                    .saturating_add(bounds.expected_open_accepted)
                    .saturating_add(peer_total_max)
                    .saturating_add(4);
                if epoll_fds > max_epoll {
                    out.emit(Violation {
                        invariant: inv_name,
                        category,
                        message: format!(
                            "node `{node_id}` boot_id={boot_id} leaked kernel epoll registrations at quiesce ({}): epoll_registered_fds={epoll_fds} > expected_max={max_epoll} (baseline={base_epoll})",
                            bounds.regime
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "leaked_epoll_registered_fds",
                            "boot_id": boot_id,
                            "t_us": final_sf.t_us,
                            "regime": bounds.regime,
                            "epoll_registered_fds": epoll_fds,
                            "base_epoll": base_epoll,
                            "expected_max": max_epoll,
                        }),
                    });
                }
            }
        }
    }

    // Layer B (`EventLoopState` from `valkey-server` `node_trace.jsonl`).
    if let Some(&final_el) = boot_el.last() {
        if final_el.t_us >= drain_start_us {
            let bounds = compute_regime_bounds(
                ctx,
                node_id,
                final_el.t_us,
                stop_time_us,
                peer_inbound_max,
                peer_total_max,
            );

            if final_el.clients_count > bounds.expected_clients {
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` boot_id={boot_id} leaked client entries at quiesce ({}): clients_count={} > expected_max={}",
                        bounds.regime, final_el.clients_count, bounds.expected_clients
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "leaked_clients",
                        "boot_id": boot_id,
                        "seq": final_el.seq,
                        "t_us": final_el.t_us,
                        "regime": bounds.regime,
                        "clients_count": final_el.clients_count,
                        "expected_max": bounds.expected_clients,
                    }),
                });
            }

            let base_ae =
                baseline_el.map_or(SINGLE_SAMPLE_IDLE_FD_BASELINE, |el| el.ae_registered_fds);
            let max_ae = base_ae
                .saturating_add(bounds.expected_open_accepted)
                .saturating_add(peer_total_max)
                .saturating_add(4);
            if final_el.ae_registered_fds > max_ae {
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` boot_id={boot_id} leaked ae file events at quiesce ({}): ae_registered_fds={} > expected_max={max_ae} (baseline={base_ae})",
                        bounds.regime, final_el.ae_registered_fds
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "leaked_ae_registered_fds",
                        "boot_id": boot_id,
                        "seq": final_el.seq,
                        "t_us": final_el.t_us,
                        "regime": bounds.regime,
                        "ae_registered_fds": final_el.ae_registered_fds,
                        "base_ae": base_ae,
                        "expected_max": max_ae,
                        "ae_maxfd": final_el.ae_maxfd,
                    }),
                });
            }

            let base_hp = baseline_el.map_or(0, |el| el.ae_high_priority_fds);
            let max_hp = base_hp.saturating_add(peer_total_max).saturating_add(2);
            if final_el.ae_high_priority_fds > max_hp {
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` boot_id={boot_id} leaked AE_HIGH_PRIORITY registrations at quiesce ({}): ae_high_priority_fds={} > expected_max={max_hp} (baseline={base_hp})",
                        bounds.regime, final_el.ae_high_priority_fds
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "leaked_ae_high_priority_fds",
                        "boot_id": boot_id,
                        "seq": final_el.seq,
                        "t_us": final_el.t_us,
                        "regime": bounds.regime,
                        "ae_high_priority_fds": final_el.ae_high_priority_fds,
                        "base_hp": base_hp,
                        "expected_max": max_hp,
                    }),
                });
            }

            let op_in_flight = !bounds.is_post_shutdown
                && has_overlapping_client_op(
                    ctx,
                    node_id,
                    final_el.t_us.saturating_sub(IN_FLIGHT_OP_SLACK_US),
                    final_el.t_us,
                );

            if final_el.clients_to_close > 0 && !op_in_flight {
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` boot_id={boot_id} has stuck clients_to_close={} at quiesce ({})",
                        final_el.clients_to_close, bounds.regime
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "stuck_clients_to_close",
                        "boot_id": boot_id,
                        "seq": final_el.seq,
                        "t_us": final_el.t_us,
                        "regime": bounds.regime,
                        "clients_to_close": final_el.clients_to_close,
                    }),
                });
            }

            if final_el.tls_pending_list_len > 0 && !op_in_flight {
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` boot_id={boot_id} has non-empty tls_pending_list_len={} at quiesce ({})",
                        final_el.tls_pending_list_len, bounds.regime
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "stuck_tls_pending_list",
                        "boot_id": boot_id,
                        "seq": final_el.seq,
                        "t_us": final_el.t_us,
                        "regime": bounds.regime,
                        "tls_pending_list_len": final_el.tls_pending_list_len,
                    }),
                });
            }

            if final_el.blocked_clients > 0
                && (bounds.is_post_shutdown
                    || !has_overlapping_blocking_op(ctx, node_id, final_el.t_us))
            {
                out.emit(Violation {
                    invariant: inv_name,
                    category,
                    message: format!(
                        "node `{node_id}` boot_id={boot_id} has stuck blocked_clients={} at quiesce ({}) with no active blocking op",
                        final_el.blocked_clients, bounds.regime
                    ),
                    node_id: Some(node_id.to_owned()),
                    op_id: None,
                    eu_id: None,
                    evidence: serde_json::json!({
                        "kind": "stuck_blocked_clients",
                        "boot_id": boot_id,
                        "seq": final_el.seq,
                        "t_us": final_el.t_us,
                        "regime": bounds.regime,
                        "blocked_clients": final_el.blocked_clients,
                    }),
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_idle_eventloop_busy_spin(
    inv_name: &'static str,
    category: InvariantCategory,
    ctx: &CheckContext<'_>,
    node_id: &str,
    tl: &NodeTimeline,
    boot_id: u32,
    boot_el: &[&EventLoopStateSample],
    idle_start_us: u64,
    out: &mut ViolationSink,
) {
    if boot_el.len() < 2 {
        return;
    }

    let snapshot_event_times: Vec<u64> = ctx
        .run
        .node_traces
        .get(node_id)
        .map(|recs| {
            recs.iter()
                .filter(|r| {
                    r.boot_id == boot_id
                        && matches!(
                            r.payload,
                            NodeTracePayload::Lifecycle(
                                LifecycleEvent::SnapshotFork { .. }
                                    | LifecycleEvent::RdbSave { .. }
                                    | LifecycleEvent::ForklessComplete { .. }
                            )
                        )
                })
                .map(|r| r.t_us)
                .collect()
        })
        .unwrap_or_default();

    let mut worst: Option<(u128, u64, u64, &EventLoopStateSample, &EventLoopStateSample)> = None;
    for pair in boot_el.windows(2) {
        let prev = pair[0];
        let cur = pair[1];
        if prev.t_us < idle_start_us {
            continue;
        }
        let dt_us = cur.t_us.saturating_sub(prev.t_us);
        if dt_us < BUSY_SPIN_MIN_DT_US {
            continue;
        }
        let delta = cur.ae_poll_wakeups.saturating_sub(prev.ae_poll_wakeups);
        if delta < BUSY_SPIN_MIN_DELTA {
            continue;
        }
        let wakeups_per_sec = (u128::from(delta) * 1_000_000) / u128::from(dt_us);
        if wakeups_per_sec <= BUSY_SPIN_MAX_WAKEUPS_PER_SEC {
            continue;
        }
        if has_overlapping_client_op(ctx, node_id, prev.t_us, cur.t_us) {
            continue;
        }
        // Skip windows overlapping a recent background snapshot or replication sync.
        let snap_lo = prev.t_us.saturating_sub(500_000);
        if snapshot_event_times
            .iter()
            .any(|&t| t >= snap_lo && t <= cur.t_us)
        {
            continue;
        }
        let repl_lo = prev.t_us.saturating_sub(250_000);
        if tl
            .repl_syncs
            .iter()
            .any(|rs| rs.boot_id == boot_id && rs.t_us >= repl_lo && rs.t_us <= cur.t_us)
        {
            continue;
        }
        // Skip windows with heavy internal mutation bursts (e.g. mass TTL expiry).
        let eu_count = tl
            .units
            .iter()
            .filter(|eu| eu.id.boot_id == boot_id && eu.t_us >= prev.t_us && eu.t_us <= cur.t_us)
            .count();
        if eu_count > 5 {
            continue;
        }

        if worst.as_ref().is_none_or(|w| wakeups_per_sec > w.0) {
            worst = Some((wakeups_per_sec, delta, dt_us, prev, cur));
        }
    }

    if let Some((wakeups_per_sec, delta, dt_us, prev, cur)) = worst {
        out.emit(Violation {
            invariant: inv_name,
            category,
            message: format!(
                "node `{node_id}` boot_id={boot_id} event-loop busy-spin after quiesce: {wakeups_per_sec} wakeups/s (delta={delta} over {dt_us}us, t_us={}..{})",
                prev.t_us, cur.t_us
            ),
            node_id: Some(node_id.to_owned()),
            op_id: None,
            eu_id: None,
            evidence: serde_json::json!({
                "kind": "eventloop_busy_spin",
                "boot_id": boot_id,
                "prev_seq": prev.seq,
                "cur_seq": cur.seq,
                "prev_t_us": prev.t_us,
                "cur_t_us": cur.t_us,
                "dt_us": dt_us,
                "delta_wakeups": delta,
                "wakeups_per_sec": wakeups_per_sec as u64,
                "max_allowed_wakeups_per_sec": BUSY_SPIN_MAX_WAKEUPS_PER_SEC as u64,
                "ae_registered_fds": cur.ae_registered_fds,
                "clients_count": cur.clients_count,
                "tls_pending_list_len": cur.tls_pending_list_len,
            }),
        });
    }
}

fn effective_stop_time_us(ctx: &CheckContext<'_>) -> u64 {
    let wl_stop = ctx.workload.timing.stop_time_ms.saturating_mul(1_000);
    let sched_stop = ctx.schedule.quiesce.stop_time_ms.saturating_mul(1_000);
    match (wl_stop > 0, sched_stop > 0) {
        (true, true) => wl_stop.min(sched_stop),
        (true, false) => wl_stop,
        (false, true) => sched_stop,
        (false, false) => 0,
    }
}

fn peer_fd_bounds(mode: TopologyMode, peer_count: u32) -> (u32, u32) {
    match mode {
        TopologyMode::Standalone => (0, 0),
        TopologyMode::Replication => (peer_count, peer_count.saturating_add(1)),
        TopologyMode::Cluster => (peer_count.saturating_mul(2), peer_count.saturating_mul(3)),
    }
}

fn node_alive_at_quiesce(
    ctx: &CheckContext<'_>,
    node_id: &str,
    final_boot_id: u32,
    final_boot_end_t_us: Option<u64>,
    stop_time_us: u64,
) -> bool {
    if final_boot_end_t_us.is_some() {
        return false;
    }
    if let Some(evs) = ctx.run.supervisor_events.get(node_id) {
        for ev in evs {
            if ev.boot_id != final_boot_id {
                continue;
            }
            if matches!(
                ev.event,
                SupervisorEventKind::ScheduledCrash
                    | SupervisorEventKind::UnexpectedSignal
                    | SupervisorEventKind::SelfExit
            ) && (stop_time_us == 0 || ev.t_us < stop_time_us)
            {
                return false;
            }
        }
    }
    true
}

fn expected_worker_conns_for_node(ctx: &CheckContext<'_>, node_id: &str) -> u32 {
    let mut total = 0u32;
    for pool in &ctx.workload.worker_pools {
        let contributes = match &pool.target {
            WorkerTargetPolicy::FixedNode { node_id: tid } => {
                tid == node_id || ctx.schedule.topology.mode == TopologyMode::Cluster
            }
            WorkerTargetPolicy::Role { .. } | WorkerTargetPolicy::ClusterSlotMap { .. } => true,
        };
        if contributes {
            total = total.saturating_add(pool.count);
        }
    }
    if let Some(scripts) = &ctx.workload.explicit_worker_ops {
        for s in scripts {
            if s.target_node == node_id || ctx.schedule.topology.mode == TopologyMode::Cluster {
                total = total.saturating_add(1);
            }
        }
    }
    total
}

fn expected_observer_conns_for_node(ctx: &CheckContext<'_>, node_id: &str) -> u32 {
    let mut total = 0u32;
    for obs in &ctx.workload.observer_pools {
        let matches = match obs.target() {
            EndpointSelector::Node { node_id: tid } => tid == node_id,
            EndpointSelector::AllNodes | EndpointSelector::Role { .. } => true,
        };
        if matches {
            total = total.saturating_add(1);
        }
    }
    total
}

fn has_overlapping_client_op(
    ctx: &CheckContext<'_>,
    node_id: &str,
    win_start_us: u64,
    win_end_us: u64,
) -> bool {
    ctx.client_ops.iter().any(|op| {
        if op.target_node != node_id {
            return false;
        }
        let op_end = op.complete_us.or(op.disconnect_us).unwrap_or(u64::MAX);
        op.invoke_us <= win_end_us && op_end >= win_start_us
    })
}

fn has_overlapping_blocking_op(ctx: &CheckContext<'_>, node_id: &str, sample_t_us: u64) -> bool {
    ctx.client_ops.iter().any(|op| {
        if op.target_node != node_id {
            return false;
        }
        let op_end = op.complete_us.or(op.disconnect_us).unwrap_or(u64::MAX);
        op.invoke_us <= sample_t_us
            && op_end >= sample_t_us
            && is_blocking_command(&op.cmd, &op.args)
    })
}

fn is_blocking_command(cmd: &ByteStr, args: &[ByteStr]) -> bool {
    let b = cmd.as_bytes();
    if b.eq_ignore_ascii_case(b"BLPOP")
        || b.eq_ignore_ascii_case(b"BRPOP")
        || b.eq_ignore_ascii_case(b"BRPOPLPUSH")
        || b.eq_ignore_ascii_case(b"BLMOVE")
        || b.eq_ignore_ascii_case(b"BLMPOP")
        || b.eq_ignore_ascii_case(b"BZPOPMIN")
        || b.eq_ignore_ascii_case(b"BZPOPMAX")
        || b.eq_ignore_ascii_case(b"BZMPOP")
        || b.eq_ignore_ascii_case(b"WAIT")
        || b.eq_ignore_ascii_case(b"WAITAOF")
    {
        return true;
    }
    if b.eq_ignore_ascii_case(b"XREAD") || b.eq_ignore_ascii_case(b"XREADGROUP") {
        return args
            .iter()
            .any(|a| a.as_bytes().eq_ignore_ascii_case(b"BLOCK"));
    }
    false
}
