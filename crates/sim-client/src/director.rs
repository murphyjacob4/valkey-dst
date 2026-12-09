// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! Pure reactive [`SimDirector`] fault-schedule state machine.
//!
//! Interacts with simulated clocks, `simdisk`, `simfaults`, supervisors,
//! Valkey admin connections, and JSONL trace logging exclusively through
//! [`DirectorEnv`], making every trigger, race, and quiesce path directly
//! unit-testable without Shadow.

use dst_schema::{
    AtomTrigger, ChainPoint, ClientDirectiveSpec, ClockTarget, DirectorEventKind,
    DirectorTraceRecord, DiskEventPhase, DiskOpKind, ErrorDirtyBehavior, FaultAction, FaultAtom,
    FaultNodeRef, FaultSchedule, InitialRole, LifecycleTransition, LinkDirection,
    PartitionDropMode, PartitionEndpoint, PartitionLinkRule, PortFilter, ReleaseOrder,
    ServerNodeSpec, SimDiskCtrlCmd, SimDiskCtrlResp, SimDiskEventRecord, SimDiskFaultRule,
    SimDiskOp, SimDiskPhase, TopologyMode, SCHEMA_VERSION_V1,
};
use std::collections::BTreeMap;

/// Host environment callbacks invoked by [`SimDirector`].
pub trait DirectorEnv {
    fn now_us(&self) -> u64;
    fn simdisk_ctrl_rpc(&mut self, cmd: &SimDiskCtrlCmd) -> Result<SimDiskCtrlResp, String>;
    fn emit_simfaults_cmd(&mut self, node_id: &str, line: &str) -> Result<(), String>;
    fn emit_supervisor_cmd(&mut self, node_id: &str, line: &str) -> Result<(), String>;
    fn dispatch_valkey_admin(
        &mut self,
        req_id: u32,
        node_id: &str,
        bound_run_id: Option<&str>,
        pipeline: &[Vec<String>],
    ) -> Result<(), String>;
    fn emit_client_directive(&mut self, dir: &ClientDirectiveSpec);
    fn write_trace(&mut self, rec: &DirectorTraceRecord);
    /// Synchronously updates the `replicaof` directive in `node_id`'s `valkey.conf` so a
    /// post-failover crash/restart boots directly into its new role without calling `CONFIG
    /// REWRITE` (which under Shadow v3.3.0 suffers from unimplemented `umask(2)` -> `fchmod(0004)`).
    fn persist_node_replicaof(
        &mut self,
        _node_id: &str,
        _replicaof: Option<(&str, u16)>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Iterative glob matcher (`*` matches 0+ chars, `?` matches 1 char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star_idx, mut match_idx) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AtomState {
    #[default]
    Armed,
    Triggered,
    Active,
    Fired,
    Ended,
    Expired,
}

#[derive(Debug, Clone)]
struct PartitionHealEntry {
    node_id: String,
    src_tok: String,
    dst_tok: String,
}

#[derive(Debug, Clone, Default)]
struct AtomRuntime {
    state: AtomState,
    trigger_node: Option<String>,
    resolved_target: Option<String>,
    fire_at_us: u64,
    end_at_us: u64,
    needs_quiesce_undo: bool,
    undo_dispatched: bool,
    undo_quiesce_retries: u8,
    undo_retry_at_us: Option<u64>,
    partition_heals: Vec<PartitionHealEntry>,
}

#[derive(Debug, Clone, Default)]
struct NodeState {
    observed_role: Option<InitialRole>,
    persisted_role: Option<InitialRole>,
    last_run_id: Option<String>,
    last_reachable: Option<bool>,
    prev_info_fields: BTreeMap<String, String>,
    maintenance_in_flight: bool,
    rebooted_needs_reconcile: bool,
    last_reconciled_run_id: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct PendingAdmin {
    atom_idx: usize,
    is_undo: bool,
}

#[derive(Debug, Clone)]
struct MaintenanceAdmin {
    node_id: String,
    persisted_role_on_ok: InitialRole,
    was_reconcile: bool,
}

/// Pure reactive fault-schedule executor.
pub struct SimDirector {
    schedule: FaultSchedule,
    atoms: Vec<AtomRuntime>,
    atom_index_by_id: BTreeMap<u32, usize>,
    nodes: BTreeMap<String, NodeState>,
    active_disk_rules: BTreeMap<String, Vec<SimDiskFaultRule>>,
    pending_admins: BTreeMap<u32, PendingAdmin>,
    maintenance_admins: BTreeMap<u32, MaintenanceAdmin>,
    expected_primary: Option<String>,
    failover_ever_fired: bool,
    next_admin_req_id: u32,
    next_trace_seq: u64,
    armed_emitted: bool,
    quiescing: bool,
    quiesce_completed: bool,
}

impl SimDirector {
    /// Creates a new director for `schedule` after validating `schema_version == 1`.
    pub fn new(schedule: FaultSchedule) -> Result<Self, String> {
        if schedule.schema_version != SCHEMA_VERSION_V1 {
            return Err(format!(
                "unsupported fault_schedule schema_version {}, expected {SCHEMA_VERSION_V1}",
                schedule.schema_version
            ));
        }
        let mut atom_index_by_id = BTreeMap::new();
        for (idx, atom) in schedule.atoms.iter().enumerate() {
            if atom_index_by_id.insert(atom.id, idx).is_some() {
                return Err(format!("duplicate fault atom id {}", atom.id));
            }
        }
        let expected_primary = (schedule.topology.mode == TopologyMode::Replication)
            .then(|| {
                schedule
                    .topology
                    .nodes
                    .iter()
                    .find(|n| n.initial_role == InitialRole::Primary)
                    .map(|n| n.node_id.clone())
            })
            .flatten();
        let nodes = schedule
            .topology
            .nodes
            .iter()
            .map(|n| {
                (
                    n.node_id.clone(),
                    NodeState {
                        persisted_role: Some(n.initial_role),
                        ..NodeState::default()
                    },
                )
            })
            .collect();
        let atom_count = schedule.atoms.len();
        Ok(Self {
            schedule,
            atoms: vec![AtomRuntime::default(); atom_count],
            atom_index_by_id,
            nodes,
            active_disk_rules: BTreeMap::new(),
            pending_admins: BTreeMap::new(),
            maintenance_admins: BTreeMap::new(),
            expected_primary,
            failover_ever_fired: false,
            next_admin_req_id: 1,
            next_trace_seq: 1,
            armed_emitted: false,
            quiescing: false,
            quiesce_completed: false,
        })
    }

    /// Creates a new director and immediately emits `AtomArmed` trace records.
    pub fn new_with_env<E: DirectorEnv>(
        schedule: FaultSchedule,
        env: &mut E,
    ) -> Result<Self, String> {
        let mut dir = Self::new(schedule)?;
        dir.arm_all(env);
        Ok(dir)
    }

    /// Emits `AtomArmed` records once for every atom in the schedule.
    pub fn arm_all<E: DirectorEnv>(&mut self, env: &mut E) {
        if self.armed_emitted {
            return;
        }
        self.armed_emitted = true;
        let now = env.now_us();
        for idx in 0..self.atoms.len() {
            self.emit_atom_trace(env, now, DirectorEventKind::AtomArmed, idx, None, None);
        }
    }

    /// Returns `true` once quiesce has fully finished (including all `quiesce_undo` admins).
    pub fn is_quiesced(&self) -> bool {
        self.quiesce_completed
    }

    /// Returns the loaded fault schedule.
    pub fn schedule(&self) -> &FaultSchedule {
        &self.schedule
    }

    /// Advances time-based triggers, delayed fires, bounded-action endings, window
    /// expirations, and automatic quiesce cutoff.
    pub fn on_tick<E: DirectorEnv>(&mut self, env: &mut E) {
        self.arm_all(env);
        let now_us = env.now_us();
        if self.quiescing {
            if !self.quiesce_completed {
                for idx in 0..self.atoms.len() {
                    if let Some(retry_us) = self.atoms[idx].undo_retry_at_us {
                        if now_us >= retry_us {
                            self.atoms[idx].undo_retry_at_us = None;
                            self.dispatch_admin_undo(idx, now_us, env);
                        }
                    }
                }
                self.maybe_finish_quiesce(now_us, env);
            }
            return;
        }
        let now_ms = now_us / 1000;

        if !self.schedule.quiesce.no_quiesce {
            let q_ms = self
                .schedule
                .quiesce
                .fault_stop_ms
                .saturating_sub(self.schedule.quiesce.quiesce_lead_ms);
            if now_ms >= q_ms {
                self.quiesce(env);
                return;
            }
        }

        loop {
            let mut progressed = false;
            for idx in 0..self.atoms.len() {
                if self.atoms[idx].state == AtomState::Active && now_us >= self.atoms[idx].end_at_us
                {
                    self.end_atom(idx, now_us, env);
                    progressed = true;
                }
            }
            for idx in 0..self.atoms.len() {
                if self.atoms[idx].state != AtomState::Armed {
                    continue;
                }
                let atom = &self.schedule.atoms[idx];
                if let AtomTrigger::Time { at_ms } = atom.trigger {
                    if now_ms >= atom.window.after_ms
                        && now_ms <= atom.window.until_ms
                        && now_ms >= at_ms
                    {
                        self.trigger_atom(idx, None, now_us, env);
                        progressed = true;
                    }
                }
            }
            for idx in 0..self.atoms.len() {
                if self.atoms[idx].state == AtomState::Triggered
                    && now_us >= self.atoms[idx].fire_at_us
                {
                    self.fire_atom(idx, now_us, env);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }

        for idx in 0..self.atoms.len() {
            if self.atoms[idx].state == AtomState::Armed
                && now_ms > self.schedule.atoms[idx].window.until_ms
            {
                self.expire_atom(idx, now_us, "window_expired", env);
            }
        }
    }

    /// Processes a live `simdisk` event: updates active `DiskErrno` hit budgets and
    /// evaluates `AtomTrigger::DiskEvent` triggers.
    pub fn on_disk_event<E: DirectorEnv>(&mut self, ev: &SimDiskEventRecord, env: &mut E) {
        self.arm_all(env);
        self.update_disk_rule_hits(ev);
        if self.quiescing {
            return;
        }
        let Some(op_kind) = simdisk_op_to_kind(ev.op) else {
            return;
        };
        let phase = match ev.phase {
            SimDiskPhase::Held => DiskEventPhase::Held,
            SimDiskPhase::Complete if ev.errno == 0 => DiskEventPhase::Completed,
            SimDiskPhase::Complete => DiskEventPhase::Failed,
            SimDiskPhase::Crash | SimDiskPhase::FinalSnapshot => return,
        };
        let path = ev.path.as_deref().unwrap_or("");
        let (now_us, now_ms) = (env.now_us(), env.now_us() / 1000);

        let matched: Vec<usize> = (0..self.atoms.len())
            .filter(|&idx| {
                if self.atoms[idx].state != AtomState::Armed {
                    return false;
                }
                let atom = &self.schedule.atoms[idx];
                if now_ms < atom.window.after_ms || now_ms > atom.window.until_ms {
                    return false;
                }
                matches!(
                    &atom.trigger,
                    AtomTrigger::DiskEvent { node, ops, path_glob, phase: want }
                        if *want == phase
                            && ops.contains(&op_kind)
                            && glob_match(path_glob, path)
                            && self.trigger_node_matches(node, &ev.node_id)
                )
            })
            .collect();

        for idx in matched {
            if self.atoms[idx].state == AtomState::Armed {
                self.trigger_atom(idx, Some(ev.node_id.clone()), now_us, env);
            }
        }
        self.drain_ready_fires(now_us, env);
    }

    /// Processes an `INFO` / reachability sample for `node_id`, updating role & `run_id`
    /// tracking and evaluating `InfoEdge` and `NodeLifecycle` rising-edge triggers.
    pub fn on_info_sample<E: DirectorEnv>(
        &mut self,
        node_id: &str,
        reachable: bool,
        fields: &BTreeMap<String, String>,
        env: &mut E,
    ) {
        self.arm_all(env);
        let (now_us, now_ms) = (env.now_us(), env.now_us() / 1000);

        let (prev_fields, lifecycle_edge, prev_role, prev_run_id, new_role, cur_run_id, rebooted) = {
            let entry = self.nodes.entry(node_id.to_owned()).or_default();
            let prev_reachable = entry.last_reachable;
            let prev_role = entry.observed_role;
            let prev_run_id = entry.last_run_id.clone();
            if reachable {
                match fields.get("role").map(String::as_str) {
                    Some("master" | "primary") => entry.observed_role = Some(InitialRole::Primary),
                    Some("slave" | "replica") => entry.observed_role = Some(InitialRole::Replica),
                    _ => {}
                }
                let mut rebooted = false;
                if let Some(rid) = fields.get("run_id").filter(|r| !r.is_empty()) {
                    rebooted = entry.last_run_id.as_deref().is_some_and(|p| p != rid);
                    entry.last_run_id = Some(rid.clone());
                }
                if rebooted && self.failover_ever_fired {
                    entry.rebooted_needs_reconcile = true;
                }
                let prev = if rebooted {
                    BTreeMap::new()
                } else {
                    std::mem::take(&mut entry.prev_info_fields)
                };
                entry.prev_info_fields = fields.clone();
                entry.last_reachable = Some(true);
                let edge = (prev_reachable == Some(false)
                    || (prev_reachable == Some(true) && rebooted))
                    .then_some(LifecycleTransition::Up);
                (
                    prev,
                    edge,
                    prev_role,
                    prev_run_id,
                    entry.observed_role,
                    entry.last_run_id.clone(),
                    rebooted,
                )
            } else {
                entry.prev_info_fields.clear();
                entry.last_reachable = Some(false);
                let edge = (prev_reachable != Some(false)).then_some(LifecycleTransition::Down);
                (
                    BTreeMap::new(),
                    edge,
                    prev_role,
                    prev_run_id,
                    entry.observed_role,
                    entry.last_run_id.clone(),
                    false,
                )
            }
        };

        if reachable
            && self.schedule.topology.mode == TopologyMode::Replication
            && self.failover_ever_fired
        {
            self.reconcile_replication_role(
                node_id,
                prev_role,
                prev_run_id.as_deref(),
                new_role,
                cur_run_id.as_deref(),
                rebooted,
                fields,
                env,
            );
        }

        if self.quiescing {
            return;
        }
        let matched: Vec<usize> = (0..self.atoms.len())
            .filter(|&idx| {
                if self.atoms[idx].state != AtomState::Armed {
                    return false;
                }
                let atom = &self.schedule.atoms[idx];
                if now_ms < atom.window.after_ms || now_ms > atom.window.until_ms {
                    return false;
                }
                match &atom.trigger {
                    AtomTrigger::InfoEdge {
                        node,
                        field,
                        equals,
                    } if reachable => {
                        self.trigger_node_matches(node, node_id)
                            && fields.get(field) == Some(equals)
                            && prev_fields.get(field) != Some(equals)
                    }
                    AtomTrigger::NodeLifecycle { node, transition } => {
                        lifecycle_edge == Some(*transition)
                            && self.trigger_node_matches(node, node_id)
                    }
                    _ => false,
                }
            })
            .collect();

        for idx in matched {
            if self.atoms[idx].state == AtomState::Armed {
                self.trigger_atom(idx, Some(node_id.to_owned()), now_us, env);
            }
        }
        self.drain_ready_fires(now_us, env);
    }

    /// Handles completion of an asynchronous `ValkeyAdmin` request (initial or undo).
    pub fn on_admin_done<E: DirectorEnv>(
        &mut self,
        req_id: u32,
        sent_any_bytes: bool,
        ok: bool,
        env: &mut E,
    ) {
        if let Some(maint) = self.maintenance_admins.remove(&req_id) {
            if let Some(entry) = self.nodes.get_mut(&maint.node_id) {
                entry.maintenance_in_flight = false;
                if ok {
                    entry.persisted_role = Some(maint.persisted_role_on_ok);
                    if maint.was_reconcile {
                        entry.rebooted_needs_reconcile = false;
                    }
                } else if maint.was_reconcile {
                    // Retry reconciliation on the next reachable INFO sample if the admin failed
                    // transiently (e.g. partition or reconnect race).
                    entry.last_reconciled_run_id = None;
                }
            }
            return;
        }
        let Some(pending) = self.pending_admins.remove(&req_id) else {
            return;
        };
        let now_us = env.now_us();
        let detail = format!(
            "req_id={req_id} is_undo={} sent_any_bytes={sent_any_bytes} ok={ok}",
            pending.is_undo
        );
        let target = self.atoms[pending.atom_idx].resolved_target.clone();
        self.emit_atom_trace(
            env,
            now_us,
            DirectorEventKind::AdminReply,
            pending.atom_idx,
            target,
            Some(detail),
        );

        if !pending.is_undo && sent_any_bytes {
            let has_undo = matches!(
                self.schedule.atoms[pending.atom_idx].action,
                FaultAction::ValkeyAdmin {
                    quiesce_undo: Some(_),
                    ..
                }
            );
            // R7 Bug #6: gate needs_quiesce_undo strictly on sent_any_bytes == true.
            if has_undo {
                self.atoms[pending.atom_idx].needs_quiesce_undo = true;
                if (self.quiescing || self.atoms[pending.atom_idx].state == AtomState::Ended)
                    && !self.atoms[pending.atom_idx].undo_dispatched
                {
                    self.dispatch_admin_undo(pending.atom_idx, now_us, env);
                }
            }
        } else if pending.is_undo && !ok {
            if !self.quiescing {
                // Early `undo_after_ms` attempt failed transiently (e.g. concurrent process
                // pause, partition, reboot, or maxmemory-clients eviction): re-arm so
                // `quiesce()` reliably re-dispatches `quiesce_undo`.
                self.atoms[pending.atom_idx].undo_dispatched = false;
            } else if self.atoms[pending.atom_idx].undo_quiesce_retries < 4 {
                self.atoms[pending.atom_idx].undo_quiesce_retries += 1;
                self.atoms[pending.atom_idx].undo_retry_at_us =
                    Some(now_us.saturating_add(100_000));
            }
        }
        self.maybe_finish_quiesce(now_us, env);
    }

    /// Quiesces all pending/active faults, releases stalls, clears disk rules, heals
    /// partitions, and dispatches all required `quiesce_undo` pipelines.
    ///
    /// Emits `QuiesceComplete` strictly after all pending `quiesce_undo` requests finish.
    pub fn quiesce<E: DirectorEnv>(&mut self, env: &mut E) {
        self.arm_all(env);
        if self.quiescing {
            return;
        }
        self.quiescing = true;
        let (now_us, now_ms) = (env.now_us(), env.now_us() / 1000);
        self.emit_global_trace(env, now_us, DirectorEventKind::QuiesceStart);

        for idx in 0..self.atoms.len() {
            if matches!(
                self.atoms[idx].state,
                AtomState::Armed | AtomState::Triggered
            ) {
                self.expire_atom(idx, now_us, "quiesced", env);
            }
        }

        // Clear all disk fault rules BEFORE releasing held operations so unblocked
        // syscalls (e.g., Valkey's fdatasync immediately following a released write)
        // cannot race into a stale hold rule during the release window.
        let nodes_to_clear: Vec<String> = self
            .active_disk_rules
            .iter()
            .filter(|(_, rules)| !rules.is_empty())
            .map(|(nid, _)| nid.clone())
            .collect();
        for node_id in nodes_to_clear {
            self.active_disk_rules.remove(&node_id);
            let _ = env.simdisk_ctrl_rpc(&SimDiskCtrlCmd::ClearFaults { node_id });
        }

        for idx in 0..self.atoms.len() {
            if self.atoms[idx].state == AtomState::Active {
                match &self.schedule.atoms[idx].action {
                    FaultAction::DiskStall { release_order, .. } => {
                        let order = *release_order;
                        self.release_stall_holds(idx, order, env);
                    }
                    FaultAction::NetworkPartition { .. } => {
                        self.emit_partition_heals(idx, now_ms, env);
                    }
                    FaultAction::SocketIoFault { .. } => {
                        if let Some(ref node_id) = self.atoms[idx].resolved_target {
                            let _ =
                                env.emit_simfaults_cmd(node_id, &format!("SOCK_IO_CLEAR {now_ms}"));
                        }
                    }
                    _ => {}
                }
                self.atoms[idx].state = AtomState::Ended;
                let target = self.atoms[idx].resolved_target.clone();
                self.emit_atom_trace(
                    env,
                    now_us,
                    DirectorEventKind::AtomEnded,
                    idx,
                    target,
                    Some("quiesced".into()),
                );
            } else if self.atoms[idx].state == AtomState::Fired {
                if let FaultAction::DiskStall {
                    release_order,
                    permanent: true,
                    ..
                } = &self.schedule.atoms[idx].action
                {
                    let order = *release_order;
                    self.release_stall_holds(idx, order, env);
                }
            }
        }

        for idx in 0..self.atoms.len() {
            if self.atoms[idx].needs_quiesce_undo && !self.atoms[idx].undo_dispatched {
                self.dispatch_admin_undo(idx, now_us, env);
            }
        }
        self.maybe_finish_quiesce(now_us, env);
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_replication_role<E: DirectorEnv>(
        &mut self,
        node_id: &str,
        prev_role: Option<InitialRole>,
        prev_run_id: Option<&str>,
        new_role: Option<InitialRole>,
        cur_run_id: Option<&str>,
        rebooted: bool,
        fields: &BTreeMap<String, String>,
        env: &mut E,
    ) {
        let Some(role) = new_role else {
            return;
        };

        // 1. Track live (same-process) failover role transitions.
        if !rebooted && prev_run_id.is_some() {
            if role == InitialRole::Primary && prev_role != Some(InitialRole::Primary) {
                self.expected_primary = Some(node_id.to_owned());
            } else if role == InitialRole::Replica && prev_role == Some(InitialRole::Primary) {
                if let Some(mh) = fields.get("master_host") {
                    if let Some(peer) = self
                        .schedule
                        .topology
                        .nodes
                        .iter()
                        .find(|n| n.ip == *mh && n.node_id != node_id)
                    {
                        if self.expected_primary.as_deref() == Some(node_id) {
                            self.expected_primary = Some(peer.node_id.clone());
                        }
                    }
                }
            }
        }

        let (in_flight, needs_reconcile, persisted_role, last_reconciled) = {
            let Some(entry) = self.nodes.get(node_id) else {
                return;
            };
            (
                entry.maintenance_in_flight,
                entry.rebooted_needs_reconcile,
                entry.persisted_role,
                entry.last_reconciled_run_id.clone(),
            )
        };
        if in_flight {
            return;
        }

        // 2. Post-reboot role reconciliation safety net: if a node crashed and restarted before
        //    `on_info_sample` observed its live failover transition and updated `valkey.conf`,
        //    restore the post-failover role (`REPLICAOF NO ONE` for the promoted primary, or
        //    `REPLICAOF <ep_ip> <ep_port>` for a demoted old primary) and persist `valkey.conf`.
        if needs_reconcile {
            if let (Some(ep), Some(rid)) = (self.expected_primary.clone(), cur_run_id) {
                let role_matches_expected = (ep == node_id && role == InitialRole::Primary)
                    || (ep != node_id && role == InitialRole::Replica);
                if role_matches_expected {
                    if let Some(entry) = self.nodes.get_mut(node_id) {
                        entry.rebooted_needs_reconcile = false;
                        entry.persisted_role = Some(role);
                    }
                    return;
                }
                if last_reconciled.as_deref() != Some(rid) {
                    let (pipeline, target_role, repl_target) = if ep == node_id {
                        (
                            vec![vec![
                                "REPLICAOF".to_owned(),
                                "NO".to_owned(),
                                "ONE".to_owned(),
                            ]],
                            InitialRole::Primary,
                            None,
                        )
                    } else {
                        let (Ok(ep_spec), Ok(node_spec)) =
                            (self.find_node_spec(&ep), self.find_node_spec(node_id))
                        else {
                            return;
                        };
                        let repl_port = if node_uses_tls_replication(node_spec) {
                            configured_tls_port(ep_spec).unwrap_or(ep_spec.port)
                        } else {
                            ep_spec.port
                        };
                        (
                            vec![vec![
                                "REPLICAOF".to_owned(),
                                ep_spec.ip.clone(),
                                repl_port.to_string(),
                            ]],
                            InitialRole::Replica,
                            Some((ep_spec.ip.clone(), repl_port)),
                        )
                    };
                    let _ = env.persist_node_replicaof(
                        node_id,
                        repl_target.as_ref().map(|(ip, p)| (ip.as_str(), *p)),
                    );
                    let req_id = self.alloc_admin_req_id();
                    if env
                        .dispatch_valkey_admin(req_id, node_id, Some(rid), &pipeline)
                        .is_ok()
                    {
                        if let Some(entry) = self.nodes.get_mut(node_id) {
                            entry.maintenance_in_flight = true;
                            entry.last_reconciled_run_id = Some(rid.to_owned());
                        }
                        self.maintenance_admins.insert(
                            req_id,
                            MaintenanceAdmin {
                                node_id: node_id.to_owned(),
                                persisted_role_on_ok: target_role,
                                was_reconcile: true,
                            },
                        );
                    }
                }
            }
            return;
        }

        // 3. Synchronously persist live post-failover role transitions (`FAILOVER TO` updates
        //    role in memory only; updating `<work_root>/conf/<node_id>.conf` directly ensures
        //    any subsequent crash/restart boots cleanly into the new role with zero race window).
        if !rebooted && persisted_role != Some(role) {
            let persist_res = match role {
                InitialRole::Primary => env.persist_node_replicaof(node_id, None),
                InitialRole::Replica => {
                    let from_info = fields.get("master_host").and_then(|mh| {
                        let mp = fields
                            .get("master_port")
                            .and_then(|p| p.trim().parse::<u16>().ok())
                            .filter(|&p| p > 0)?;
                        Some((mh.clone(), mp))
                    });
                    let target = from_info.or_else(|| {
                        let ep = self.expected_primary.as_deref()?;
                        let ep_spec = self.find_node_spec(ep).ok()?;
                        let node_spec = self.find_node_spec(node_id).ok()?;
                        let repl_port = if node_uses_tls_replication(node_spec) {
                            configured_tls_port(ep_spec).unwrap_or(ep_spec.port)
                        } else {
                            ep_spec.port
                        };
                        Some((ep_spec.ip.clone(), repl_port))
                    });
                    match target {
                        Some((ip, port)) => env.persist_node_replicaof(node_id, Some((&ip, port))),
                        None => return,
                    }
                }
            };
            if persist_res.is_ok() {
                if let Some(entry) = self.nodes.get_mut(node_id) {
                    entry.persisted_role = Some(role);
                }
            }
        }
    }

    fn maybe_finish_quiesce<E: DirectorEnv>(&mut self, now_us: u64, env: &mut E) {
        let pending_quiesce = self.pending_admins.values().any(|p| {
            p.is_undo
                || matches!(
                    self.schedule.atoms[p.atom_idx].action,
                    FaultAction::ValkeyAdmin {
                        quiesce_undo: Some(_),
                        ..
                    }
                )
        }) || self.atoms.iter().any(|a| a.undo_retry_at_us.is_some());
        if self.quiescing && !self.quiesce_completed && !pending_quiesce {
            self.quiesce_completed = true;
            self.emit_global_trace(env, now_us, DirectorEventKind::QuiesceComplete);
        }
    }

    fn dispatch_admin_undo<E: DirectorEnv>(&mut self, idx: usize, now_us: u64, env: &mut E) {
        let Some(node_id) = self.atoms[idx].resolved_target.clone() else {
            return;
        };
        let FaultAction::ValkeyAdmin {
            quiesce_undo: Some(undo_cmds),
            ..
        } = &self.schedule.atoms[idx].action
        else {
            return;
        };
        let undo_cmds = undo_cmds.clone();
        self.atoms[idx].undo_dispatched = true;
        let req_id = self.alloc_admin_req_id();
        // Always dispatch quiesce_undo with bound_run_id = None (R7 Bug #6).
        match env.dispatch_valkey_admin(req_id, &node_id, None, &undo_cmds) {
            Ok(()) => {
                self.pending_admins.insert(
                    req_id,
                    PendingAdmin {
                        atom_idx: idx,
                        is_undo: true,
                    },
                );
            }
            Err(err) => {
                self.emit_atom_trace(
                    env,
                    now_us,
                    DirectorEventKind::AdminReply,
                    idx,
                    Some(node_id),
                    Some(format!("req_id={req_id} is_undo=true dispatch_error={err}")),
                );
            }
        }
    }

    fn alloc_admin_req_id(&mut self) -> u32 {
        let id = self.next_admin_req_id;
        self.next_admin_req_id = self.next_admin_req_id.wrapping_add(1).max(1);
        id
    }

    fn trigger_atom<E: DirectorEnv>(
        &mut self,
        idx: usize,
        trigger_node: Option<String>,
        now_us: u64,
        env: &mut E,
    ) {
        let delay_us = self.schedule.atoms[idx]
            .window
            .delay_ms
            .saturating_mul(1000);
        self.atoms[idx].state = AtomState::Triggered;
        self.atoms[idx].trigger_node = trigger_node.clone();
        self.atoms[idx].fire_at_us = now_us.saturating_add(delay_us);
        self.emit_atom_trace(
            env,
            now_us,
            DirectorEventKind::AtomTriggered,
            idx,
            trigger_node,
            None,
        );
    }

    fn drain_ready_fires<E: DirectorEnv>(&mut self, now_us: u64, env: &mut E) {
        loop {
            let mut fired = false;
            for idx in 0..self.atoms.len() {
                if self.atoms[idx].state == AtomState::Triggered
                    && now_us >= self.atoms[idx].fire_at_us
                {
                    self.fire_atom(idx, now_us, env);
                    fired = true;
                }
            }
            if !fired {
                break;
            }
        }
    }

    fn trigger_chains<E: DirectorEnv>(
        &mut self,
        parent_id: u32,
        point: ChainPoint,
        now_us: u64,
        env: &mut E,
    ) {
        if self.quiescing {
            return;
        }
        let now_ms = now_us / 1000;
        let to_trigger: Vec<usize> = (0..self.atoms.len())
            .filter(|&idx| {
                let atom = &self.schedule.atoms[idx];
                self.atoms[idx].state == AtomState::Armed
                    && now_ms >= atom.window.after_ms
                    && now_ms <= atom.window.until_ms
                    && matches!(
                        atom.trigger,
                        AtomTrigger::AtomChain { ref_id, on } if ref_id == parent_id && on == point
                    )
            })
            .collect();
        for idx in to_trigger {
            if self.atoms[idx].state == AtomState::Armed {
                self.trigger_atom(idx, None, now_us, env);
            }
        }
    }

    fn fire_atom<E: DirectorEnv>(&mut self, idx: usize, now_us: u64, env: &mut E) {
        let atom = self.schedule.atoms[idx].clone();
        match self.execute_action(idx, &atom, now_us, env) {
            Ok((resolved_target, bounded_ms)) => {
                self.atoms[idx].resolved_target = resolved_target.clone();
                if let Some(dur_ms) = bounded_ms {
                    self.atoms[idx].state = AtomState::Active;
                    self.atoms[idx].end_at_us = now_us.saturating_add(dur_ms.saturating_mul(1000));
                } else {
                    self.atoms[idx].state = AtomState::Fired;
                }
                self.emit_atom_trace(
                    env,
                    now_us,
                    DirectorEventKind::AtomFired,
                    idx,
                    resolved_target,
                    None,
                );
                self.trigger_chains(atom.id, ChainPoint::Fire, now_us, env);
            }
            Err(reason) => self.expire_atom(idx, now_us, &reason, env),
        }
    }

    fn execute_action<E: DirectorEnv>(
        &mut self,
        idx: usize,
        atom: &FaultAtom,
        now_us: u64,
        env: &mut E,
    ) -> Result<(Option<String>, Option<u64>), String> {
        let now_ms = now_us / 1000;
        match &atom.action {
            FaultAction::Crash {
                target,
                crash_policy,
                restart_after_ms,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                // R7 Bug #5: set simdisk crash policy synchronously and verify ok == true BEFORE CRASH.
                if self.find_node_spec(&node_id)?.simdisk_enabled {
                    let cmd = SimDiskCtrlCmd::SetCrashPolicy {
                        node_id: node_id.clone(),
                        policy: *crash_policy,
                        seed: Some(atom.rng_seed),
                    };
                    let resp = env
                        .simdisk_ctrl_rpc(&cmd)
                        .map_err(|e| format!("set_crash_policy_rpc_error: {e}"))?;
                    if !resp.ok {
                        let msg = resp.error.unwrap_or_else(|| "ok=false".into());
                        return Err(format!("set_crash_policy_rejected: {msg}"));
                    }
                }
                let line = match restart_after_ms {
                    Some(ms) => format!("CRASH {now_ms} 0 {ms}"),
                    None => format!("CRASH {now_ms} 0"),
                };
                env.emit_supervisor_cmd(&node_id, &line)
                    .map_err(|e| format!("emit_supervisor_cmd_error: {e}"))?;
                Ok((Some(node_id), *restart_after_ms))
            }
            FaultAction::Restart { target } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                env.emit_supervisor_cmd(&node_id, &format!("RESTART {now_ms}"))
                    .map_err(|e| format!("emit_supervisor_cmd_error: {e}"))?;
                Ok((Some(node_id), None))
            }
            FaultAction::DiskStall {
                target,
                ops,
                path_glob,
                release_ms,
                permanent,
                ..
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let mut rule = base_disk_rule(atom.id as u64, ops, path_glob, atom.rng_seed);
                rule.hold = true;
                self.install_disk_rule(&node_id, rule, env)?;
                Ok((Some(node_id), (!*permanent).then_some(*release_ms)))
            }
            FaultAction::DiskDelay {
                target,
                ops,
                path_glob,
                min_us,
                max_us,
                duration_ms,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let mut rule = base_disk_rule(atom.id as u64, ops, path_glob, atom.rng_seed);
                rule.delay_min_us = Some(*min_us);
                rule.delay_max_us = Some(*max_us);
                self.install_disk_rule(&node_id, rule, env)?;
                Ok((Some(node_id), Some(*duration_ms)))
            }
            FaultAction::DiskErrno {
                target,
                ops,
                path_glob,
                errno,
                count,
                skip_hits,
                error_dirty_behavior,
                short_write_bytes,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                // Bug B2 fix: omit fail_errno when short_write_bytes is Some(n) so simdisk_server
                // executes a real short write instead of failing immediately with -errno.
                let mut rule = base_disk_rule(atom.id as u64, ops, path_glob, atom.rng_seed);
                rule.skip_hits = *skip_hits;
                rule.max_hits = Some(*count);
                rule.error_dirty_behavior = *error_dirty_behavior;
                match short_write_bytes {
                    Some(n) => rule.short_write_bytes = Some(*n),
                    None => rule.fail_errno = Some(*errno),
                }
                self.install_disk_rule(&node_id, rule, env)?;
                Ok((Some(node_id), None))
            }
            FaultAction::ProcessPause {
                target,
                duration_ms,
                freeze_monotonic,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let end_ms = now_ms.saturating_add(*duration_ms);
                let line = format!("PAUSE {now_ms} {end_ms} {}", u8::from(*freeze_monotonic));
                env.emit_simfaults_cmd(&node_id, &line)
                    .map_err(|e| format!("emit_simfaults_cmd_error: {e}"))?;
                Ok((Some(node_id), Some(*duration_ms)))
            }
            FaultAction::ClockJump {
                target,
                clock,
                delta_us,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let line = format!(
                    "CLOCK_STEP {now_ms} {delta_us} {}",
                    clock_target_str(*clock)
                );
                env.emit_simfaults_cmd(&node_id, &line)
                    .map_err(|e| format!("emit_simfaults_cmd_error: {e}"))?;
                Ok((Some(node_id), None))
            }
            FaultAction::ClockSkew {
                target,
                clock,
                ppm,
                duration_ms,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let end_ms = now_ms.saturating_add(*duration_ms);
                let line = format!(
                    "CLOCK_SKEW {now_ms} {end_ms} {ppm} {}",
                    clock_target_str(*clock)
                );
                env.emit_simfaults_cmd(&node_id, &line)
                    .map_err(|e| format!("emit_simfaults_cmd_error: {e}"))?;
                Ok((Some(node_id), Some(*duration_ms)))
            }
            FaultAction::NetworkPartition { links, duration_ms } => {
                let end_ms = now_ms.saturating_add(*duration_ms);
                let (mut heals, mut affected) = (Vec::new(), Vec::new());
                for link in links {
                    let (src_tok, dst_tok) = self.format_partition_endpoints(link)?;
                    let dir = match link.direction {
                        LinkDirection::Symmetric => "symmetric",
                        LinkDirection::OutboundOnly => "oneway",
                    };
                    let mode = match link.mode {
                        PartitionDropMode::Blackhole => "blackhole",
                        PartitionDropMode::RejectEconnreset => "reject_econnreset",
                    };
                    let line =
                        format!("PARTITION {now_ms} {end_ms} {src_tok} {dst_tok} {dir} {mode}");
                    let targets = partition_target_nodes(link);
                    if targets.is_empty() {
                        return Err("network_partition link has no server node endpoint".into());
                    }
                    for nid in targets {
                        env.emit_simfaults_cmd(&nid, &line)
                            .map_err(|e| format!("emit_simfaults_cmd_error: {e}"))?;
                        if !affected.contains(&nid) {
                            affected.push(nid.clone());
                        }
                        heals.push(PartitionHealEntry {
                            node_id: nid,
                            src_tok: src_tok.clone(),
                            dst_tok: dst_tok.clone(),
                        });
                    }
                }
                self.atoms[idx].partition_heals = heals;
                Ok((Some(affected.join(",")), Some(*duration_ms)))
            }
            FaultAction::ValkeyAdmin {
                target,
                bind_to_current_run_id,
                pipeline,
                undo_after_ms,
                ..
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let bound_run_id = if *bind_to_current_run_id {
                    let rid = self
                        .nodes
                        .get(&node_id)
                        .and_then(|n| n.last_run_id.clone())
                        .ok_or_else(|| "unknown_run_id".to_owned())?;
                    Some(rid)
                } else {
                    None
                };
                let req_id = self.alloc_admin_req_id();
                env.dispatch_valkey_admin(req_id, &node_id, bound_run_id.as_deref(), pipeline)
                    .map_err(|e| format!("dispatch_valkey_admin_error: {e}"))?;
                self.pending_admins.insert(
                    req_id,
                    PendingAdmin {
                        atom_idx: idx,
                        is_undo: false,
                    },
                );
                if self.schedule.topology.mode == TopologyMode::Replication
                    && pipeline.iter().any(|cmd| {
                        cmd.first()
                            .is_some_and(|c| c.eq_ignore_ascii_case("FAILOVER"))
                    })
                {
                    self.failover_ever_fired = true;
                }
                Ok((Some(node_id), *undo_after_ms))
            }
            FaultAction::ClientDirective { directive } => {
                env.emit_client_directive(directive);
                Ok((directive.pool_id().map(ToOwned::to_owned), None))
            }
            FaultAction::SocketIoFault {
                target,
                mode,
                every_n,
                short_bytes,
                duration_ms,
            } => {
                let node_id = self.resolve_node_ref(target, idx, atom.rng_seed)?;
                let sb = short_bytes.unwrap_or(0);
                let line = format!(
                    "SOCK_IO_FAULT {now_ms} {duration_ms} {} {every_n} {sb}",
                    mode.as_wire_str()
                );
                env.emit_simfaults_cmd(&node_id, &line)
                    .map_err(|e| format!("emit_simfaults_cmd_error: {e}"))?;
                Ok((Some(node_id), Some(*duration_ms)))
            }
        }
    }

    fn end_atom<E: DirectorEnv>(&mut self, idx: usize, now_us: u64, env: &mut E) {
        let now_ms = now_us / 1000;
        let atom_id = self.schedule.atoms[idx].id;
        let target = self.atoms[idx].resolved_target.clone();

        match &self.schedule.atoms[idx].action {
            FaultAction::DiskStall { release_order, .. } => {
                let order = *release_order;
                // Remove the stall rule strictly BEFORE releasing holds so unblocked ops
                // cannot immediately re-match the expiring stall rule on their next syscall.
                if let Some(ref node_id) = target {
                    self.remove_and_sync_disk_rules(node_id, atom_id as u64, env);
                }
                self.release_stall_holds(idx, order, env);
            }
            FaultAction::DiskDelay { .. } => {
                if let Some(ref node_id) = target {
                    self.remove_and_sync_disk_rules(node_id, atom_id as u64, env);
                }
            }
            FaultAction::NetworkPartition { .. } => self.emit_partition_heals(idx, now_ms, env),
            FaultAction::ValkeyAdmin {
                quiesce_undo: Some(_),
                ..
            } => {
                if self.atoms[idx].needs_quiesce_undo && !self.atoms[idx].undo_dispatched {
                    self.dispatch_admin_undo(idx, now_us, env);
                }
            }
            _ => {}
        }

        self.atoms[idx].state = AtomState::Ended;
        self.emit_atom_trace(env, now_us, DirectorEventKind::AtomEnded, idx, target, None);
        self.trigger_chains(atom_id, ChainPoint::End, now_us, env);
    }

    fn expire_atom<E: DirectorEnv>(&mut self, idx: usize, now_us: u64, detail: &str, env: &mut E) {
        self.atoms[idx].state = AtomState::Expired;
        let target = self.atoms[idx]
            .resolved_target
            .clone()
            .or_else(|| self.atoms[idx].trigger_node.clone());
        self.emit_atom_trace(
            env,
            now_us,
            DirectorEventKind::AtomExpired,
            idx,
            target,
            Some(detail.to_owned()),
        );
    }

    fn release_stall_holds<E: DirectorEnv>(&self, idx: usize, order: ReleaseOrder, env: &mut E) {
        if let Some(node_id) = self.atoms[idx].resolved_target.clone() {
            let cmd = SimDiskCtrlCmd::ReleaseHolds {
                node_id,
                rule_id: Some(self.schedule.atoms[idx].id as u64),
                order,
                seed: Some(self.schedule.atoms[idx].rng_seed),
            };
            let _ = env.simdisk_ctrl_rpc(&cmd);
        }
    }

    fn emit_partition_heals<E: DirectorEnv>(&mut self, idx: usize, now_ms: u64, env: &mut E) {
        for h in std::mem::take(&mut self.atoms[idx].partition_heals) {
            let _ = env.emit_simfaults_cmd(
                &h.node_id,
                &format!("HEAL {now_ms} {} {}", h.src_tok, h.dst_tok),
            );
        }
    }

    fn install_disk_rule<E: DirectorEnv>(
        &mut self,
        node_id: &str,
        rule: SimDiskFaultRule,
        env: &mut E,
    ) -> Result<(), String> {
        let cmd = SimDiskCtrlCmd::SetFault {
            node_id: node_id.to_owned(),
            rule: rule.clone(),
        };
        let resp = env
            .simdisk_ctrl_rpc(&cmd)
            .map_err(|e| format!("set_fault_rpc_error: {e}"))?;
        if !resp.ok {
            let msg = resp.error.unwrap_or_else(|| "ok=false".into());
            return Err(format!("set_fault_rejected: {msg}"));
        }
        self.active_disk_rules
            .entry(node_id.to_owned())
            .or_default()
            .push(rule);
        Ok(())
    }

    /// Removes `ended_rule_id`, clears `simdisk` faults on `node_id`, and re-installs all
    /// still-active sibling rules with their exact remaining `max_hits`.
    fn remove_and_sync_disk_rules<E: DirectorEnv>(
        &mut self,
        node_id: &str,
        ended_rule_id: u64,
        env: &mut E,
    ) {
        let surviving = if let Some(rules) = self.active_disk_rules.get_mut(node_id) {
            rules.retain(|r| r.rule_id != ended_rule_id && r.max_hits != Some(0));
            rules.clone()
        } else {
            Vec::new()
        };
        let _ = env.simdisk_ctrl_rpc(&SimDiskCtrlCmd::ClearFaults {
            node_id: node_id.to_owned(),
        });
        for rule in surviving {
            let _ = env.simdisk_ctrl_rpc(&SimDiskCtrlCmd::SetFault {
                node_id: node_id.to_owned(),
                rule,
            });
        }
    }

    fn update_disk_rule_hits(&mut self, ev: &SimDiskEventRecord) {
        if ev.phase != SimDiskPhase::Complete {
            return;
        }
        let Some(op_kind) = simdisk_op_to_kind(ev.op) else {
            return;
        };
        let path = ev.path.as_deref().unwrap_or("");
        let Some(rules) = self.active_disk_rules.get_mut(&ev.node_id) else {
            return;
        };
        for rule in rules.iter_mut() {
            if !rule.ops.contains(&op_kind)
                || !glob_match(&rule.path_glob, path)
                || rule.max_hits == Some(0)
            {
                continue;
            }
            if rule.skip_hits > 0 {
                rule.skip_hits -= 1;
                continue;
            }
            if rule.short_write_bytes.is_some() {
                if ev.errno == 0 {
                    if let Some(rem) = rule.max_hits.as_mut() {
                        *rem = rem.saturating_sub(1);
                    }
                    break;
                }
            } else if rule.fail_errno.is_some() {
                if ev.errno != 0 {
                    if let Some(rem) = rule.max_hits.as_mut() {
                        *rem = rem.saturating_sub(1);
                    }
                    break;
                }
            } else if ev.errno == 0 {
                break;
            }
        }
        rules.retain(|r| r.max_hits != Some(0));
    }

    fn current_role_of(&self, node_id: &str) -> Option<InitialRole> {
        let spec = self
            .schedule
            .topology
            .nodes
            .iter()
            .find(|n| n.node_id == node_id)?;
        Some(
            self.nodes
                .get(node_id)
                .and_then(|s| s.observed_role)
                .unwrap_or(spec.initial_role),
        )
    }

    fn trigger_node_matches(&self, nref: &FaultNodeRef, candidate: &str) -> bool {
        match nref {
            FaultNodeRef::Node { node_id } => node_id == candidate,
            FaultNodeRef::CurrentRole { role } => self.current_role_of(candidate) == Some(*role),
            FaultNodeRef::AnyServer => self
                .schedule
                .topology
                .nodes
                .iter()
                .any(|n| n.node_id == candidate),
            FaultNodeRef::SameAsAtom { ref_id } => {
                self.atom_index_by_id
                    .get(ref_id)
                    .and_then(|&i| self.atoms[i].resolved_target.as_deref())
                    == Some(candidate)
            }
            FaultNodeRef::SameAsTrigger => false,
        }
    }

    fn resolve_node_ref(
        &self,
        nref: &FaultNodeRef,
        atom_idx: usize,
        rng_seed: u64,
    ) -> Result<String, String> {
        let nodes = &self.schedule.topology.nodes;
        match nref {
            FaultNodeRef::Node { node_id } => nodes
                .iter()
                .any(|n| n.node_id == *node_id)
                .then(|| node_id.clone())
                .ok_or_else(|| format!("unknown target node `{node_id}`")),
            FaultNodeRef::CurrentRole { role } => {
                let matching: Vec<&str> = nodes
                    .iter()
                    .filter(|n| self.current_role_of(&n.node_id) == Some(*role))
                    .map(|n| n.node_id.as_str())
                    .collect();
                if matching.is_empty() {
                    return Err(format!("no node currently matches role {role:?}"));
                }
                Ok(matching[(rng_seed as usize) % matching.len()].to_owned())
            }
            FaultNodeRef::AnyServer => {
                if nodes.is_empty() {
                    return Err("topology has no server nodes".into());
                }
                Ok(nodes[(rng_seed as usize) % nodes.len()].node_id.clone())
            }
            FaultNodeRef::SameAsTrigger => self.atoms[atom_idx]
                .trigger_node
                .clone()
                .ok_or_else(|| "same_as_trigger has no trigger node".into()),
            FaultNodeRef::SameAsAtom { ref_id } => {
                let &ref_idx = self
                    .atom_index_by_id
                    .get(ref_id)
                    .ok_or_else(|| format!("same_as_atom references missing atom {ref_id}"))?;
                self.atoms[ref_idx]
                    .resolved_target
                    .clone()
                    .ok_or_else(|| format!("same_as_atom({ref_id}) has no resolved target"))
            }
        }
    }

    fn find_node_spec(&self, node_id: &str) -> Result<&ServerNodeSpec, String> {
        self.schedule
            .topology
            .nodes
            .iter()
            .find(|n| n.node_id == node_id)
            .ok_or_else(|| format!("unknown node `{node_id}`"))
    }

    fn format_partition_endpoints(
        &self,
        link: &PartitionLinkRule,
    ) -> Result<(String, String), String> {
        let (mut src_tok, mut dst_tok) = (
            endpoint_name(&link.src).to_owned(),
            endpoint_name(&link.dst).to_owned(),
        );
        let port_opt = match link.port_filter {
            PortFilter::All => None,
            PortFilter::ExactPort { port } => Some(port),
            PortFilter::DataPort | PortFilter::ClusterBusPort => {
                let node_id = match (&link.dst, &link.src) {
                    (PartitionEndpoint::Node { node_id }, _)
                    | (_, PartitionEndpoint::Node { node_id }) => node_id,
                    _ => return Err("port filter requires a server node endpoint".into()),
                };
                let spec = self.find_node_spec(node_id)?;
                if matches!(link.port_filter, PortFilter::DataPort) {
                    Some(spec.port)
                } else {
                    Some(
                        spec.cluster_bus_port
                            .ok_or_else(|| format!("node `{node_id}` has no cluster_bus_port"))?,
                    )
                }
            }
        };
        if let Some(port) = port_opt {
            if matches!(link.dst, PartitionEndpoint::Node { .. }) {
                dst_tok = format!("{dst_tok}:{port}");
            } else if matches!(link.src, PartitionEndpoint::Node { .. }) {
                src_tok = format!("{src_tok}:{port}");
            } else {
                dst_tok = format!("{dst_tok}:{port}");
            }
        }
        Ok((src_tok, dst_tok))
    }

    fn emit_global_trace<E: DirectorEnv>(
        &mut self,
        env: &mut E,
        t_us: u64,
        event: DirectorEventKind,
    ) {
        let seq = self.next_trace_seq;
        self.next_trace_seq += 1;
        env.write_trace(&DirectorTraceRecord {
            seq,
            t_us,
            event,
            atom_id: None,
            action_kind: None,
            resolved_target: None,
            detail: None,
        });
    }

    fn emit_atom_trace<E: DirectorEnv>(
        &mut self,
        env: &mut E,
        t_us: u64,
        event: DirectorEventKind,
        idx: usize,
        resolved_target: Option<String>,
        detail: Option<String>,
    ) {
        let seq = self.next_trace_seq;
        self.next_trace_seq += 1;
        let atom = &self.schedule.atoms[idx];
        env.write_trace(&DirectorTraceRecord {
            seq,
            t_us,
            event,
            atom_id: Some(atom.id),
            action_kind: Some(action_kind_str(&atom.action).to_owned()),
            resolved_target,
            detail,
        });
    }
}

fn base_disk_rule(
    rule_id: u64,
    ops: &[DiskOpKind],
    path_glob: &str,
    rng_seed: u64,
) -> SimDiskFaultRule {
    SimDiskFaultRule {
        rule_id,
        ops: ops.to_vec(),
        path_glob: path_glob.to_owned(),
        skip_hits: 0,
        max_hits: None,
        hold: false,
        delay_min_us: None,
        delay_max_us: None,
        fail_errno: None,
        error_dirty_behavior: ErrorDirtyBehavior::default(),
        short_write_bytes: None,
        rng_seed: Some(rng_seed),
    }
}

fn simdisk_op_to_kind(op: SimDiskOp) -> Option<DiskOpKind> {
    match op {
        SimDiskOp::Open => Some(DiskOpKind::Open),
        SimDiskOp::Read => Some(DiskOpKind::Read),
        SimDiskOp::Write => Some(DiskOpKind::Write),
        SimDiskOp::Pwrite => Some(DiskOpKind::Pwrite),
        SimDiskOp::Truncate | SimDiskOp::Ftruncate => Some(DiskOpKind::Truncate),
        SimDiskOp::Fsync => Some(DiskOpKind::Fsync),
        SimDiskOp::Fdatasync => Some(DiskOpKind::Fdatasync),
        SimDiskOp::FsyncDir => Some(DiskOpKind::FsyncDir),
        SimDiskOp::Rename => Some(DiskOpKind::Rename),
        SimDiskOp::Unlink => Some(DiskOpKind::Unlink),
        SimDiskOp::Mkdir => Some(DiskOpKind::Mkdir),
        SimDiskOp::Rmdir => Some(DiskOpKind::Rmdir),
        SimDiskOp::Stat => Some(DiskOpKind::Stat),
        SimDiskOp::Fstat => Some(DiskOpKind::Fstat),
        SimDiskOp::Readdir => Some(DiskOpKind::Readdir),
        SimDiskOp::Access => Some(DiskOpKind::Access),
        SimDiskOp::Crash | SimDiskOp::FinalSnapshot => None,
    }
}

fn clock_target_str(clock: ClockTarget) -> &'static str {
    match clock {
        ClockTarget::Realtime => "realtime",
        ClockTarget::Monotonic => "monotonic",
        ClockTarget::Both => "both",
    }
}

fn endpoint_name(ep: &PartitionEndpoint) -> &str {
    match ep {
        PartitionEndpoint::Node { node_id } => node_id.as_str(),
        PartitionEndpoint::ClientHost => "client",
        PartitionEndpoint::SimDiskHost => "simdisk",
    }
}

fn partition_target_nodes(link: &PartitionLinkRule) -> Vec<String> {
    let mut out = Vec::new();
    match link.direction {
        LinkDirection::Symmetric => {
            if let PartitionEndpoint::Node { node_id } = &link.src {
                out.push(node_id.clone());
            }
            if let PartitionEndpoint::Node { node_id } = &link.dst {
                if !out.contains(node_id) {
                    out.push(node_id.clone());
                }
            }
        }
        LinkDirection::OutboundOnly => {
            if let PartitionEndpoint::Node { node_id } = &link.src {
                out.push(node_id.clone());
            } else if let PartitionEndpoint::Node { node_id } = &link.dst {
                out.push(node_id.clone());
            }
        }
    }
    out
}

fn node_uses_tls_replication(spec: &ServerNodeSpec) -> bool {
    spec.valkey_config.iter().any(|(k, vals)| {
        k.eq_ignore_ascii_case("tls-replication")
            && vals
                .last()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
    })
}

fn configured_tls_port(spec: &ServerNodeSpec) -> Option<u16> {
    spec.valkey_config
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("tls-port"))
        .and_then(|(_, vals)| vals.last())
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
}

fn action_kind_str(action: &FaultAction) -> &'static str {
    match action {
        FaultAction::Crash { .. } => "crash",
        FaultAction::Restart { .. } => "restart",
        FaultAction::DiskStall { .. } => "disk_stall",
        FaultAction::DiskDelay { .. } => "disk_delay",
        FaultAction::DiskErrno { .. } => "disk_errno",
        FaultAction::ProcessPause { .. } => "process_pause",
        FaultAction::ClockJump { .. } => "clock_jump",
        FaultAction::ClockSkew { .. } => "clock_skew",
        FaultAction::NetworkPartition { .. } => "network_partition",
        FaultAction::ValkeyAdmin { .. } => "valkey_admin",
        FaultAction::ClientDirective { .. } => "client_directive",
        FaultAction::SocketIoFault { .. } => "socket_io_fault",
    }
}

#[cfg(test)]
mod tests {
    use super::{glob_match, DirectorEnv, SimDirector};
    use dst_schema::{
        AtomTrigger, AtomWindow, ClientDirectiveSpec, DirectorTraceRecord, FaultAction, FaultAtom,
        FaultNodeRef, FaultSchedule, InitialRole, QuiesceEnvelope, ServerNodeSpec, SimDiskCtrlCmd,
        SimDiskCtrlResp, SimDiskEndpointSpec, TopologyMode, TopologySpec, SCHEMA_VERSION_V1,
    };
    use std::collections::BTreeMap;

    type DispatchedAdmin = (u32, String, Option<String>, Vec<Vec<String>>);

    #[derive(Default)]
    struct MockEnv {
        now_us: u64,
        dispatched_admins: Vec<DispatchedAdmin>,
        persisted_replicaofs: Vec<(String, Option<(String, u16)>)>,
        fail_persist_replicaof: bool,
        traces: Vec<DirectorTraceRecord>,
    }

    impl DirectorEnv for MockEnv {
        fn now_us(&self) -> u64 {
            self.now_us
        }
        fn simdisk_ctrl_rpc(&mut self, _cmd: &SimDiskCtrlCmd) -> Result<SimDiskCtrlResp, String> {
            Ok(SimDiskCtrlResp {
                ok: true,
                error: None,
                crash_id: None,
            })
        }
        fn emit_simfaults_cmd(&mut self, _node_id: &str, _line: &str) -> Result<(), String> {
            Ok(())
        }
        fn emit_supervisor_cmd(&mut self, _node_id: &str, _line: &str) -> Result<(), String> {
            Ok(())
        }
        fn dispatch_valkey_admin(
            &mut self,
            req_id: u32,
            node_id: &str,
            bound_run_id: Option<&str>,
            pipeline: &[Vec<String>],
        ) -> Result<(), String> {
            self.dispatched_admins.push((
                req_id,
                node_id.to_owned(),
                bound_run_id.map(ToOwned::to_owned),
                pipeline.to_vec(),
            ));
            Ok(())
        }
        fn emit_client_directive(&mut self, _dir: &ClientDirectiveSpec) {}
        fn write_trace(&mut self, rec: &DirectorTraceRecord) {
            self.traces.push(rec.clone());
        }
        fn persist_node_replicaof(
            &mut self,
            node_id: &str,
            replicaof: Option<(&str, u16)>,
        ) -> Result<(), String> {
            if self.fail_persist_replicaof {
                return Err("injected persist failure".into());
            }
            self.persisted_replicaofs.push((
                node_id.to_owned(),
                replicaof.map(|(ip, port)| (ip.to_owned(), port)),
            ));
            Ok(())
        }
    }

    fn repl_schedule(tls_repl: bool) -> FaultSchedule {
        let mut cfg = BTreeMap::new();
        if tls_repl {
            cfg.insert("tls-replication".to_owned(), vec!["yes".to_owned()]);
            cfg.insert("tls-port".to_owned(), vec!["6380".to_owned()]);
        }
        let repl_port = if tls_repl { "6380" } else { "6379" };
        FaultSchedule {
            schema_version: SCHEMA_VERSION_V1,
            seed: 1,
            scenario: "test_failover".to_owned(),
            topology: TopologySpec {
                mode: TopologyMode::Replication,
                switch_latency_us: 1000,
                simdisk: SimDiskEndpointSpec {
                    ip: "11.0.0.100".to_owned(),
                    data_port: 19001,
                    ctrl_port: 19002,
                },
                client_ip: "11.0.0.200".to_owned(),
                nodes: vec![
                    ServerNodeSpec {
                        node_id: "n1".to_owned(),
                        ip: "11.0.0.1".to_owned(),
                        port: 6379,
                        cluster_bus_port: None,
                        bandwidth_mbps: 1000,
                        initial_role: InitialRole::Primary,
                        initial_primary_node: None,
                        initial_slots: None,
                        simdisk_enabled: true,
                        auto_restart_ms: Some(500),
                        valkey_config: cfg.clone(),
                    },
                    ServerNodeSpec {
                        node_id: "n2".to_owned(),
                        ip: "11.0.0.2".to_owned(),
                        port: 6379,
                        cluster_bus_port: None,
                        bandwidth_mbps: 1000,
                        initial_role: InitialRole::Replica,
                        initial_primary_node: Some("n1".to_owned()),
                        initial_slots: None,
                        simdisk_enabled: true,
                        auto_restart_ms: Some(500),
                        valkey_config: cfg,
                    },
                ],
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 1000,
                fault_stop_ms: 8000,
                settle_ms: 2000,
                quiesce_lead_ms: 200,
                liveness_bound_ms: 2000,
                liveness_sustain_ms: 500,
                stop_time_ms: 12000,
                no_quiesce: false,
            },
            expected_violations: Vec::new(),
            sometimes_assertions: Vec::new(),
            atoms: vec![FaultAtom {
                id: 1,
                rng_seed: 1,
                trigger: AtomTrigger::Time { at_ms: 2000 },
                window: AtomWindow {
                    after_ms: 1000,
                    until_ms: 5000,
                    delay_ms: 0,
                },
                action: FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::Node {
                        node_id: "n1".to_owned(),
                    },
                    settle_sensitive: true,
                    bind_to_current_run_id: false,
                    pipeline: vec![vec![
                        "FAILOVER".to_owned(),
                        "TO".to_owned(),
                        "11.0.0.2".to_owned(),
                        repl_port.to_owned(),
                        "TIMEOUT".to_owned(),
                        "600".to_owned(),
                    ]],
                    undo_after_ms: None,
                    quiesce_undo: None,
                },
            }],
        }
    }

    fn info_fields(
        role: &str,
        run_id: &str,
        master_host: Option<&str>,
    ) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("role".to_owned(), role.to_owned());
        m.insert("run_id".to_owned(), run_id.to_owned());
        if let Some(mh) = master_host {
            m.insert("master_host".to_owned(), mh.to_owned());
        }
        m
    }

    #[test]
    fn glob_match_covers_wildcards_and_literals() {
        assert!(glob_match("*", "appendonlydir/appendonly.aof.1.incr.aof"));
        assert!(glob_match(
            "*.incr.aof",
            "appendonlydir/appendonly.aof.1.incr.aof"
        ));
        assert!(glob_match("temp-?-*.aof", "temp-1-bg.aof"));
        assert!(!glob_match("temp-?-*.aof", "temp-12-bg.aof"));
        assert!(glob_match("dump.rdb", "dump.rdb"));
        assert!(!glob_match("dump.rdb", "dump.rdb.tmp"));
        assert!(glob_match("***", ""));
    }

    #[test]
    fn failover_persists_roles_into_node_conf() {
        let mut env = MockEnv {
            now_us: 500_000,
            ..Default::default()
        };
        let mut dir = SimDirector::new_with_env(repl_schedule(false), &mut env).unwrap();

        // Initial samples establish run_ids and roles without rewriting valkey.conf.
        dir.on_info_sample("n1", true, &info_fields("master", "r1", None), &mut env);
        dir.on_info_sample(
            "n2",
            true,
            &info_fields("slave", "r2", Some("11.0.0.1")),
            &mut env,
        );
        assert!(env.dispatched_admins.is_empty());
        assert!(env.persisted_replicaofs.is_empty());

        // Fire FAILOVER TO n2 at t=2000ms.
        env.now_us = 2_000_000;
        dir.on_tick(&mut env);
        assert_eq!(env.dispatched_admins.len(), 1);
        let failover_req = env.dispatched_admins[0].0;
        dir.on_admin_done(failover_req, true, true, &mut env);
        env.dispatched_admins.clear();

        // Both nodes flip role on same run_id -> conf files updated synchronously, zero admin RPCs.
        env.now_us = 2_100_000;
        let mut n1_fields = info_fields("slave", "r1", Some("11.0.0.2"));
        n1_fields.insert("master_port".to_owned(), "6379".to_owned());
        dir.on_info_sample("n1", true, &n1_fields, &mut env);
        dir.on_info_sample("n2", true, &info_fields("master", "r2", None), &mut env);
        assert!(env.dispatched_admins.is_empty());
        assert_eq!(
            env.persisted_replicaofs,
            vec![
                ("n1".to_owned(), Some(("11.0.0.2".to_owned(), 6379))),
                ("n2".to_owned(), None),
            ]
        );
        env.persisted_replicaofs.clear();

        // Subsequent identical samples must NOT re-write valkey.conf.
        dir.on_info_sample("n1", true, &n1_fields, &mut env);
        dir.on_info_sample("n2", true, &info_fields("master", "r2", None), &mut env);
        assert!(env.persisted_replicaofs.is_empty());
    }

    #[test]
    fn promoted_primary_rebooting_with_stale_replicaof_is_reconciled() {
        let mut env = MockEnv {
            now_us: 500_000,
            fail_persist_replicaof: true,
            ..Default::default()
        };
        let mut dir = SimDirector::new_with_env(repl_schedule(false), &mut env).unwrap();
        dir.on_info_sample("n1", true, &info_fields("master", "r1", None), &mut env);
        dir.on_info_sample(
            "n2",
            true,
            &info_fields("slave", "r2", Some("11.0.0.1")),
            &mut env,
        );

        env.now_us = 2_000_000;
        dir.on_tick(&mut env);
        let failover_req = env.dispatched_admins[0].0;
        dir.on_admin_done(failover_req, true, true, &mut env);
        env.dispatched_admins.clear();

        // n2 flips to master, suppose conf persist failed before n2 crashed.
        env.now_us = 2_100_000;
        dir.on_info_sample("n2", true, &info_fields("master", "r2", None), &mut env);
        env.fail_persist_replicaof = false;

        // n2 reboots with new run_id `r2_boot2` and stale `role=slave` from old n2.conf.
        env.now_us = 3_000_000;
        dir.on_info_sample("n2", false, &BTreeMap::new(), &mut env);
        env.now_us = 3_600_000;
        dir.on_info_sample(
            "n2",
            true,
            &info_fields("slave", "r2_boot2", Some("11.0.0.1")),
            &mut env,
        );
        assert_eq!(env.dispatched_admins.len(), 1);
        assert_eq!(env.dispatched_admins[0].1, "n2");
        assert_eq!(env.dispatched_admins[0].2.as_deref(), Some("r2_boot2"));
        assert_eq!(
            env.dispatched_admins[0].3,
            vec![vec![
                "REPLICAOF".to_owned(),
                "NO".to_owned(),
                "ONE".to_owned()
            ]]
        );
        assert_eq!(env.persisted_replicaofs, vec![("n2".to_owned(), None)]);
    }

    #[test]
    fn demoted_primary_rebooting_with_stale_master_uses_tls_repl_port() {
        let mut env = MockEnv {
            now_us: 500_000,
            fail_persist_replicaof: true,
            ..Default::default()
        };
        let mut dir = SimDirector::new_with_env(repl_schedule(true), &mut env).unwrap();
        dir.on_info_sample("n1", true, &info_fields("master", "r1", None), &mut env);
        dir.on_info_sample(
            "n2",
            true,
            &info_fields("slave", "r2", Some("11.0.0.1")),
            &mut env,
        );

        env.now_us = 2_000_000;
        dir.on_tick(&mut env);
        let failover_req = env.dispatched_admins[0].0;
        dir.on_admin_done(failover_req, true, true, &mut env);
        env.dispatched_admins.clear();

        // n1 demotes to slave of n2, suppose conf persist failed before n1 crashed.
        env.now_us = 2_100_000;
        dir.on_info_sample(
            "n1",
            true,
            &info_fields("slave", "r1", Some("11.0.0.2")),
            &mut env,
        );
        env.fail_persist_replicaof = false;

        // n1 reboots with stale `role=master` -> must receive `REPLICAOF 11.0.0.2 6380` + persist conf.
        env.now_us = 3_000_000;
        dir.on_info_sample("n1", false, &BTreeMap::new(), &mut env);
        env.now_us = 3_600_000;
        dir.on_info_sample(
            "n1",
            true,
            &info_fields("master", "r1_boot2", None),
            &mut env,
        );
        assert_eq!(env.dispatched_admins.len(), 1);
        assert_eq!(env.dispatched_admins[0].1, "n1");
        assert_eq!(env.dispatched_admins[0].2.as_deref(), Some("r1_boot2"));
        assert_eq!(
            env.dispatched_admins[0].3,
            vec![vec![
                "REPLICAOF".to_owned(),
                "11.0.0.2".to_owned(),
                "6380".to_owned(),
            ]]
        );
        assert_eq!(
            env.persisted_replicaofs,
            vec![("n1".to_owned(), Some(("11.0.0.2".to_owned(), 6380)))]
        );
    }
}
