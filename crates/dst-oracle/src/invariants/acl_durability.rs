// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! `AclConfigDurability` safety invariant (M7):
//!
//! Verifies Valkey's `aclfile` (`users.acl`) atomic crash durability and multi-user permission
//! enforcement:
//!
//! - **Rule A (No corrupt/torn `aclfile`):** Every materialised crash/final snapshot on an
//!   `aclfile`-configured node must pass Stage-1 `parse_acl_file` (`AclConfParse`) and Stage-2
//!   live `valkey-server --aclfile` boot (`ServerBoot`) + `ACL LIST` extraction (`acl_users`).
//! - **Rule B (Acknowledged `ACL SAVE` durability):** Replays `BootstrapSpec::init_commands`,
//!   `ACL SETUSER`, `ACL DELUSER`, `ACL LOAD`, `ACL SAVE` (including EIO-failed / `Unknown`
//!   saves via sound lattice join), and node reboots (`boot_id >= 2`, loading durable `users.acl`)
//!   to assert every snapshot `snap.t_us >= save.complete_us` reflects all unambiguously saved
//!   users, active flags, password hashes, key/channel patterns, command-all privilege bounds,
//!   and deletions — while an EIO-failed `ACL SAVE` never wipes previously durable users.
//! - **Rule C (`-NOPERM` / `-NOAUTH` / `-WRONGPASS` zero-mutation soundness):** Every rejected
//!   single command (and every rejected `MULTI`/`EXEC` sub-command) must leak zero `ExecutionUnit`
//!   mutations.

use crate::kv_model::{extract_op_keys, KeyAccess};
use crate::node_acl_filename;
use crate::plugin::{
    CheckContext, Invariant, InvariantCategory, SnapshotCheckOutcome, Violation, ViolationSink,
};
use crate::snapshot_verifier::SnapshotCheckStage;
use dst_schema::{
    ByteStr, ClientHistoryRecord, ClientOutcome, EndpointSelector, InitialRole, NodeRoleHint,
    RespValue, ServerNodeSpec,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Verifies `aclfile` crash durability, acknowledged `ACL SAVE` survival, and ACL rejection
/// zero-mutation soundness.
pub struct AclConfigDurability;

impl Invariant for AclConfigDurability {
    fn name(&self) -> &'static str {
        "AclConfigDurability"
    }

    fn category(&self) -> InvariantCategory {
        InvariantCategory::Safety
    }

    fn check(&self, ctx: &CheckContext<'_>, out: &mut ViolationSink) {
        // Rule C runs whenever any `-NOPERM`/`-NOAUTH`/`-WRONGPASS` rejection occurred (even on
        // runs without `aclfile`).
        check_rule_c_rejected_zero_mutations(ctx, out);

        // Rules A & B run on every node configured with `aclfile`.
        let acl_nodes: Vec<(&ServerNodeSpec, String)> = ctx
            .schedule
            .topology
            .nodes
            .iter()
            .filter_map(|spec| node_acl_filename(spec).map(|f| (spec, f)))
            .collect();
        if acl_nodes.is_empty() {
            return;
        }

        for (node_spec, acl_file) in acl_nodes {
            let node_id = node_spec.node_id.as_str();
            let node_outcomes: Vec<&SnapshotCheckOutcome> = ctx
                .snapshot_outcomes
                .iter()
                .filter(|o| o.node_id == node_id)
                .collect();
            if node_outcomes.is_empty() {
                continue;
            }

            let timeline = ctx.nodes.get(node_id);

            // Rule A: No missing/corrupt/torn `aclfile` or failed `--aclfile` boot.
            let mut corrupted_snaps: BTreeSet<&str> = BTreeSet::new();
            for outcome in &node_outcomes {
                let has_manifest_error = timeline
                    .and_then(|tl| tl.snapshots.iter().find(|s| s.snap_id == outcome.snap_id))
                    .is_some_and(|s| s.has_manifest_error);

                for issue in &outcome.issues {
                    let is_acl_issue = issue.stage == SnapshotCheckStage::AclConfParse
                        || (!has_manifest_error && issue.stage == SnapshotCheckStage::ServerBoot)
                        || (issue.stage == SnapshotCheckStage::Inspect
                            && issue.path.as_deref() == Some(acl_file.as_str()));
                    if is_acl_issue {
                        corrupted_snaps.insert(outcome.snap_id.as_str());
                        out.emit(Violation {
                            invariant: self.name(),
                            category: self.category(),
                            message: format!(
                                "ACL snapshot `{}` on `{node_id}` failed {:?} for `{acl_file}`: {}",
                                outcome.snap_id, issue.stage, issue.message
                            ),
                            node_id: Some(node_id.to_owned()),
                            op_id: None,
                            eu_id: None,
                            evidence: serde_json::json!({
                                "kind": "corrupt_or_missing_aclfile",
                                "snap_id": outcome.snap_id,
                                "stage": issue.stage,
                                "aclfile": acl_file,
                                "path": issue.path,
                                "exit_code": issue.exit_code,
                                "detail": issue.detail,
                            }),
                        });
                    }
                }

                if outcome.acl_users.is_none()
                    && !has_manifest_error
                    && !corrupted_snaps.contains(outcome.snap_id.as_str())
                {
                    corrupted_snaps.insert(outcome.snap_id.as_str());
                    out.emit(Violation {
                        invariant: self.name(),
                        category: self.category(),
                        message: format!(
                            "ACL snapshot `{}` on `{node_id}` produced no `ACL LIST` output for `{acl_file}`",
                            outcome.snap_id
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "missing_acl_list",
                            "snap_id": outcome.snap_id,
                            "aclfile": acl_file,
                        }),
                    });
                }
            }

            // Rule B: Verify every clean snapshot against the sound expected durable `users.acl`
            // state derived from `bootstrap.init_commands`, `client_ops`, and node reboots.
            for outcome in &node_outcomes {
                if corrupted_snaps.contains(outcome.snap_id.as_str()) {
                    continue;
                }
                let Some(observed_users) = outcome.acl_users.as_ref() else {
                    continue;
                };
                let snap_t_us = resolve_snapshot_t_us(timeline, &outcome.snap_id);
                let expected = compute_expected_durable_acl_at(ctx, node_spec, timeline, snap_t_us);
                verify_observed_acl_users(
                    node_id,
                    &outcome.snap_id,
                    snap_t_us,
                    &expected,
                    observed_users,
                    out,
                );
            }
        }
    }
}

// ============================================================================
// Rule B: Sound interval-aware ACL durability state machine
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UserRuleExpectation {
    active: Option<bool>,
    nopass: Option<bool>,
    /// Canonical lowercase `#<64-hex-sha256>` hashes guaranteed present on this user.
    required_password_hashes: BTreeSet<String>,
    all_keys: Option<bool>,
    /// Canonical key patterns (`~s:*`, `%R~...`, `%W~...`) guaranteed present when `!all_keys`.
    required_key_patterns: BTreeSet<String>,
    all_channels: Option<bool>,
    /// Canonical channel patterns (`&ch:*`) guaranteed present when `!all_channels`.
    required_channel_patterns: BTreeSet<String>,
    /// `Some(true)` => `+@all` must be present; `Some(false)` => `+@all` must NOT be present.
    allow_all_cmds: Option<bool>,
}

impl UserRuleExpectation {
    fn default_seeded_user() -> Self {
        Self {
            active: Some(true),
            nopass: Some(true),
            required_password_hashes: BTreeSet::new(),
            all_keys: Some(true),
            required_key_patterns: BTreeSet::new(),
            all_channels: Some(true),
            required_channel_patterns: BTreeSet::new(),
            allow_all_cmds: Some(true),
        }
    }

    fn new_fresh_user() -> Self {
        Self {
            active: Some(false),
            nopass: Some(false),
            required_password_hashes: BTreeSet::new(),
            all_keys: Some(false),
            required_key_patterns: BTreeSet::new(),
            // Default depends on `acl-pubsub-default`; leave `None` unless explicitly set.
            all_channels: None,
            required_channel_patterns: BTreeSet::new(),
            allow_all_cmds: Some(false),
        }
    }

    fn intersect(&self, other: &Self) -> Self {
        let opt_eq = |a: Option<bool>, b: Option<bool>| if a == b { a } else { None };
        Self {
            active: opt_eq(self.active, other.active),
            nopass: opt_eq(self.nopass, other.nopass),
            required_password_hashes: self
                .required_password_hashes
                .intersection(&other.required_password_hashes)
                .cloned()
                .collect(),
            all_keys: opt_eq(self.all_keys, other.all_keys),
            required_key_patterns: self
                .required_key_patterns
                .intersection(&other.required_key_patterns)
                .cloned()
                .collect(),
            all_channels: opt_eq(self.all_channels, other.all_channels),
            required_channel_patterns: self
                .required_channel_patterns
                .intersection(&other.required_channel_patterns)
                .cloned()
                .collect(),
            allow_all_cmds: opt_eq(self.allow_all_cmds, other.allow_all_cmds),
        }
    }

    fn apply_tokens(&mut self, tokens: &[String]) {
        // Multi-selector `(` ... `)` syntax relaxes root-selector assertions cleanly.
        if tokens
            .iter()
            .any(|t| t.starts_with('(') || t.ends_with(')'))
        {
            self.all_keys = None;
            self.required_key_patterns.clear();
            self.all_channels = None;
            self.required_channel_patterns.clear();
            self.allow_all_cmds = None;
            return;
        }
        for raw in tokens {
            let lower = raw.to_ascii_lowercase();
            match lower.as_str() {
                "on" => self.active = Some(true),
                "off" => self.active = Some(false),
                "reset" => *self = Self::new_fresh_user(),
                "nopass" => {
                    self.nopass = Some(true);
                    self.required_password_hashes.clear();
                }
                "resetpass" => {
                    self.nopass = Some(false);
                    self.required_password_hashes.clear();
                }
                "allkeys" | "~*" => {
                    self.all_keys = Some(true);
                    self.required_key_patterns.clear();
                }
                "resetkeys" => {
                    self.all_keys = Some(false);
                    self.required_key_patterns.clear();
                }
                "allchannels" | "&*" => {
                    self.all_channels = Some(true);
                    self.required_channel_patterns.clear();
                }
                "resetchannels" => {
                    self.all_channels = Some(false);
                    self.required_channel_patterns.clear();
                }
                "allcommands" | "+@all" => {
                    self.allow_all_cmds = Some(true);
                }
                "nocommands" | "-@all" => {
                    self.allow_all_cmds = Some(false);
                }
                "sanitize-payload" | "skip-sanitize-payload" | "alldbs" | "resetdbs" => {}
                _ => {
                    if let Some(pw) = raw.strip_prefix('>') {
                        self.nopass = Some(false);
                        self.required_password_hashes.insert(hash_acl_password(pw));
                    } else if let Some(pw) = raw.strip_prefix('<') {
                        self.required_password_hashes.remove(&hash_acl_password(pw));
                    } else if let Some(hex) = raw.strip_prefix('#') {
                        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            self.nopass = Some(false);
                            self.required_password_hashes
                                .insert(format!("#{}", hex.to_ascii_lowercase()));
                        }
                    } else if let Some(hex) = raw.strip_prefix('!') {
                        self.required_password_hashes
                            .remove(&format!("#{}", hex.to_ascii_lowercase()));
                    } else if let Some(pat) = raw.strip_prefix('~') {
                        if pat == "*" {
                            self.all_keys = Some(true);
                            self.required_key_patterns.clear();
                        } else if self.all_keys != Some(true) {
                            self.required_key_patterns.insert(raw.clone());
                        }
                    } else if let Some(rest) = raw
                        .strip_prefix("%RW~")
                        .or_else(|| raw.strip_prefix("%rw~"))
                        .or_else(|| raw.strip_prefix("%WR~"))
                        .or_else(|| raw.strip_prefix("%wr~"))
                    {
                        if rest == "*" {
                            self.all_keys = Some(true);
                            self.required_key_patterns.clear();
                        } else if self.all_keys != Some(true) {
                            self.required_key_patterns.insert(format!("~{rest}"));
                        }
                    } else if let Some(rest) =
                        raw.strip_prefix("%R~").or_else(|| raw.strip_prefix("%r~"))
                    {
                        if self.all_keys != Some(true) {
                            self.required_key_patterns.insert(format!("%R~{rest}"));
                        }
                    } else if let Some(rest) =
                        raw.strip_prefix("%W~").or_else(|| raw.strip_prefix("%w~"))
                    {
                        if self.all_keys != Some(true) {
                            self.required_key_patterns.insert(format!("%W~{rest}"));
                        }
                    } else if let Some(ch) = raw.strip_prefix('&') {
                        if ch == "*" {
                            self.all_channels = Some(true);
                            self.required_channel_patterns.clear();
                        } else {
                            if self.all_channels.is_none() {
                                self.all_channels = Some(false);
                            }
                            if self.all_channels != Some(true) {
                                self.required_channel_patterns.insert(raw.clone());
                            }
                        }
                    } else if raw.starts_with('-') || raw.starts_with('+') {
                        // In Valkey (`src/acl.c:1100`, `ACLSelectorCanExecuteFutureCommands`),
                        // only `+@all`/`allcommands` and `-@all`/`nocommands`/`reset` toggle the
                        // leading `+@all` vs `-@all` bit; individual `+cmd`/`-cmd` rules preserve it.
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UserPresence {
    MustExist(UserRuleExpectation),
    MustBeAbsent,
    Maybe,
}

impl UserPresence {
    fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::MustExist(a), Self::MustExist(b)) => Self::MustExist(a.intersect(b)),
            (Self::MustBeAbsent, Self::MustBeAbsent) => Self::MustBeAbsent,
            _ => Self::Maybe,
        }
    }
}

type AclStateMap = BTreeMap<String, UserPresence>;

fn join_acl_states(a: &AclStateMap, b: &AclStateMap) -> AclStateMap {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(a.keys());
    keys.extend(b.keys());
    let mut out = BTreeMap::new();
    for k in keys {
        let va = a.get(k).unwrap_or(&UserPresence::MustBeAbsent);
        let vb = b.get(k).unwrap_or(&UserPresence::MustBeAbsent);
        out.insert(k.clone(), va.join(vb));
    }
    out
}

#[derive(Clone, Debug)]
enum AclAction {
    SetUser {
        username: String,
        tokens: Vec<String>,
    },
    DelUser {
        usernames: Vec<String>,
    },
    Load,
    Save,
}

#[derive(Clone, Debug)]
struct AclOpEvent {
    invoke_us: u64,
    end_us: u64,
    op_id: u64,
    action: AclAction,
    /// `true` iff the op unambiguously succeeded (`outcome == Ok` with expected non-error reply).
    definite_ok: bool,
}

impl AclOpEvent {
    fn touches_user(&self, u: &str) -> bool {
        match &self.action {
            AclAction::SetUser { username, .. } => username == u,
            AclAction::DelUser { usernames } => usernames.iter().any(|x| x == u),
            AclAction::Load | AclAction::Save => true,
        }
    }
}

fn parse_acl_action(cmd: &[u8], args: &[ByteStr]) -> Option<AclAction> {
    if !cmd.eq_ignore_ascii_case(b"ACL") || args.is_empty() {
        return None;
    }
    let sub = args[0].to_lossy_string().to_ascii_uppercase();
    match sub.as_str() {
        "SETUSER" if args.len() >= 2 => {
            let username = args[1].to_lossy_string();
            let tokens = args[2..].iter().map(ByteStr::to_lossy_string).collect();
            Some(AclAction::SetUser { username, tokens })
        }
        "DELUSER" if args.len() >= 2 => {
            let usernames = args[1..].iter().map(ByteStr::to_lossy_string).collect();
            Some(AclAction::DelUser { usernames })
        }
        "LOAD" => Some(AclAction::Load),
        "SAVE" => Some(AclAction::Save),
        _ => None,
    }
}

fn parse_acl_action_str(argv: &[String]) -> Option<AclAction> {
    if argv.len() < 2 || !argv[0].eq_ignore_ascii_case("ACL") {
        return None;
    }
    let bs_args: Vec<ByteStr> = argv[1..]
        .iter()
        .map(|s| ByteStr::from(s.as_str()))
        .collect();
    parse_acl_action(argv[0].as_bytes(), &bs_args)
}

fn apply_acl_action_exact(mem: &mut AclStateMap, disk: &mut AclStateMap, action: &AclAction) {
    match action {
        AclAction::SetUser { username, tokens } => {
            let entry = mem
                .entry(username.clone())
                .or_insert(UserPresence::MustBeAbsent);
            match entry {
                UserPresence::MustExist(rules) => rules.apply_tokens(tokens),
                UserPresence::MustBeAbsent => {
                    let mut rules = UserRuleExpectation::new_fresh_user();
                    rules.apply_tokens(tokens);
                    *entry = UserPresence::MustExist(rules);
                }
                UserPresence::Maybe => {
                    // Creating/updating an uncertain user always leaves it present; if `reset` is
                    // present in `tokens`, all subsequent rule tokens become exact!
                    let mut rules = if tokens.iter().any(|t| t.eq_ignore_ascii_case("reset")) {
                        UserRuleExpectation::new_fresh_user()
                    } else {
                        UserRuleExpectation::default()
                    };
                    rules.apply_tokens(tokens);
                    *entry = UserPresence::MustExist(rules);
                }
            }
        }
        AclAction::DelUser { usernames } => {
            for u in usernames {
                if u != "default" {
                    mem.insert(u.clone(), UserPresence::MustBeAbsent);
                }
            }
        }
        AclAction::Load => {
            *mem = disk.clone();
        }
        AclAction::Save => {
            *disk = mem.clone();
        }
    }
}

fn apply_acl_action_uncertain(mem: &mut AclStateMap, disk: &mut AclStateMap, action: &AclAction) {
    let mut mem_after = mem.clone();
    let mut disk_after = disk.clone();
    apply_acl_action_exact(&mut mem_after, &mut disk_after, action);
    *mem = join_acl_states(mem, &mem_after);
    *disk = join_acl_states(disk, &disk_after);
}

fn selector_matches_node(sel: &EndpointSelector, spec: &ServerNodeSpec) -> bool {
    match sel {
        EndpointSelector::AllNodes => true,
        EndpointSelector::Node { node_id } => node_id == &spec.node_id,
        EndpointSelector::Role { role } => matches!(
            (role, spec.initial_role),
            (NodeRoleHint::Primary, InitialRole::Primary)
                | (NodeRoleHint::Replica, InitialRole::Replica)
        ),
    }
}

fn resolve_snapshot_t_us(timeline: Option<&crate::durability::NodeTimeline>, snap_id: &str) -> u64 {
    if let Some(tl) = timeline {
        if let Some(s) = tl.snapshots.iter().find(|s| s.snap_id == snap_id) {
            return s.t_us;
        }
    }
    u64::MAX
}

fn collect_node_acl_ops(ctx: &CheckContext<'_>, node_id: &str, snap_t_us: u64) -> Vec<AclOpEvent> {
    let mut out = Vec::new();
    for op in ctx.client_ops {
        if op.target_node != node_id
            || op.outcome == ClientOutcome::Failed
            || op.invoke_us > snap_t_us
        {
            continue;
        }
        let end_us = op
            .complete_us
            .or(op.disconnect_us)
            .unwrap_or(snap_t_us)
            .max(op.invoke_us);

        if let Some(action) = parse_acl_action(op.cmd.as_bytes(), &op.args) {
            let definite_ok = if op.outcome != ClientOutcome::Ok || end_us > snap_t_us {
                false
            } else {
                match (&action, &op.reply) {
                    (
                        AclAction::SetUser { .. } | AclAction::Load | AclAction::Save,
                        Some(RespValue::Status { .. }),
                    ) => true,
                    (AclAction::DelUser { .. }, Some(RespValue::Int { .. })) => true,
                    // Explicit `-ERR` reply on `SETUSER`/`DELUSER`/`LOAD` rolls back atomically
                    // without modifying ACL state (`src/acl.c:3085,3842,3854`).
                    (
                        AclAction::SetUser { .. } | AclAction::DelUser { .. } | AclAction::Load,
                        Some(RespValue::Error { .. }),
                    ) => continue,
                    // Explicit `-ERR` reply on `ACL SAVE` may have occurred AFTER `rename()` if
                    // `fsyncFileDir()` returned EIO (`src/acl.c:3434`), so treat as uncertain!
                    (AclAction::Save, Some(RespValue::Error { .. })) => false,
                    _ => false,
                }
            };
            out.push(AclOpEvent {
                invoke_us: op.invoke_us,
                end_us,
                op_id: op.op_id,
                action,
                definite_ok,
            });
        } else if op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
            let Some(subs) = op.sub_ops.as_deref() else {
                continue;
            };
            let reply_elems = match &op.reply {
                Some(RespValue::Array { elements }) => Some(elements.as_slice()),
                Some(RespValue::Nil | RespValue::Error { .. }) => continue,
                _ => None,
            };
            for (idx, sc) in subs.iter().enumerate() {
                let Some(action) = parse_acl_action(sc.cmd.as_bytes(), &sc.args) else {
                    continue;
                };
                let sub_reply = reply_elems.and_then(|els| els.get(idx));
                let definite_ok = if op.outcome != ClientOutcome::Ok || end_us > snap_t_us {
                    false
                } else {
                    match (&action, sub_reply) {
                        (
                            AclAction::SetUser { .. } | AclAction::Load | AclAction::Save,
                            Some(RespValue::Status { .. }),
                        ) => true,
                        (AclAction::DelUser { .. }, Some(RespValue::Int { .. })) => true,
                        (
                            AclAction::SetUser { .. } | AclAction::DelUser { .. } | AclAction::Load,
                            Some(RespValue::Error { .. }),
                        ) => continue,
                        _ => false,
                    }
                };
                out.push(AclOpEvent {
                    invoke_us: op.invoke_us,
                    end_us,
                    op_id: op.op_id,
                    action,
                    definite_ok,
                });
            }
        }
    }
    out.sort_by_key(|ev| (ev.end_us, ev.invoke_us, ev.op_id));
    out
}

fn compute_expected_durable_acl_at(
    ctx: &CheckContext<'_>,
    node_spec: &ServerNodeSpec,
    timeline: Option<&crate::durability::NodeTimeline>,
    snap_t_us: u64,
) -> AclStateMap {
    // Initial seeded `users.acl`: `user default on nopass ~* &* +@all\n`.
    let mut mem: AclStateMap = BTreeMap::new();
    mem.insert(
        "default".to_owned(),
        UserPresence::MustExist(UserRuleExpectation::default_seeded_user()),
    );
    let mut disk = mem.clone();

    // Replay `BootstrapSpec::init_commands` targeting `node_spec` when bootstrap has completed
    // prior to `snap_t_us`.
    let bootstrap_ran = !ctx.client_ops.is_empty()
        || snap_t_us >= ctx.workload.timing.start_ms.saturating_mul(1_000);
    if bootstrap_ran {
        for ic in &ctx.workload.bootstrap.init_commands {
            if !selector_matches_node(&ic.target, node_spec) {
                continue;
            }
            if let Some(action) = parse_acl_action_str(&ic.argv) {
                apply_acl_action_exact(&mut mem, &mut disk, &action);
            }
        }
    }

    let ops = collect_node_acl_ops(ctx, &node_spec.node_id, snap_t_us);
    let reboot_times: Vec<u64> = timeline
        .map(|tl| {
            tl.boots
                .iter()
                .filter(|b| b.boot_id >= 2 && b.t_us < snap_t_us)
                .map(|b| b.t_us)
                .collect()
        })
        .unwrap_or_default();

    // Partition `ops` into boot epochs bounded by `reboot_times`.
    let mut epoch_bounds: Vec<(u64, u64)> = Vec::new();
    let mut cur_start = 0u64;
    for &rt in &reboot_times {
        epoch_bounds.push((cur_start, rt));
        cur_start = rt;
    }
    epoch_bounds.push((cur_start, snap_t_us));

    let reapply_actions: Vec<AclAction> = ctx
        .workload
        .bootstrap
        .init_commands
        .iter()
        .filter(|ic| ic.reapply_on_run_id_change && selector_matches_node(&ic.target, node_spec))
        .filter_map(|ic| parse_acl_action_str(&ic.argv))
        .collect();

    for (epoch_idx, &(ep_start, ep_end)) in epoch_bounds.iter().enumerate() {
        if epoch_idx > 0 {
            // Reboot reloads in-memory `Users` from durable `users.acl` (`ACLLoadUsersAtStartup`),
            // discarding any unsaved `ACL SETUSER`/`ACL DELUSER` from the prior boot.
            mem = disk.clone();
            for act in &reapply_actions {
                apply_acl_action_uncertain(&mut mem, &mut disk, act);
            }
        }

        let ep_ops: Vec<&AclOpEvent> = ops
            .iter()
            .filter(|ev| {
                if epoch_idx == 0 {
                    ev.invoke_us < ep_end || (ep_end == snap_t_us && ev.invoke_us <= ep_end)
                } else {
                    ev.invoke_us >= ep_start
                        && (ev.invoke_us < ep_end
                            || (ep_end == snap_t_us && ev.invoke_us <= ep_end))
                }
            })
            .collect();

        // Check per-op concurrency overlap within this boot epoch.
        let mut overlapped = vec![false; ep_ops.len()];
        for i in 0..ep_ops.len() {
            for j in (i + 1)..ep_ops.len() {
                let a = ep_ops[i];
                let b = ep_ops[j];
                if a.invoke_us <= b.end_us && b.invoke_us <= a.end_us {
                    let conflict = match (&a.action, &b.action) {
                        (AclAction::Load | AclAction::Save, _)
                        | (_, AclAction::Load | AclAction::Save) => true,
                        (AclAction::SetUser { username, .. }, _) => b.touches_user(username),
                        (AclAction::DelUser { usernames }, _) => {
                            usernames.iter().any(|u| b.touches_user(u))
                        }
                    };
                    if conflict {
                        overlapped[i] = true;
                        overlapped[j] = true;
                    }
                }
            }
        }

        // Advance sequentially over `ep_ops`. For every `ACL SAVE`, incorporate any overlapping
        // concurrent mutation via lattice `join` so concurrent `SETUSER`/`DELUSER` never produces
        // a false positive while strictly-before mutations remain 100% exact.
        let mut applied_post_save: BTreeSet<usize> = BTreeSet::new();
        for (idx, ev) in ep_ops.iter().enumerate() {
            if applied_post_save.contains(&idx) {
                continue;
            }
            match &ev.action {
                AclAction::Save => {
                    // Any non-save op that overlapped this `ACL SAVE` may have executed either
                    // before or after `ACL SAVE`.
                    let mut mem_with_overlaps = mem.clone();
                    let mut disk_dummy = disk.clone();
                    let mut overlapping_indices = Vec::new();
                    for (j, other) in ep_ops.iter().enumerate() {
                        if j <= idx || applied_post_save.contains(&j) {
                            continue;
                        }
                        if matches!(other.action, AclAction::Save) {
                            continue;
                        }
                        if other.invoke_us <= ev.end_us && ev.invoke_us <= other.end_us {
                            apply_acl_action_uncertain(
                                &mut mem_with_overlaps,
                                &mut disk_dummy,
                                &other.action,
                            );
                            overlapping_indices.push(j);
                        }
                    }
                    let save_snapshot = join_acl_states(&mem, &mem_with_overlaps);
                    if ev.definite_ok {
                        disk = save_snapshot;
                    } else {
                        // Failed (EIO) or `Unknown` `ACL SAVE`: disk is either previous durable
                        // `users.acl` OR `save_snapshot`.
                        disk = join_acl_states(&disk, &save_snapshot);
                    }
                    // Continue `mem` by applying the overlapping ops (uncertain if they overlapped
                    // other same-user ops, definite if they only overlapped `ACL SAVE`).
                    for j in overlapping_indices {
                        let other = ep_ops[j];
                        let overlaps_other_mut = ep_ops.iter().enumerate().any(|(k, o)| {
                            k != j
                                && !matches!(o.action, AclAction::Save)
                                && other.invoke_us <= o.end_us
                                && o.invoke_us <= other.end_us
                                && match &other.action {
                                    AclAction::Load => true,
                                    AclAction::SetUser { username, .. } => o.touches_user(username),
                                    AclAction::DelUser { usernames } => {
                                        usernames.iter().any(|u| o.touches_user(u))
                                    }
                                    AclAction::Save => false,
                                }
                        });
                        if other.definite_ok && !overlaps_other_mut {
                            apply_acl_action_exact(&mut mem, &mut disk, &other.action);
                        } else {
                            apply_acl_action_uncertain(&mut mem, &mut disk, &other.action);
                        }
                        applied_post_save.insert(j);
                    }
                }
                _ => {
                    if ev.definite_ok && !overlapped[idx] {
                        apply_acl_action_exact(&mut mem, &mut disk, &ev.action);
                    } else {
                        apply_acl_action_uncertain(&mut mem, &mut disk, &ev.action);
                    }
                }
            }
        }
    }

    disk
}

fn verify_observed_acl_users(
    node_id: &str,
    snap_id: &str,
    snap_t_us: u64,
    expected: &AclStateMap,
    observed: &BTreeMap<String, String>,
    out: &mut ViolationSink,
) {
    for (username, presence) in expected {
        match presence {
            UserPresence::Maybe => {}
            UserPresence::MustBeAbsent => {
                if let Some(obs_rules) = observed.get(username) {
                    out.emit(Violation {
                        invariant: "AclConfigDurability",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "ACL user `{username}` was deleted and persisted via `ACL SAVE` on `{node_id}` before snapshot `{snap_id}`, but reappeared in `ACL LIST` (`{obs_rules}`)"
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "resurrected_deleted_acl_user",
                            "snap_id": snap_id,
                            "snap_t_us": snap_t_us,
                            "username": username,
                            "observed_rules": obs_rules,
                        }),
                    });
                }
            }
            UserPresence::MustExist(exp) => {
                let Some(obs_rules) = observed.get(username) else {
                    out.emit(Violation {
                        invariant: "AclConfigDurability",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "ACL user `{username}` persisted via `ACL SAVE` on `{node_id}` was lost in snapshot `{snap_id}`"
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "lost_saved_acl_user",
                            "snap_id": snap_id,
                            "snap_t_us": snap_t_us,
                            "username": username,
                            "observed_users": observed.keys().collect::<Vec<_>>(),
                        }),
                    });
                    continue;
                };

                let obs_tokens: BTreeSet<&str> = obs_rules.split_whitespace().collect();
                let mut mismatches: Vec<String> = Vec::new();

                if let Some(active) = exp.active {
                    let want = if active { "on" } else { "off" };
                    if !obs_tokens.contains(want) {
                        mismatches.push(format!("expected `{want}` flag"));
                    }
                }
                if let Some(nopass) = exp.nopass {
                    if nopass && !obs_tokens.contains("nopass") {
                        mismatches.push("expected `nopass`".to_owned());
                    } else if !nopass && obs_tokens.contains("nopass") {
                        mismatches.push("unexpected `nopass` flag".to_owned());
                    }
                }
                for hash in &exp.required_password_hashes {
                    if !obs_tokens.contains(hash.as_str()) {
                        mismatches.push(format!("missing password hash `{hash}`"));
                    }
                }
                if let Some(all_keys) = exp.all_keys {
                    if all_keys && !obs_tokens.contains("~*") {
                        mismatches.push("expected `~*` (allkeys)".to_owned());
                    } else if !all_keys && obs_tokens.contains("~*") {
                        mismatches.push("unexpected `~*` (allkeys)".to_owned());
                    }
                }
                if exp.all_keys != Some(true) {
                    let covered_by_all_keys = exp.all_keys.is_none() && obs_tokens.contains("~*");
                    for pat in &exp.required_key_patterns {
                        if !covered_by_all_keys && !obs_tokens.contains(pat.as_str()) {
                            mismatches.push(format!("missing key pattern `{pat}`"));
                        }
                    }
                }
                if let Some(all_ch) = exp.all_channels {
                    if all_ch && !obs_tokens.contains("&*") {
                        mismatches.push("expected `&*` (allchannels)".to_owned());
                    } else if !all_ch && obs_tokens.contains("&*") {
                        mismatches.push("unexpected `&*` (allchannels)".to_owned());
                    }
                }
                if exp.all_channels != Some(true) {
                    let covered_by_all_ch = exp.all_channels.is_none() && obs_tokens.contains("&*");
                    for ch in &exp.required_channel_patterns {
                        if !covered_by_all_ch && !obs_tokens.contains(ch.as_str()) {
                            mismatches.push(format!("missing channel pattern `{ch}`"));
                        }
                    }
                }
                if let Some(all_cmds) = exp.allow_all_cmds {
                    if all_cmds && !obs_tokens.contains("+@all") {
                        mismatches.push("expected `+@all`".to_owned());
                    } else if !all_cmds
                        && (obs_tokens.contains("+@all") || !obs_tokens.contains("-@all"))
                    {
                        mismatches.push(
                            "expected `-@all` (without `+@all`) on restricted user".to_owned(),
                        );
                    }
                }

                if !mismatches.is_empty() {
                    out.emit(Violation {
                        invariant: "AclConfigDurability",
                        category: InvariantCategory::Safety,
                        message: format!(
                            "ACL user `{username}` rules in snapshot `{snap_id}` on `{node_id}` diverged from saved state ({}): `{obs_rules}`",
                            mismatches.join("; ")
                        ),
                        node_id: Some(node_id.to_owned()),
                        op_id: None,
                        eu_id: None,
                        evidence: serde_json::json!({
                            "kind": "acl_user_rules_mismatch",
                            "snap_id": snap_id,
                            "snap_t_us": snap_t_us,
                            "username": username,
                            "observed_rules": obs_rules,
                            "mismatches": mismatches,
                        }),
                    });
                }
            }
        }
    }
}

fn hash_acl_password(plaintext: &str) -> String {
    let digest = Sha256::digest(plaintext.as_bytes());
    let mut out = String::with_capacity(65);
    out.push('#');
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// ============================================================================
// Rule C: `-NOPERM` / `-NOAUTH` / `-WRONGPASS` zero-mutation soundness
// ============================================================================

fn is_acl_auth_rejection_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("NOPERM")
        || code.eq_ignore_ascii_case("NOAUTH")
        || code.eq_ignore_ascii_case("WRONGPASS")
}

fn acl_rejection_code_for_op(op: &ClientHistoryRecord) -> Option<String> {
    if let Some(RespValue::Error { code, .. }) = &op.reply {
        if is_acl_auth_rejection_code(code) {
            return Some(code.to_ascii_uppercase());
        }
    }
    if let Some(err) = &op.error {
        if let Some(rest) = err.strip_prefix("preexec:") {
            if is_acl_auth_rejection_code(rest) {
                return Some(rest.to_ascii_uppercase());
            }
        }
    }
    None
}

fn check_rule_c_rejected_zero_mutations(ctx: &CheckContext<'_>, out: &mut ViolationSink) {
    for op in ctx.client_ops {
        // 1. Single command (or pre-exec rejected MULTI/EVAL/FCALL/PUBLISH) returning
        //    `-NOPERM` / `-NOAUTH` / `-WRONGPASS` (`outcome == Failed`) MUST match zero EUs.
        if op.outcome == ClientOutcome::Failed {
            let Some(code) = acl_rejection_code_for_op(op) else {
                continue;
            };
            if let Some(eu_id) = ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
            {
                out.emit(Violation {
                    invariant: "AclConfigDurability",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "ACL-rejected op_id={} (`{}` -> `-{code}`) on `{}` leaked mutation EU {:?}",
                        op.op_id,
                        op.cmd.to_lossy_string(),
                        op.target_node,
                        eu_id
                    ),
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "kind": "acl_rejected_op_mutated_state",
                        "error_code": code,
                        "cmd": op.cmd.to_lossy_string(),
                        "eu_id": eu_id,
                    }),
                });
            }
            continue;
        }

        // 2. `MULTI`/`EXEC` with per-subcommand `-NOPERM` elements (`src/multi.c:377-395`, e.g.
        //    dynamic ACL revocation between queueing and `EXEC`):
        //    - If every subcommand failed with `-NOPERM`/`-NOAUTH`/`-WRONGPASS`, zero EU may match.
        //    - If a subset failed with `-NOPERM`, keys exclusive to the `-NOPERM` subcommands must
        //      never appear in `eu.touched_keys`.
        if op.outcome == ClientOutcome::Ok && op.cmd.as_bytes().eq_ignore_ascii_case(b"MULTI") {
            let (Some(subs), Some(RespValue::Array { elements })) = (&op.sub_ops, &op.reply) else {
                continue;
            };
            if subs.is_empty() || subs.len() != elements.len() {
                continue;
            }
            let mut any_acl_err = false;
            let mut all_acl_err = true;
            let mut has_wildcard_allowed = false;
            let mut allowed_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
            let mut rejected_keys: BTreeSet<Vec<u8>> = BTreeSet::new();

            for (sub, elem) in subs.iter().zip(elements.iter()) {
                let is_acl_err = matches!(
                    elem,
                    RespValue::Error { code, .. } if is_acl_auth_rejection_code(code)
                );
                if is_acl_err {
                    any_acl_err = true;
                    match extract_op_keys(sub.cmd.as_bytes(), &sub.args) {
                        KeyAccess::WriteKeys(ks) | KeyAccess::ReadKeys(ks) => {
                            rejected_keys.extend(ks);
                        }
                        KeyAccess::AllKeysInDb | KeyAccess::AllDbs | KeyAccess::Keyless => {}
                    }
                } else {
                    all_acl_err = false;
                    let c_up = sub.cmd.to_lossy_string().to_ascii_uppercase();
                    if matches!(c_up.as_str(), "EVAL" | "EVALSHA" | "FCALL") {
                        has_wildcard_allowed = true;
                    }
                    match extract_op_keys(sub.cmd.as_bytes(), &sub.args) {
                        KeyAccess::WriteKeys(ks) | KeyAccess::ReadKeys(ks) => {
                            allowed_keys.extend(ks);
                        }
                        KeyAccess::AllKeysInDb | KeyAccess::AllDbs => {
                            has_wildcard_allowed = true;
                        }
                        KeyAccess::Keyless => {}
                    }
                }
            }

            if !any_acl_err {
                continue;
            }
            let Some(eu_id) = ctx
                .matched_eu_for_attempt(op.op_id, op.attempt)
                .or_else(|| ctx.matched_eu(op.op_id))
            else {
                continue;
            };

            if all_acl_err {
                out.emit(Violation {
                    invariant: "AclConfigDurability",
                    category: InvariantCategory::Safety,
                    message: format!(
                        "MULTI op_id={} on `{}` had every queued command rejected by ACL, yet mutated EU {:?}",
                        op.op_id, op.target_node, eu_id
                    ),
                    node_id: Some(op.target_node.clone()),
                    op_id: Some(op.op_id),
                    eu_id: Some(eu_id.clone()),
                    evidence: serde_json::json!({
                        "kind": "acl_rejected_multi_mutated_state",
                        "eu_id": eu_id,
                    }),
                });
            } else if !has_wildcard_allowed {
                if let Some(eu) = ctx.unit(&eu_id) {
                    for (_, touched_k) in &eu.touched_keys {
                        if rejected_keys.contains(touched_k) && !allowed_keys.contains(touched_k) {
                            out.emit(Violation {
                                invariant: "AclConfigDurability",
                                category: InvariantCategory::Safety,
                                message: format!(
                                    "MULTI op_id={} on `{}` rejected key {:?} with -NOPERM at EXEC, yet EU {:?} mutated it",
                                    op.op_id,
                                    op.target_node,
                                    ByteStr::from(touched_k.as_slice()).to_lossy_string(),
                                    eu_id
                                ),
                                node_id: Some(op.target_node.clone()),
                                op_id: Some(op.op_id),
                                eu_id: Some(eu_id.clone()),
                                evidence: serde_json::json!({
                                    "kind": "acl_rejected_multi_subop_mutated_key",
                                    "key": ByteStr::from(touched_k.as_slice()),
                                    "eu_id": eu_id,
                                }),
                            });
                            break;
                        }
                    }
                }
            }
        }
    }
}
