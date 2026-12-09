// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use crate::schedule::*;
use crate::workload::*;
use crate::SCHEMA_VERSION_V1;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Structured classification of schema validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationErrorKind {
    UnsupportedSchemaVersion,
    EmptyField,
    DuplicateId,
    UnknownNode,
    UnknownKeyspace,
    UnknownValueGenerator,
    UnknownTemplate,
    UnknownWorkerPool,
    InvalidKeyBinding,
    InvalidTimingBounds,
    InvalidPreloadConfig,
    InvalidRedirectPolicy,
    InvalidKeyspaceConfig,
    InvalidValueGeneratorConfig,
    InvalidTemplateConfig,
    InvalidWorkerPoolConfig,
    InvalidObserverConfig,
    InvalidExplicitScript,
    InvalidTopology,
    AtomOrderViolation,
    DagReferenceViolation,
    UnboundedChainEnd,
    SimDiskRequired,
    ClusterModeRequired,
    NegativeMonotonicClockJump,
    InvalidClockSkew,
    InvalidFaultAction,
    QuiesceEnvelopeViolation,
    UnrestartedCrash,
    SabotageRequiresExpectedViolations,
    PairMismatch,
}

/// Error returned when a `WorkloadSpec`, `FaultSchedule`, or `(WorkloadSpec, FaultSchedule)`
/// pair violates `v1` structural, DAG, capability, or quiesce invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaValidationError {
    pub kind: ValidationErrorKind,
    pub message: String,
}

impl SchemaValidationError {
    pub fn new(kind: ValidationErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for SchemaValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for SchemaValidationError {}

fn err(kind: ValidationErrorKind, msg: impl Into<String>) -> Result<(), SchemaValidationError> {
    Err(SchemaValidationError::new(kind, msg))
}

/// Validates a `WorkloadSpec` (`workload.json`) against all `v1` structural and cross-reference rules.
pub fn validate_workload(w: &WorkloadSpec) -> Result<(), SchemaValidationError> {
    if w.schema_version != SCHEMA_VERSION_V1 {
        return err(
            ValidationErrorKind::UnsupportedSchemaVersion,
            format!(
                "unsupported workload schema_version {}, expected {}",
                w.schema_version, SCHEMA_VERSION_V1
            ),
        );
    }
    if w.suite.trim().is_empty() {
        return err(
            ValidationErrorKind::EmptyField,
            "workload.suite must not be empty",
        );
    }

    // Timing invariants.
    let t = &w.timing;
    if t.start_ms >= t.fault_start_ms
        || t.fault_start_ms >= t.fault_stop_ms
        || t.fault_stop_ms >= t.stop_time_ms
    {
        return err(
            ValidationErrorKind::InvalidTimingBounds,
            format!(
                "invalid timing order: start_ms={} < fault_start_ms={} < fault_stop_ms={} < stop_time_ms={} required",
                t.start_ms, t.fault_start_ms, t.fault_stop_ms, t.stop_time_ms
            ),
        );
    }
    if t.drain_lead_ms >= t.stop_time_ms || t.stop_time_ms - t.drain_lead_ms <= t.start_ms {
        return err(
            ValidationErrorKind::InvalidTimingBounds,
            format!(
                "drain_lead_ms={} leaves no active workload window before stop_time_ms={}",
                t.drain_lead_ms, t.stop_time_ms
            ),
        );
    }
    if t.op_timeout_ms == 0 {
        return err(
            ValidationErrorKind::InvalidTimingBounds,
            "timing.op_timeout_ms must be > 0",
        );
    }

    // Nodes.
    if w.nodes.is_empty() {
        return err(
            ValidationErrorKind::EmptyField,
            "workload.nodes must not be empty",
        );
    }
    let mut node_roles: BTreeMap<&str, NodeRoleHint> = BTreeMap::new();
    let mut node_tls_ports: BTreeMap<&str, Option<u16>> = BTreeMap::new();
    let mut endpoints: BTreeSet<(&str, u16)> = BTreeSet::new();
    for n in &w.nodes {
        if n.node_id.trim().is_empty() || n.ip.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "workload node_id and ip must not be empty",
            );
        }
        if n.port == 0 {
            return err(
                ValidationErrorKind::InvalidTimingBounds,
                format!("workload node `{}` port must be > 0", n.node_id),
            );
        }
        if node_roles.insert(n.node_id.as_str(), n.role_hint).is_some() {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate workload node_id `{}`", n.node_id),
            );
        }
        node_tls_ports.insert(n.node_id.as_str(), n.tls_port);
        if !endpoints.insert((n.ip.as_str(), n.port)) {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate workload endpoint `{}:{}`", n.ip, n.port),
            );
        }
        if let Some(tp) = n.tls_port {
            if tp == 0 {
                return err(
                    ValidationErrorKind::InvalidTimingBounds,
                    format!("workload node `{}` tls_port must be > 0", n.node_id),
                );
            }
            if !endpoints.insert((n.ip.as_str(), tp)) {
                return err(
                    ValidationErrorKind::DuplicateId,
                    format!("duplicate workload tls endpoint `{}:{}`", n.ip, tp),
                );
            }
        }
    }

    // Client TLS config.
    if let Some(ref tls) = w.tls {
        if tls.ca_cert_path.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "workload.tls.ca_cert_path must not be empty",
            );
        }
        match (&tls.client_cert_path, &tls.client_key_path) {
            (Some(cert), Some(key)) => {
                if cert.trim().is_empty() || key.trim().is_empty() {
                    return err(
                        ValidationErrorKind::EmptyField,
                        "workload.tls client_cert_path and client_key_path must not be empty",
                    );
                }
            }
            (None, None) => {}
            _ => {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    "workload.tls must set both client_cert_path and client_key_path together",
                );
            }
        }
        if let Some(ref sn) = tls.server_name {
            if sn.trim().is_empty() {
                return err(
                    ValidationErrorKind::EmptyField,
                    "workload.tls.server_name must not be empty when set",
                );
            }
        }
    }

    // Bootstrap.
    if w.bootstrap.ready_timeout_ms == 0 {
        return err(
            ValidationErrorKind::InvalidTimingBounds,
            "bootstrap.ready_timeout_ms must be > 0",
        );
    }
    for (idx, ic) in w.bootstrap.init_commands.iter().enumerate() {
        validate_endpoint_selector(
            &ic.target,
            &node_roles,
            &format!("bootstrap.init_commands[{idx}]"),
        )?;
        if ic.argv.is_empty() || ic.argv[0].is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                format!("bootstrap.init_commands[{idx}].argv must not be empty"),
            );
        }
    }

    // Preload.
    if w.preload.enabled {
        if w.preload.target_node != "by_slot"
            && !node_roles.contains_key(w.preload.target_node.as_str())
        {
            return err(
                ValidationErrorKind::UnknownNode,
                format!(
                    "preload.target_node `{}` not found in workload.nodes",
                    w.preload.target_node
                ),
            );
        }
        if w.preload.key_count > 4096 {
            return err(
                ValidationErrorKind::InvalidPreloadConfig,
                format!("preload.key_count {} exceeds 4096", w.preload.key_count),
            );
        }
        if w.preload.key_count > 0 && !(16..=8192).contains(&w.preload.value_bytes) {
            return err(
                ValidationErrorKind::InvalidPreloadConfig,
                format!(
                    "preload.value_bytes {} must be in 16..=8192 when preload is active",
                    w.preload.value_bytes
                ),
            );
        }
        if let PreloadHashTagMode::UniformSlots { slot_buckets } = w.preload.hash_tag_mode {
            if slot_buckets == 0 || slot_buckets > 16384 {
                return err(
                    ValidationErrorKind::InvalidPreloadConfig,
                    format!(
                        "preload UniformSlots slot_buckets={slot_buckets} must be in 1..=16384"
                    ),
                );
            }
        }
    }

    // Redirect policy.
    match w.redirect_policy.mode {
        RedirectMode::None => {
            if w.redirect_policy.max_hops != 0 {
                return err(
                    ValidationErrorKind::InvalidRedirectPolicy,
                    "redirect_policy.max_hops must be 0 when mode == none",
                );
            }
        }
        RedirectMode::FollowMovedAsk => {
            if w.redirect_policy.max_hops == 0 {
                return err(
                    ValidationErrorKind::InvalidRedirectPolicy,
                    "redirect_policy.max_hops must be >= 1 when mode == follow_moved_ask",
                );
            }
        }
    }

    // Keyspaces.
    let mut keyspaces: BTreeMap<&str, &KeyspaceSpec> = BTreeMap::new();
    for ks in &w.keyspaces {
        if ks.id.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "keyspace.id must not be empty",
            );
        }
        if keyspaces.insert(ks.id.as_str(), ks).is_some() {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate keyspace id `{}`", ks.id),
            );
        }
        if ks.count == 0 {
            return err(
                ValidationErrorKind::InvalidKeyspaceConfig,
                format!("keyspace `{}` count must be >= 1", ks.id),
            );
        }
        if ks.hot_key_bias_pct > 80 {
            return err(
                ValidationErrorKind::InvalidKeyspaceConfig,
                format!(
                    "keyspace `{}` hot_key_bias_pct={} must be <= 80",
                    ks.id, ks.hot_key_bias_pct
                ),
            );
        }
        if let KeySlotSpec::HashTaggedSlots { slots } = &ks.slot_spec {
            if slots.is_empty() {
                return err(
                    ValidationErrorKind::InvalidKeyspaceConfig,
                    format!("keyspace `{}` hash_tagged_slots must not be empty", ks.id),
                );
            }
            for &s in slots {
                if s >= 16384 {
                    return err(
                        ValidationErrorKind::InvalidKeyspaceConfig,
                        format!("keyspace `{}` slot {s} must be < 16384", ks.id),
                    );
                }
            }
        }
    }

    // Value generators.
    for (gen_id, spec) in &w.value_generators {
        if gen_id.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "value_generators key must not be empty",
            );
        }
        match spec {
            ValueGenSpec::TaggedAscii {
                min_bytes,
                max_bytes,
            } => {
                if *min_bytes == 0 || min_bytes > max_bytes {
                    return err(
                        ValidationErrorKind::InvalidValueGeneratorConfig,
                        format!(
                            "value_generator `{gen_id}` tagged_ascii requires 1 <= min_bytes <= max_bytes"
                        ),
                    );
                }
            }
            ValueGenSpec::IntRange { min, max } => {
                if min > max {
                    return err(
                        ValidationErrorKind::InvalidValueGeneratorConfig,
                        format!("value_generator `{gen_id}` int_range requires min <= max"),
                    );
                }
            }
            ValueGenSpec::FixedDecimal {
                min_scaled,
                max_scaled,
                scale,
            } => {
                if min_scaled > max_scaled || *scale > 18 {
                    return err(
                        ValidationErrorKind::InvalidValueGeneratorConfig,
                        format!(
                            "value_generator `{gen_id}` fixed_decimal requires min_scaled <= max_scaled and scale <= 18"
                        ),
                    );
                }
            }
            ValueGenSpec::EnumSet { values } => {
                if values.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidValueGeneratorConfig,
                        format!("value_generator `{gen_id}` enum_set must not be empty"),
                    );
                }
            }
            ValueGenSpec::Binary {
                min_bytes,
                max_bytes,
            } => {
                if min_bytes > max_bytes || *max_bytes > 4 * 1024 * 1024 {
                    return err(
                        ValidationErrorKind::InvalidValueGeneratorConfig,
                        format!(
                            "value_generator `{gen_id}` binary requires 0 <= min_bytes <= max_bytes <= 4194304"
                        ),
                    );
                }
            }
            ValueGenSpec::LargeBulk {
                min_bytes,
                max_bytes,
            } => {
                if *min_bytes == 0 || min_bytes > max_bytes || *max_bytes > 4 * 1024 * 1024 {
                    return err(
                        ValidationErrorKind::InvalidValueGeneratorConfig,
                        format!(
                            "value_generator `{gen_id}` large_bulk requires 1 <= min_bytes <= max_bytes <= 4194304"
                        ),
                    );
                }
            }
        }
    }

    // Command templates.
    let mut templates: BTreeMap<&str, (&CommandTemplate, bool)> = BTreeMap::new();
    for tpl in &w.command_templates {
        if tpl.id.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "command_template.id must not be empty",
            );
        }
        if templates.contains_key(tpl.id.as_str()) {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate command_template id `{}`", tpl.id),
            );
        }

        let mut bound_keys: BTreeMap<String, String> = BTreeMap::new();
        let mut uses_other_db = false;

        match tpl.mode {
            TemplateMode::Single => {
                if tpl.argv.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!("single template `{}` must have non-empty argv", tpl.id),
                    );
                }
                if !tpl.watch_keys.is_empty() || !tpl.sub_commands.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "single template `{}` must not set watch_keys or sub_commands",
                            tpl.id
                        ),
                    );
                }
                for expr in &tpl.argv {
                    validate_arg_expr(
                        expr,
                        &tpl.id,
                        &keyspaces,
                        &w.value_generators,
                        &mut bound_keys,
                        &mut uses_other_db,
                    )?;
                }
            }
            TemplateMode::MultiExec => {
                if !tpl.argv.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "multi_exec template `{}` must not set top-level argv",
                            tpl.id
                        ),
                    );
                }
                if tpl.pipeline_eligible {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "multi_exec template `{}` cannot be pipeline_eligible",
                            tpl.id
                        ),
                    );
                }
                if tpl.sub_commands.is_empty() || tpl.sub_commands.len() > 8 {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "multi_exec template `{}` must have 1..=8 sub_commands",
                            tpl.id
                        ),
                    );
                }
                for expr in &tpl.watch_keys {
                    validate_arg_expr(
                        expr,
                        &tpl.id,
                        &keyspaces,
                        &w.value_generators,
                        &mut bound_keys,
                        &mut uses_other_db,
                    )?;
                }
                for sub in &tpl.sub_commands {
                    if sub.is_empty() {
                        return err(
                            ValidationErrorKind::InvalidTemplateConfig,
                            format!(
                                "multi_exec template `{}` contains empty sub_command",
                                tpl.id
                            ),
                        );
                    }
                    for expr in sub {
                        validate_arg_expr(
                            expr,
                            &tpl.id,
                            &keyspaces,
                            &w.value_generators,
                            &mut bound_keys,
                            &mut uses_other_db,
                        )?;
                    }
                }
            }
            TemplateMode::DumpRestore => {
                if !tpl.argv.is_empty() || !tpl.watch_keys.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "dump_restore template `{}` must not set top-level argv or watch_keys",
                            tpl.id
                        ),
                    );
                }
                if tpl.pipeline_eligible {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "dump_restore template `{}` cannot be pipeline_eligible",
                            tpl.id
                        ),
                    );
                }
                if tpl.sub_commands.len() != 2 {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "dump_restore template `{}` must have exactly 2 sub_commands (DUMP, RESTORE)",
                            tpl.id
                        ),
                    );
                }
                let dump_cmd = &tpl.sub_commands[0];
                let restore_cmd = &tpl.sub_commands[1];
                let is_dump = matches!(
                    dump_cmd.first(),
                    Some(ArgExpr::Lit { val }) if val.eq_ignore_ascii_case("DUMP")
                );
                if dump_cmd.len() != 2 || !is_dump {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "dump_restore template `{}` sub_commands[0] must be [\"DUMP\", <key>]",
                            tpl.id
                        ),
                    );
                }
                let is_restore = matches!(
                    restore_cmd.first(),
                    Some(ArgExpr::Lit { val }) if val.eq_ignore_ascii_case("RESTORE")
                );
                let has_placeholder = matches!(
                    restore_cmd.get(3),
                    Some(ArgExpr::Lit { val }) if val == crate::workload::DUMP_PAYLOAD_PLACEHOLDER
                );
                if restore_cmd.len() < 4 || !is_restore || !has_placeholder {
                    return err(
                        ValidationErrorKind::InvalidTemplateConfig,
                        format!(
                            "dump_restore template `{}` sub_commands[1] must be [\"RESTORE\", <key>, <ttl>, \"{}\", ...]",
                            tpl.id,
                            crate::workload::DUMP_PAYLOAD_PLACEHOLDER
                        ),
                    );
                }
                for sub in &tpl.sub_commands {
                    for expr in sub {
                        validate_arg_expr(
                            expr,
                            &tpl.id,
                            &keyspaces,
                            &w.value_generators,
                            &mut bound_keys,
                            &mut uses_other_db,
                        )?;
                    }
                }
            }
        }

        templates.insert(tpl.id.as_str(), (tpl, uses_other_db));
    }

    // Worker pools.
    if w.worker_pools.is_empty() && w.explicit_worker_ops.is_none() {
        return err(
            ValidationErrorKind::InvalidWorkerPoolConfig,
            "workload must define at least one worker_pool or explicit_worker_ops",
        );
    }
    let mut pool_ids: BTreeSet<&str> = BTreeSet::new();
    for pool in &w.worker_pools {
        if pool.pool_id.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "worker_pool.pool_id must not be empty",
            );
        }
        if !pool_ids.insert(pool.pool_id.as_str()) {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate worker_pool id `{}`", pool.pool_id),
            );
        }
        if pool.count == 0 {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` count must be >= 1", pool.pool_id),
            );
        }
        match &pool.target {
            WorkerTargetPolicy::FixedNode { node_id } => {
                if !node_roles.contains_key(node_id.as_str()) {
                    return err(
                        ValidationErrorKind::UnknownNode,
                        format!(
                            "worker_pool `{}` targets unknown node `{node_id}`",
                            pool.pool_id
                        ),
                    );
                }
            }
            WorkerTargetPolicy::Role { role } => {
                if !node_roles.values().any(|r| r == role) {
                    return err(
                        ValidationErrorKind::InvalidWorkerPoolConfig,
                        format!(
                            "worker_pool `{}` targets role `{role:?}` with no matching node",
                            pool.pool_id
                        ),
                    );
                }
            }
            WorkerTargetPolicy::ClusterSlotMap { seed_nodes } => {
                if seed_nodes.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidWorkerPoolConfig,
                        format!(
                            "worker_pool `{}` seed_nodes must not be empty",
                            pool.pool_id
                        ),
                    );
                }
                for sn in seed_nodes {
                    if !node_roles.contains_key(sn.as_str()) {
                        return err(
                            ValidationErrorKind::UnknownNode,
                            format!(
                                "worker_pool `{}` seed_node `{sn}` not in workload.nodes",
                                pool.pool_id
                            ),
                        );
                    }
                }
            }
        }
        if pool.tracking != ClientTrackingMode::Off && pool.protocol != RespProtocolVersion::Resp3 {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!(
                    "worker_pool `{}` client tracking requires protocol == resp3",
                    pool.pool_id
                ),
            );
        }
        if pool.dbs.is_empty() {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` dbs must not be empty", pool.pool_id),
            );
        }
        if pool.db_switch_prob_pct > 100 {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` db_switch_prob_pct > 100", pool.pool_id),
            );
        }
        if pool.pacing_us.min > pool.pacing_us.max {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` pacing_us.min > max", pool.pool_id),
            );
        }
        if pool.pipeline.prob_pct > 100
            || pool.pipeline.min_depth > pool.pipeline.max_depth
            || pool.pipeline.max_depth > 32
            || (pool.pipeline.prob_pct > 0 && pool.pipeline.min_depth < 2)
        {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` has invalid pipeline spec", pool.pool_id),
            );
        }
        if pool.abrupt_disconnect.prob_pct > 100
            || pool.abrupt_disconnect.delay_after_send_us.min
                > pool.abrupt_disconnect.delay_after_send_us.max
        {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!(
                    "worker_pool `{}` has invalid abrupt_disconnect spec",
                    pool.pool_id
                ),
            );
        }
        if pool.op_timeout_ms == Some(0) {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` op_timeout_ms must be > 0", pool.pool_id),
            );
        }
        if let Some(ref auth) = pool.auth {
            if auth.username.trim().is_empty() || auth.username.chars().any(char::is_whitespace) {
                return err(
                    ValidationErrorKind::EmptyField,
                    format!(
                        "worker_pool `{}` auth.username must be non-empty and contain no whitespace",
                        pool.pool_id
                    ),
                );
            }
        }
        if pool.use_tls {
            if w.tls.is_none() {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` sets use_tls=true without workload.tls",
                        pool.pool_id
                    ),
                );
            }
            let targets_have_tls = match &pool.target {
                WorkerTargetPolicy::FixedNode { node_id } => node_tls_ports
                    .get(node_id.as_str())
                    .copied()
                    .flatten()
                    .is_some(),
                WorkerTargetPolicy::Role { role } => node_roles
                    .iter()
                    .filter(|(_, r)| *r == role)
                    .all(|(nid, _)| node_tls_ports.get(nid).copied().flatten().is_some()),
                WorkerTargetPolicy::ClusterSlotMap { seed_nodes } => seed_nodes
                    .iter()
                    .all(|sn| node_tls_ports.get(sn.as_str()).copied().flatten().is_some()),
            };
            if !targets_have_tls {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` sets use_tls=true but target node(s) lack tls_port",
                        pool.pool_id
                    ),
                );
            }
        }
        if let Some(dm) = &pool.dynamic_multi {
            if dm.prob_pct > 100
                || dm.min_cmds < 1
                || dm.min_cmds > dm.max_cmds
                || dm.max_cmds > 16
                || dm.watch_prob_pct > 100
            {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` has invalid dynamic_multi spec",
                        pool.pool_id
                    ),
                );
            }
        }
        if let Some(de) = &pool.dynamic_eval {
            if de.prob_pct > 100
                || de.min_cmds < 1
                || de.min_cmds > de.max_cmds
                || de.max_cmds > 16
                || de.pcall_prob_pct > 100
                || de.ro_prob_pct > 100
            {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` has invalid dynamic_eval spec",
                        pool.pool_id
                    ),
                );
            }
        }
        if let Some(wf) = &pool.wire_framing {
            if wf.fragment_prob_pct > 100
                || wf.inline_prob_pct > 100
                || wf.min_chunk_bytes > wf.max_chunk_bytes
                || (wf.fragment_prob_pct > 0 && wf.min_chunk_bytes == 0)
                || wf.inter_chunk_delay_us.min > wf.inter_chunk_delay_us.max
            {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` has invalid wire_framing spec",
                        pool.pool_id
                    ),
                );
            }
        }
        if let Some(sr) = &pool.slow_reader {
            if sr.pause_prob_pct > 100
                || sr.pause_duration_us.min > sr.pause_duration_us.max
                || (sr.pause_prob_pct > 0 && sr.pause_duration_us.max == 0)
            {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` has invalid slow_reader spec",
                        pool.pool_id
                    ),
                );
            }
        }
        let mut prev_phase_end = 0u64;
        for (p_idx, ph) in pool.traffic_phases.iter().enumerate() {
            if ph.start_offset_ms >= ph.end_offset_ms
                || (p_idx > 0 && ph.start_offset_ms < prev_phase_end)
                || ph.pacing_us.min > ph.pacing_us.max
                || ph.pipeline.prob_pct > 100
                || ph.pipeline.min_depth > ph.pipeline.max_depth
                || ph.pipeline.max_depth > 32
                || (ph.pipeline.prob_pct > 0 && ph.pipeline.min_depth < 2)
            {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` has invalid traffic_phases[{p_idx}]",
                        pool.pool_id
                    ),
                );
            }
            prev_phase_end = ph.end_offset_ms;
        }
        if let Some(sw) = &pool.stateful_workflow {
            if sw.scan_prob_pct > 100
                || sw.stream_claim_prob_pct > 100
                || sw.scan_prob_pct.saturating_add(sw.stream_claim_prob_pct) > 100
            {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` has invalid stateful_workflow spec",
                        pool.pool_id
                    ),
                );
            }
        }
        if pool.weights.is_empty() {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("worker_pool `{}` weights must not be empty", pool.pool_id),
            );
        }
        for tw in &pool.weights {
            if tw.weight == 0 {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` template `{}` weight must be > 0",
                        pool.pool_id, tw.template_id
                    ),
                );
            }
            let Some((_, uses_other_db)) = templates.get(tw.template_id.as_str()) else {
                return err(
                    ValidationErrorKind::UnknownTemplate,
                    format!(
                        "worker_pool `{}` references unknown template `{}`",
                        pool.pool_id, tw.template_id
                    ),
                );
            };
            if *uses_other_db && pool.dbs.len() < 2 {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!(
                        "worker_pool `{}` uses template `{}` with OtherDb but has < 2 dbs",
                        pool.pool_id, tw.template_id
                    ),
                );
            }
        }
    }

    // Observer pools.
    let mut observer_ids: BTreeSet<&str> = BTreeSet::new();
    for obs in &w.observer_pools {
        let oid = obs.observer_id();
        if oid.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "observer_id must not be empty",
            );
        }
        if !observer_ids.insert(oid) {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate observer_id `{oid}`"),
            );
        }
        validate_endpoint_selector(obs.target(), &node_roles, &format!("observer `{oid}`"))?;
        match obs {
            ObserverPoolSpec::Monitor { .. } => {}
            ObserverPoolSpec::PubSub {
                patterns,
                channels,
                sharded_channels,
                ..
            } => {
                if patterns.is_empty() && channels.is_empty() && sharded_channels.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("pubsub observer `{oid}` has no patterns or channels"),
                    );
                }
            }
            ObserverPoolSpec::TrackingProbe {
                mode,
                arm_interval_ms,
                probe_keyspaces,
                prefixes,
                optin,
                ..
            } => {
                if *mode == ClientTrackingMode::Off {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("tracking_probe observer `{oid}` mode cannot be off"),
                    );
                }
                if *optin && *mode != ClientTrackingMode::Standard {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("tracking_probe observer `{oid}` optin requires standard mode"),
                    );
                }
                if !prefixes.is_empty() && *mode != ClientTrackingMode::Bcast {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("tracking_probe observer `{oid}` prefixes require bcast mode"),
                    );
                }
                if prefixes.iter().any(String::is_empty) {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("tracking_probe observer `{oid}` prefixes must be non-empty"),
                    );
                }
                if *mode == ClientTrackingMode::Standard
                    && (*arm_interval_ms == 0 || probe_keyspaces.is_empty())
                {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!(
                            "tracking_probe observer `{oid}` in standard mode requires arm_interval_ms > 0 and non-empty probe_keyspaces"
                        ),
                    );
                }
                for pk in probe_keyspaces {
                    if !keyspaces.contains_key(pk.as_str()) {
                        return err(
                            ValidationErrorKind::UnknownKeyspace,
                            format!(
                                "tracking_probe observer `{oid}` references unknown keyspace `{pk}`"
                            ),
                        );
                    }
                }
            }
            ObserverPoolSpec::ScanPttlReader {
                dbs,
                interval_ms,
                count_hint,
                ..
            } => {
                if dbs.is_empty() || *interval_ms == 0 || *count_hint == 0 {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("scan_pttl_reader observer `{oid}` has invalid parameters"),
                    );
                }
            }
            ObserverPoolSpec::InfoSampler {
                interval_ms,
                sections,
                ..
            } => {
                if *interval_ms == 0 || sections.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidObserverConfig,
                        format!("info_sampler observer `{oid}` requires interval_ms > 0 and non-empty sections"),
                    );
                }
            }
        }
    }

    // TLS fault attacker pools.
    for tp in &w.tls_fault_pools {
        if tp.pool_id.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "tls_fault_pool.pool_id must not be empty",
            );
        }
        if !pool_ids.insert(tp.pool_id.as_str()) {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate pool id `{}` in tls_fault_pools", tp.pool_id),
            );
        }
        if tp.count == 0 {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("tls_fault_pool `{}` count must be >= 1", tp.pool_id),
            );
        }
        validate_endpoint_selector(
            &tp.target,
            &node_roles,
            &format!("tls_fault_pool `{}`", tp.pool_id),
        )?;
        let targets_have_tls = match &tp.target {
            EndpointSelector::Node { node_id } => node_tls_ports
                .get(node_id.as_str())
                .copied()
                .flatten()
                .is_some(),
            EndpointSelector::Role { role } => node_roles
                .iter()
                .filter(|(_, r)| *r == role)
                .all(|(nid, _)| node_tls_ports.get(nid).copied().flatten().is_some()),
            EndpointSelector::AllNodes => node_tls_ports.values().all(Option::is_some),
        };
        if !targets_have_tls {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!(
                    "tls_fault_pool `{}` targets node(s) without tls_port",
                    tp.pool_id
                ),
            );
        }
        if tp.pacing_us.min > tp.pacing_us.max {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("tls_fault_pool `{}` pacing_us.min > max", tp.pool_id),
            );
        }
        if tp.modes.is_empty() {
            return err(
                ValidationErrorKind::InvalidWorkerPoolConfig,
                format!("tls_fault_pool `{}` modes must not be empty", tp.pool_id),
            );
        }
        if let Some(stall) = tp.stall_ms {
            if stall.min > stall.max {
                return err(
                    ValidationErrorKind::InvalidWorkerPoolConfig,
                    format!("tls_fault_pool `{}` stall_ms.min > max", tp.pool_id),
                );
            }
        }
    }

    // Explicit worker scripts (minimiser mode).
    if let Some(scripts) = &w.explicit_worker_ops {
        if scripts.is_empty() {
            return err(
                ValidationErrorKind::InvalidExplicitScript,
                "explicit_worker_ops must not be Some([])",
            );
        }
        let mut worker_ids: BTreeSet<u32> = BTreeSet::new();
        for sc in scripts {
            if !worker_ids.insert(sc.worker_id) {
                return err(
                    ValidationErrorKind::DuplicateId,
                    format!("duplicate explicit worker_id {}", sc.worker_id),
                );
            }
            if !node_roles.contains_key(sc.target_node.as_str()) {
                return err(
                    ValidationErrorKind::UnknownNode,
                    format!(
                        "explicit worker {} targets unknown node `{}`",
                        sc.worker_id, sc.target_node
                    ),
                );
            }
            if sc.tracking != ClientTrackingMode::Off && sc.protocol != RespProtocolVersion::Resp3 {
                return err(
                    ValidationErrorKind::InvalidExplicitScript,
                    format!("explicit worker {} tracking requires resp3", sc.worker_id),
                );
            }
            for step in &sc.steps {
                match step {
                    ExplicitOpStep::WaitUntilUs { .. } | ExplicitOpStep::SelectDb { .. } => {}
                    ExplicitOpStep::Single { argv, .. } => {
                        if argv.is_empty() || argv[0].is_empty() {
                            return err(
                                ValidationErrorKind::InvalidExplicitScript,
                                format!("explicit worker {} has empty Single argv", sc.worker_id),
                            );
                        }
                    }
                    ExplicitOpStep::Pipeline {
                        commands,
                        mutates_hints,
                        ..
                    } => {
                        if commands.is_empty()
                            || commands.len() != mutates_hints.len()
                            || commands.iter().any(|c| c.is_empty() || c[0].is_empty())
                        {
                            return err(
                                ValidationErrorKind::InvalidExplicitScript,
                                format!(
                                    "explicit worker {} has invalid Pipeline step",
                                    sc.worker_id
                                ),
                            );
                        }
                    }
                    ExplicitOpStep::MultiExec { sub_commands, .. } => {
                        if sub_commands.is_empty()
                            || sub_commands.iter().any(|c| c.is_empty() || c[0].is_empty())
                        {
                            return err(
                                ValidationErrorKind::InvalidExplicitScript,
                                format!(
                                    "explicit worker {} has invalid MultiExec step",
                                    sc.worker_id
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_endpoint_selector(
    sel: &EndpointSelector,
    node_roles: &BTreeMap<&str, NodeRoleHint>,
    ctx: &str,
) -> Result<(), SchemaValidationError> {
    match sel {
        EndpointSelector::Node { node_id } => {
            if !node_roles.contains_key(node_id.as_str()) {
                return err(
                    ValidationErrorKind::UnknownNode,
                    format!("{ctx} references unknown node `{node_id}`"),
                );
            }
        }
        EndpointSelector::Role { role } => {
            if !node_roles.values().any(|r| r == role) {
                return err(
                    ValidationErrorKind::UnknownNode,
                    format!("{ctx} targets role `{role:?}` with no matching node"),
                );
            }
        }
        EndpointSelector::AllNodes => {}
    }
    Ok(())
}

fn validate_arg_expr(
    expr: &ArgExpr,
    tpl_id: &str,
    keyspaces: &BTreeMap<&str, &KeyspaceSpec>,
    value_gens: &BTreeMap<String, ValueGenSpec>,
    bound_keys: &mut BTreeMap<String, String>,
    uses_other_db: &mut bool,
) -> Result<(), SchemaValidationError> {
    match expr {
        ArgExpr::Lit { .. } => {}
        ArgExpr::Key {
            keyspace,
            bind,
            same_slot_as,
            distinct_from,
        } => {
            let Some(ks) = keyspaces.get(keyspace.as_str()) else {
                return err(
                    ValidationErrorKind::UnknownKeyspace,
                    format!("template `{tpl_id}` references unknown keyspace `{keyspace}`"),
                );
            };
            if let Some(ref slot_ref) = same_slot_as {
                if !bound_keys.contains_key(slot_ref) {
                    return err(
                        ValidationErrorKind::InvalidKeyBinding,
                        format!(
                            "template `{tpl_id}` same_slot_as `{slot_ref}` references unbound key"
                        ),
                    );
                }
            }
            if let Some(ref dist_ref) = distinct_from {
                let Some(ref_ks) = bound_keys.get(dist_ref) else {
                    return err(
                        ValidationErrorKind::InvalidKeyBinding,
                        format!(
                            "template `{tpl_id}` distinct_from `{dist_ref}` references unbound key"
                        ),
                    );
                };
                if ref_ks == keyspace && ks.count < 2 {
                    return err(
                        ValidationErrorKind::InvalidKeyBinding,
                        format!(
                            "template `{tpl_id}` distinct_from `{dist_ref}` on keyspace `{keyspace}` requires count >= 2"
                        ),
                    );
                }
            }
            if let Some(ref b) = bind {
                if b.trim().is_empty() {
                    return err(
                        ValidationErrorKind::InvalidKeyBinding,
                        format!("template `{tpl_id}` has empty key bind name"),
                    );
                }
                bound_keys.insert(b.clone(), keyspace.clone());
            }
        }
        ArgExpr::KeyList {
            keyspace,
            min_count,
            max_count,
            ..
        } => {
            if !keyspaces.contains_key(keyspace.as_str()) {
                return err(
                    ValidationErrorKind::UnknownKeyspace,
                    format!("template `{tpl_id}` KeyList references unknown keyspace `{keyspace}`"),
                );
            }
            if *min_count == 0 || min_count > max_count {
                return err(
                    ValidationErrorKind::InvalidTemplateConfig,
                    format!("template `{tpl_id}` KeyList requires 1 <= min_count <= max_count"),
                );
            }
        }
        ArgExpr::Val { gen } => {
            if !value_gens.contains_key(gen) {
                return err(
                    ValidationErrorKind::UnknownValueGenerator,
                    format!("template `{tpl_id}` references unknown value_generator `{gen}`"),
                );
            }
        }
        ArgExpr::PairList {
            first,
            second,
            min_pairs,
            max_pairs,
        } => {
            if *min_pairs == 0 || min_pairs > max_pairs {
                return err(
                    ValidationErrorKind::InvalidTemplateConfig,
                    format!("template `{tpl_id}` PairList requires 1 <= min_pairs <= max_pairs"),
                );
            }
            validate_arg_expr(
                first,
                tpl_id,
                keyspaces,
                value_gens,
                bound_keys,
                uses_other_db,
            )?;
            validate_arg_expr(
                second,
                tpl_id,
                keyspaces,
                value_gens,
                bound_keys,
                uses_other_db,
            )?;
        }
        ArgExpr::Int { min, max } => {
            if min > max {
                return err(
                    ValidationErrorKind::InvalidTemplateConfig,
                    format!("template `{tpl_id}` Int requires min <= max"),
                );
            }
        }
        ArgExpr::Field { count, .. } => {
            if *count == 0 {
                return err(
                    ValidationErrorKind::InvalidTemplateConfig,
                    format!("template `{tpl_id}` Field requires count >= 1"),
                );
            }
        }
        ArgExpr::Seq { prefix } => {
            if prefix.trim().is_empty() {
                return err(
                    ValidationErrorKind::InvalidTemplateConfig,
                    format!("template `{tpl_id}` Seq requires non-empty prefix"),
                );
            }
        }
        ArgExpr::RecentStreamId { bind, fallback } => {
            if !bound_keys.contains_key(bind) {
                return err(
                    ValidationErrorKind::InvalidKeyBinding,
                    format!(
                        "template `{tpl_id}` RecentStreamId bind `{bind}` references unbound key"
                    ),
                );
            }
            if fallback.trim().is_empty() {
                return err(
                    ValidationErrorKind::InvalidTemplateConfig,
                    format!("template `{tpl_id}` RecentStreamId requires non-empty fallback"),
                );
            }
        }
        ArgExpr::OtherDb => {
            *uses_other_db = true;
        }
    }
    Ok(())
}

/// Validates a `FaultSchedule` (`fault_schedule.json`) against all `v1` topology, DAG,
/// capability, clock, negative-control, and quiesce envelope rules.
pub fn validate_schedule(s: &FaultSchedule) -> Result<(), SchemaValidationError> {
    if s.schema_version != SCHEMA_VERSION_V1 {
        return err(
            ValidationErrorKind::UnsupportedSchemaVersion,
            format!(
                "unsupported fault_schedule schema_version {}, expected {}",
                s.schema_version, SCHEMA_VERSION_V1
            ),
        );
    }
    if s.scenario.trim().is_empty() {
        return err(
            ValidationErrorKind::EmptyField,
            "fault_schedule.scenario must not be empty",
        );
    }

    // Topology validation.
    let topo = &s.topology;
    if topo.client_ip.trim().is_empty() || topo.simdisk.ip.trim().is_empty() {
        return err(
            ValidationErrorKind::InvalidTopology,
            "topology client_ip and simdisk.ip must not be empty",
        );
    }
    if topo.simdisk.data_port == 0
        || topo.simdisk.ctrl_port == 0
        || topo.simdisk.data_port == topo.simdisk.ctrl_port
    {
        return err(
            ValidationErrorKind::InvalidTopology,
            "topology.simdisk requires distinct non-zero data_port and ctrl_port",
        );
    }
    if topo.nodes.is_empty() {
        return err(
            ValidationErrorKind::InvalidTopology,
            "topology.nodes must not be empty",
        );
    }

    let mut nodes_by_id: BTreeMap<&str, &ServerNodeSpec> = BTreeMap::new();
    let mut endpoints: BTreeSet<(&str, u16)> = BTreeSet::new();
    for n in &topo.nodes {
        if n.node_id.trim().is_empty() || n.ip.trim().is_empty() {
            return err(
                ValidationErrorKind::EmptyField,
                "topology node_id and ip must not be empty",
            );
        }
        if n.port == 0 || n.bandwidth_mbps == 0 {
            return err(
                ValidationErrorKind::InvalidTopology,
                format!(
                    "topology node `{}` requires port > 0 and bandwidth_mbps > 0",
                    n.node_id
                ),
            );
        }
        if nodes_by_id.insert(n.node_id.as_str(), n).is_some() {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate topology node_id `{}`", n.node_id),
            );
        }
        if !endpoints.insert((n.ip.as_str(), n.port)) {
            return err(
                ValidationErrorKind::DuplicateId,
                format!("duplicate topology endpoint `{}:{}`", n.ip, n.port),
            );
        }
        if let Some(slots) = &n.initial_slots {
            for &[lo, hi] in slots {
                if lo > hi || hi >= 16384 {
                    return err(
                        ValidationErrorKind::InvalidTopology,
                        format!(
                            "topology node `{}` invalid slot range [{lo}, {hi}]",
                            n.node_id
                        ),
                    );
                }
            }
        }
        for cfg_key in n.valkey_config.keys() {
            if cfg_key.trim().is_empty() {
                return err(
                    ValidationErrorKind::EmptyField,
                    format!("topology node `{}` has empty valkey_config key", n.node_id),
                );
            }
        }
    }

    match topo.mode {
        TopologyMode::Standalone => {
            if topo.nodes.len() != 1
                || topo.nodes[0].initial_role != InitialRole::Primary
                || topo.nodes[0].initial_primary_node.is_some()
                || topo.nodes[0].cluster_bus_port.is_some()
            {
                return err(
                    ValidationErrorKind::InvalidTopology,
                    "standalone topology requires exactly 1 primary node without cluster_bus_port",
                );
            }
        }
        TopologyMode::Replication => {
            if topo.nodes.len() < 2 {
                return err(
                    ValidationErrorKind::InvalidTopology,
                    "replication topology requires at least 2 nodes",
                );
            }
            if !topo
                .nodes
                .iter()
                .any(|n| n.initial_role == InitialRole::Primary)
            {
                return err(
                    ValidationErrorKind::InvalidTopology,
                    "replication topology requires at least 1 primary",
                );
            }
            for n in &topo.nodes {
                if n.cluster_bus_port.is_some() {
                    return err(
                        ValidationErrorKind::InvalidTopology,
                        format!(
                            "replication node `{}` must not set cluster_bus_port",
                            n.node_id
                        ),
                    );
                }
                validate_replica_parent(n, &nodes_by_id)?;
            }
        }
        TopologyMode::Cluster => {
            for n in &topo.nodes {
                let Some(bp) = n.cluster_bus_port else {
                    return err(
                        ValidationErrorKind::InvalidTopology,
                        format!("cluster node `{}` must set cluster_bus_port", n.node_id),
                    );
                };
                if bp == 0 || bp == n.port || !endpoints.insert((n.ip.as_str(), bp)) {
                    return err(
                        ValidationErrorKind::InvalidTopology,
                        format!(
                            "cluster node `{}` has invalid or duplicate cluster_bus_port {bp}",
                            n.node_id
                        ),
                    );
                }
                validate_replica_parent(n, &nodes_by_id)?;
            }
        }
    }

    // Quiesce envelope bounds.
    let q = &s.quiesce;
    if q.fault_start_ms >= q.fault_stop_ms || q.fault_stop_ms > q.stop_time_ms {
        return err(
            ValidationErrorKind::QuiesceEnvelopeViolation,
            format!(
                "quiesce requires fault_start_ms ({}) < fault_stop_ms ({}) <= stop_time_ms ({})",
                q.fault_start_ms, q.fault_stop_ms, q.stop_time_ms
            ),
        );
    }

    let (settle_deadline_ms, non_settle_deadline_ms) = if !q.no_quiesce {
        if q.fault_start_ms < 2500 {
            return err(
                ValidationErrorKind::QuiesceEnvelopeViolation,
                format!(
                    "quiesce.fault_start_ms ({}) must be >= 2500",
                    q.fault_start_ms
                ),
            );
        }
        let min_tail = q
            .liveness_bound_ms
            .saturating_add(q.liveness_sustain_ms)
            .saturating_add(800);
        if q.stop_time_ms.saturating_sub(q.fault_stop_ms) < min_tail {
            return err(
                ValidationErrorKind::QuiesceEnvelopeViolation,
                format!(
                    "stop_time_ms ({}) - fault_stop_ms ({}) must be >= liveness_bound_ms + liveness_sustain_ms + 800 ({min_tail})",
                    q.stop_time_ms, q.fault_stop_ms
                ),
            );
        }
        let fault_span = q.fault_stop_ms - q.fault_start_ms;
        if q.settle_ms >= fault_span || q.quiesce_lead_ms.saturating_add(100) >= fault_span {
            return err(
                ValidationErrorKind::QuiesceEnvelopeViolation,
                "settle_ms and quiesce_lead_ms + 100 must fit within fault_stop_ms - fault_start_ms",
            );
        }
        (
            q.fault_stop_ms - q.settle_ms,
            q.fault_stop_ms - q.quiesce_lead_ms - 100,
        )
    } else {
        (u64::MAX, u64::MAX)
    };

    // Fault atoms DAG, capability, and timing checks.
    let mut atoms_by_id: BTreeMap<u32, &FaultAtom> = BTreeMap::new();
    let mut prev_id = 0u32;

    for atom in &s.atoms {
        if atom.id == 0 || atom.id <= prev_id {
            return err(
                ValidationErrorKind::AtomOrderViolation,
                format!(
                    "fault atom ids must be strictly increasing >= 1 (saw {} after {prev_id})",
                    atom.id
                ),
            );
        }
        prev_id = atom.id;

        if atom.window.after_ms > atom.window.until_ms || atom.window.delay_ms > 3000 {
            return err(
                ValidationErrorKind::InvalidFaultAction,
                format!(
                    "atom {} has invalid window [{}, {}] delay_ms={}",
                    atom.id, atom.window.after_ms, atom.window.until_ms, atom.window.delay_ms
                ),
            );
        }

        // Validate trigger.
        let trigger_has_node = match &atom.trigger {
            AtomTrigger::Time { at_ms } => {
                if *at_ms < atom.window.after_ms || *at_ms > atom.window.until_ms {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} time trigger at_ms={at_ms} falls outside window [{}, {}]",
                            atom.id, atom.window.after_ms, atom.window.until_ms
                        ),
                    );
                }
                false
            }
            AtomTrigger::DiskEvent {
                node,
                ops,
                path_glob,
                ..
            } => {
                if ops.is_empty() || path_glob.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} DiskEvent trigger requires non-empty ops and path_glob",
                            atom.id
                        ),
                    );
                }
                validate_node_ref(node, atom.id, false, &nodes_by_id, &atoms_by_id, true)?;
                true
            }
            AtomTrigger::InfoEdge { node, field, .. } => {
                if field.trim().is_empty() {
                    return err(
                        ValidationErrorKind::EmptyField,
                        format!("atom {} InfoEdge field must not be empty", atom.id),
                    );
                }
                validate_node_ref(node, atom.id, false, &nodes_by_id, &atoms_by_id, false)?;
                true
            }
            AtomTrigger::NodeLifecycle { node, .. } => {
                validate_node_ref(node, atom.id, false, &nodes_by_id, &atoms_by_id, false)?;
                true
            }
            AtomTrigger::AtomChain { ref_id, on } => {
                if *ref_id >= atom.id {
                    return err(
                        ValidationErrorKind::DagReferenceViolation,
                        format!(
                            "atom {} AtomChain ref_id={ref_id} must be < atom.id",
                            atom.id
                        ),
                    );
                }
                let Some(parent) = atoms_by_id.get(ref_id) else {
                    return err(
                        ValidationErrorKind::DagReferenceViolation,
                        format!(
                            "atom {} AtomChain references non-existent atom {ref_id}",
                            atom.id
                        ),
                    );
                };
                if *on == ChainPoint::End && !parent.action.has_bounded_lifecycle() {
                    return err(
                        ValidationErrorKind::UnboundedChainEnd,
                        format!(
                            "atom {} chains on End of atom {ref_id}, whose action has no bounded lifecycle",
                            atom.id
                        ),
                    );
                }
                false
            }
        };

        // Validate action.
        match &atom.action {
            FaultAction::Crash {
                target,
                crash_policy,
                restart_after_ms,
            } => {
                let needs_simdisk = !matches!(crash_policy, CrashPolicy::Drop);
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    needs_simdisk,
                )?;
                if let CrashPolicy::SabotageDropDurableBytes { max_bytes } = crash_policy {
                    if s.expected_violations.is_empty() {
                        return err(
                            ValidationErrorKind::SabotageRequiresExpectedViolations,
                            format!(
                                "atom {} uses SabotageDropDurableBytes without non-empty expected_violations",
                                atom.id
                            ),
                        );
                    }
                    if *max_bytes == 0 {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!(
                                "atom {} SabotageDropDurableBytes max_bytes must be > 0",
                                atom.id
                            ),
                        );
                    }
                }
                if let Some(ms) = restart_after_ms {
                    if *ms == 0 || (!q.no_quiesce && *ms > 3000) {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!(
                                "atom {} Crash restart_after_ms={ms} must be in 1..=3000",
                                atom.id
                            ),
                        );
                    }
                }
            }
            FaultAction::Restart { target } => {
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    false,
                )?;
            }
            FaultAction::DiskStall {
                target,
                ops,
                path_glob,
                release_ms,
                permanent,
                ..
            } => {
                if ops.is_empty() || path_glob.is_empty() {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} DiskStall requires non-empty ops and path_glob",
                            atom.id
                        ),
                    );
                }
                if !*permanent && *release_ms == 0 {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} non-permanent DiskStall requires release_ms > 0",
                            atom.id
                        ),
                    );
                }
                if *permanent && !q.no_quiesce {
                    return err(
                        ValidationErrorKind::QuiesceEnvelopeViolation,
                        format!(
                            "atom {} permanent DiskStall requires quiesce.no_quiesce == true",
                            atom.id
                        ),
                    );
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    true,
                )?;
            }
            FaultAction::DiskDelay {
                target,
                ops,
                path_glob,
                min_us,
                max_us,
                duration_ms,
            } => {
                if ops.is_empty() || path_glob.is_empty() || min_us > max_us || *duration_ms == 0 {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} DiskDelay has invalid bounds or empty ops/glob",
                            atom.id
                        ),
                    );
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    true,
                )?;
            }
            FaultAction::DiskErrno {
                target,
                ops,
                path_glob,
                count,
                short_write_bytes,
                ..
            } => {
                if ops.is_empty() || path_glob.is_empty() || !(1..=8).contains(count) {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} DiskErrno requires non-empty ops/glob and count in 1..=8",
                            atom.id
                        ),
                    );
                }
                if let Some(sw) = short_write_bytes {
                    if *sw == 0 || ops.as_slice() != [DiskOpKind::Write] {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!(
                                "atom {} DiskErrno short_write_bytes is valid only with sw > 0 and ops == [Write]",
                                atom.id
                            ),
                        );
                    }
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    true,
                )?;
            }
            FaultAction::ProcessPause {
                target,
                duration_ms,
                ..
            } => {
                if *duration_ms == 0 {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!("atom {} ProcessPause requires duration_ms > 0", atom.id),
                    );
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    false,
                )?;
            }
            FaultAction::ClockJump {
                target,
                clock,
                delta_us,
            } => {
                if *delta_us == 0 {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!("atom {} ClockJump delta_us must be non-zero", atom.id),
                    );
                }
                if matches!(clock, ClockTarget::Monotonic | ClockTarget::Both) && *delta_us < 0 {
                    return err(
                        ValidationErrorKind::NegativeMonotonicClockJump,
                        format!(
                            "atom {} ClockJump on {clock:?} rejects negative delta_us={delta_us}",
                            atom.id
                        ),
                    );
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    false,
                )?;
            }
            FaultAction::ClockSkew {
                target,
                clock,
                ppm,
                duration_ms,
            } => {
                if *clock == ClockTarget::Monotonic || *ppm < -500_000 || *duration_ms == 0 {
                    return err(
                        ValidationErrorKind::InvalidClockSkew,
                        format!(
                            "atom {} ClockSkew requires clock in {{Realtime, Both}}, ppm >= -500_000, duration_ms > 0",
                            atom.id
                        ),
                    );
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    false,
                )?;
            }
            FaultAction::NetworkPartition { links, duration_ms } => {
                if links.is_empty() || *duration_ms == 0 {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} NetworkPartition requires non-empty links and duration_ms > 0",
                            atom.id
                        ),
                    );
                }
                for link in links {
                    if link.src == link.dst {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!("atom {} NetworkPartition link has src == dst", atom.id),
                        );
                    }
                    validate_partition_endpoint(&link.src, atom.id, &nodes_by_id)?;
                    validate_partition_endpoint(&link.dst, atom.id, &nodes_by_id)?;
                    match link.port_filter {
                        PortFilter::ClusterBusPort => {
                            if topo.mode != TopologyMode::Cluster {
                                return err(
                                    ValidationErrorKind::ClusterModeRequired,
                                    format!(
                                        "atom {} ClusterBusPort filter requires topology.mode == cluster",
                                        atom.id
                                    ),
                                );
                            }
                        }
                        PortFilter::ExactPort { port } => {
                            if port == 0 {
                                return err(
                                    ValidationErrorKind::InvalidFaultAction,
                                    format!("atom {} ExactPort must be > 0", atom.id),
                                );
                            }
                        }
                        PortFilter::All | PortFilter::DataPort => {}
                    }
                }
            }
            FaultAction::ValkeyAdmin {
                target,
                pipeline,
                undo_after_ms,
                quiesce_undo,
                ..
            } => {
                if pipeline.is_empty() || pipeline.iter().any(|c| c.is_empty() || c[0].is_empty()) {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} ValkeyAdmin requires non-empty pipeline commands",
                            atom.id
                        ),
                    );
                }
                if undo_after_ms == &Some(0) {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!("atom {} ValkeyAdmin undo_after_ms must be > 0", atom.id),
                    );
                }
                if let Some(qu) = quiesce_undo {
                    if qu.is_empty() || qu.iter().any(|c| c.is_empty() || c[0].is_empty()) {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!(
                                "atom {} ValkeyAdmin quiesce_undo commands must not be empty",
                                atom.id
                            ),
                        );
                    }
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    false,
                )?;
            }
            FaultAction::ClientDirective { directive } => match directive {
                ClientDirectiveSpec::LoadBurst { duration_ms, .. } => {
                    if *duration_ms == 0 {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!("atom {} LoadBurst duration_ms must be > 0", atom.id),
                        );
                    }
                }
                ClientDirectiveSpec::ForcePipeline { depth, count, .. } => {
                    if !(2..=32).contains(depth) || *count == 0 {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!(
                                "atom {} ForcePipeline requires depth in 2..=32 and count >= 1",
                                atom.id
                            ),
                        );
                    }
                }
                ClientDirectiveSpec::AbruptDisconnect { count, .. } => {
                    if *count == 0 {
                        return err(
                            ValidationErrorKind::InvalidFaultAction,
                            format!("atom {} AbruptDisconnect requires count >= 1", atom.id),
                        );
                    }
                }
            },
            FaultAction::SocketIoFault {
                target,
                mode,
                every_n,
                short_bytes,
                duration_ms,
            } => {
                if *every_n == 0 || *duration_ms == 0 {
                    return err(
                        ValidationErrorKind::InvalidFaultAction,
                        format!(
                            "atom {} SocketIoFault requires every_n >= 1 and duration_ms > 0",
                            atom.id
                        ),
                    );
                }
                match mode {
                    SocketIoFaultMode::ShortWrite => {
                        if !matches!(short_bytes, Some(b) if *b >= 1) {
                            return err(
                                ValidationErrorKind::InvalidFaultAction,
                                format!(
                                    "atom {} SocketIoFault short_write requires short_bytes >= 1",
                                    atom.id
                                ),
                            );
                        }
                    }
                    SocketIoFaultMode::Eagain
                    | SocketIoFaultMode::Econnreset
                    | SocketIoFaultMode::Epipe => {
                        if short_bytes.is_some() {
                            return err(
                                ValidationErrorKind::InvalidFaultAction,
                                format!(
                                    "atom {} SocketIoFault {:?} must not set short_bytes",
                                    atom.id, mode
                                ),
                            );
                        }
                    }
                }
                validate_node_ref(
                    target,
                    atom.id,
                    trigger_has_node,
                    &nodes_by_id,
                    &atoms_by_id,
                    false,
                )?;
            }
        }

        // Quiesce per-atom timing bounds.
        if !q.no_quiesce {
            if atom.window.after_ms < q.fault_start_ms {
                return err(
                    ValidationErrorKind::QuiesceEnvelopeViolation,
                    format!(
                        "atom {} window.after_ms ({}) < quiesce.fault_start_ms ({})",
                        atom.id, atom.window.after_ms, q.fault_start_ms
                    ),
                );
            }
            let latest_fire = atom.window.until_ms.saturating_add(atom.window.delay_ms);
            let limit = if atom.action.is_settle_sensitive() {
                settle_deadline_ms
            } else {
                non_settle_deadline_ms
            };
            if latest_fire > limit {
                return err(
                    ValidationErrorKind::QuiesceEnvelopeViolation,
                    format!(
                        "atom {} window.until_ms + delay_ms ({latest_fire}) exceeds quiesce cutoff ({limit})",
                        atom.id
                    ),
                );
            }
        }

        atoms_by_id.insert(atom.id, atom);
    }

    // Verify every Crash without restart_after_ms has a guaranteed subsequent Restart when !no_quiesce.
    if !q.no_quiesce {
        for (idx, atom) in s.atoms.iter().enumerate() {
            if let FaultAction::Crash {
                target: crash_target,
                restart_after_ms: None,
                ..
            } = &atom.action
            {
                let has_paired_restart = s.atoms[idx + 1..].iter().any(|later| {
                    let FaultAction::Restart { target: r_target } = &later.action else {
                        return false;
                    };
                    let same_target = r_target == crash_target
                        || matches!(r_target, FaultNodeRef::SameAsAtom { ref_id } if *ref_id == atom.id);
                    let unconditional_trigger = match &later.trigger {
                        AtomTrigger::Time { .. } => true,
                        AtomTrigger::AtomChain {
                            ref_id,
                            on: ChainPoint::Fire,
                        } => *ref_id == atom.id,
                        _ => false,
                    };
                    same_target
                        && unconditional_trigger
                        && later.window.until_ms.saturating_add(later.window.delay_ms)
                            <= settle_deadline_ms
                });
                if !has_paired_restart {
                    return err(
                        ValidationErrorKind::UnrestartedCrash,
                        format!(
                            "atom {} Crash with restart_after_ms=None lacks an unconditional paired Restart before settle cutoff",
                            atom.id
                        ),
                    );
                }
            }
        }
    }

    Ok(())
}

fn validate_replica_parent(
    n: &ServerNodeSpec,
    nodes_by_id: &BTreeMap<&str, &ServerNodeSpec>,
) -> Result<(), SchemaValidationError> {
    match n.initial_role {
        InitialRole::Primary => {
            if n.initial_primary_node.is_some() {
                return err(
                    ValidationErrorKind::InvalidTopology,
                    format!(
                        "primary node `{}` must not set initial_primary_node",
                        n.node_id
                    ),
                );
            }
        }
        InitialRole::Replica => {
            let Some(ref p) = n.initial_primary_node else {
                return err(
                    ValidationErrorKind::InvalidTopology,
                    format!("replica node `{}` must set initial_primary_node", n.node_id),
                );
            };
            let Some(parent) = nodes_by_id.get(p.as_str()) else {
                return err(
                    ValidationErrorKind::UnknownNode,
                    format!(
                        "replica node `{}` references unknown initial_primary_node `{p}`",
                        n.node_id
                    ),
                );
            };
            if p == &n.node_id || parent.initial_role != InitialRole::Primary {
                return err(
                    ValidationErrorKind::InvalidTopology,
                    format!(
                        "replica node `{}` initial_primary_node `{p}` must be a primary node",
                        n.node_id
                    ),
                );
            }
        }
    }
    Ok(())
}

fn validate_node_ref(
    nref: &FaultNodeRef,
    atom_id: u32,
    trigger_has_node: bool,
    nodes_by_id: &BTreeMap<&str, &ServerNodeSpec>,
    atoms_by_id: &BTreeMap<u32, &FaultAtom>,
    require_simdisk: bool,
) -> Result<(), SchemaValidationError> {
    match nref {
        FaultNodeRef::Node { node_id } => {
            let Some(node) = nodes_by_id.get(node_id.as_str()) else {
                return err(
                    ValidationErrorKind::UnknownNode,
                    format!("atom {atom_id} references unknown node `{node_id}`"),
                );
            };
            if require_simdisk && !node.simdisk_enabled {
                return err(
                    ValidationErrorKind::SimDiskRequired,
                    format!("atom {atom_id} requires simdisk_enabled on node `{node_id}`"),
                );
            }
        }
        FaultNodeRef::CurrentRole { .. } | FaultNodeRef::AnyServer => {
            if require_simdisk && nodes_by_id.values().any(|n| !n.simdisk_enabled) {
                return err(
                    ValidationErrorKind::SimDiskRequired,
                    format!(
                        "atom {atom_id} uses dynamic node selector with disk fault while a node has simdisk_enabled == false"
                    ),
                );
            }
        }
        FaultNodeRef::SameAsTrigger => {
            if !trigger_has_node {
                return err(
                    ValidationErrorKind::DagReferenceViolation,
                    format!("atom {atom_id} uses SameAsTrigger without a node-scoped trigger"),
                );
            }
            if require_simdisk && nodes_by_id.values().any(|n| !n.simdisk_enabled) {
                // Allowed if trigger itself already enforced simdisk (e.g., DiskEvent),
                // otherwise dynamic node triggers require simdisk across candidate nodes.
                let parent_guaranteed_simdisk = atoms_by_id
                    .get(&atom_id)
                    .is_some_and(|a| matches!(a.trigger, AtomTrigger::DiskEvent { .. }));
                if !parent_guaranteed_simdisk {
                    // Check conservatively if any non-simdisk node exists; callers using
                    // InfoEdge/NodeLifecycle with mixed simdisk nodes should bind explicit Node.
                    return err(
                        ValidationErrorKind::SimDiskRequired,
                        format!(
                            "atom {atom_id} SameAsTrigger disk action cannot guarantee simdisk_enabled"
                        ),
                    );
                }
            }
        }
        FaultNodeRef::SameAsAtom { ref_id } => {
            if *ref_id >= atom_id {
                return err(
                    ValidationErrorKind::DagReferenceViolation,
                    format!("atom {atom_id} SameAsAtom ref_id={ref_id} must be < atom.id"),
                );
            }
            let Some(parent) = atoms_by_id.get(ref_id) else {
                return err(
                    ValidationErrorKind::DagReferenceViolation,
                    format!("atom {atom_id} SameAsAtom references missing atom {ref_id}"),
                );
            };
            let Some(parent_target) = parent.action.target_node_ref() else {
                return err(
                    ValidationErrorKind::DagReferenceViolation,
                    format!(
                        "atom {atom_id} SameAsAtom references atom {ref_id} without a node target"
                    ),
                );
            };
            if require_simdisk {
                match parent_target {
                    FaultNodeRef::Node { node_id } => {
                        if let Some(n) = nodes_by_id.get(node_id.as_str()) {
                            if !n.simdisk_enabled {
                                return err(
                                    ValidationErrorKind::SimDiskRequired,
                                    format!(
                                        "atom {atom_id} SameAsAtom({ref_id}) targets node `{node_id}` with simdisk_enabled == false"
                                    ),
                                );
                            }
                        }
                    }
                    _ if nodes_by_id.values().any(|n| !n.simdisk_enabled) => {
                        return err(
                            ValidationErrorKind::SimDiskRequired,
                            format!(
                                "atom {atom_id} SameAsAtom({ref_id}) cannot guarantee simdisk_enabled"
                            ),
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn validate_partition_endpoint(
    ep: &PartitionEndpoint,
    atom_id: u32,
    nodes_by_id: &BTreeMap<&str, &ServerNodeSpec>,
) -> Result<(), SchemaValidationError> {
    match ep {
        PartitionEndpoint::Node { node_id } => {
            if !nodes_by_id.contains_key(node_id.as_str()) {
                return err(
                    ValidationErrorKind::UnknownNode,
                    format!("atom {atom_id} NetworkPartition references unknown node `{node_id}`"),
                );
            }
        }
        PartitionEndpoint::SimDiskHost => {
            return err(
                ValidationErrorKind::InvalidFaultAction,
                format!(
                    "atom {atom_id} NetworkPartition cannot target SimDiskHost (local storage is exempt from network partitions)"
                ),
            );
        }
        PartitionEndpoint::ClientHost => {}
    }
    Ok(())
}

/// Validates both `WorkloadSpec` and `FaultSchedule` individually and checks all cross-file
/// invariants (timing/quiesce alignment, node endpoint bijection, cluster DB 0 rules, and
/// `ClientDirective` `pool_id` references).
pub fn validate_pair(w: &WorkloadSpec, s: &FaultSchedule) -> Result<(), SchemaValidationError> {
    validate_workload(w)?;
    validate_schedule(s)?;

    // Timing & quiesce alignment.
    if w.timing.fault_start_ms != s.quiesce.fault_start_ms
        || w.timing.fault_stop_ms != s.quiesce.fault_stop_ms
        || w.timing.stop_time_ms != s.quiesce.stop_time_ms
        || w.timing.no_quiesce != s.quiesce.no_quiesce
    {
        return err(
            ValidationErrorKind::PairMismatch,
            "workload.timing and fault_schedule.quiesce fault/stop/no_quiesce fields must match",
        );
    }

    // Node bijection & endpoint/role alignment.
    if w.nodes.len() != s.topology.nodes.len() {
        return err(
            ValidationErrorKind::PairMismatch,
            format!(
                "workload.nodes count ({}) != fault_schedule.topology.nodes count ({})",
                w.nodes.len(),
                s.topology.nodes.len()
            ),
        );
    }
    let topo_map: BTreeMap<&str, &ServerNodeSpec> = s
        .topology
        .nodes
        .iter()
        .map(|n| (n.node_id.as_str(), n))
        .collect();
    for wn in &w.nodes {
        let Some(sn) = topo_map.get(wn.node_id.as_str()) else {
            return err(
                ValidationErrorKind::PairMismatch,
                format!(
                    "workload node `{}` missing from fault_schedule.topology.nodes",
                    wn.node_id
                ),
            );
        };
        if wn.ip != sn.ip || wn.port != sn.port {
            return err(
                ValidationErrorKind::PairMismatch,
                format!(
                    "node `{}` endpoint mismatch: workload {}:{} vs topology {}:{}",
                    wn.node_id, wn.ip, wn.port, sn.ip, sn.port
                ),
            );
        }
        let cfg_tls_port = sn
            .valkey_config
            .get("tls-port")
            .and_then(|vals| vals.last())
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0);
        if wn.tls_port != cfg_tls_port {
            return err(
                ValidationErrorKind::PairMismatch,
                format!(
                    "node `{}` tls_port mismatch: workload {:?} vs valkey_config tls-port {:?}",
                    wn.node_id, wn.tls_port, cfg_tls_port
                ),
            );
        }
        let role_compatible = match s.topology.mode {
            TopologyMode::Cluster => true,
            TopologyMode::Standalone | TopologyMode::Replication => matches!(
                (wn.role_hint, sn.initial_role),
                (NodeRoleHint::Primary, InitialRole::Primary)
                    | (NodeRoleHint::Replica, InitialRole::Replica)
            ),
        };
        if !role_compatible {
            return err(
                ValidationErrorKind::PairMismatch,
                format!(
                    "node `{}` role_hint {:?} incompatible with topology initial_role {:?}",
                    wn.node_id, wn.role_hint, sn.initial_role
                ),
            );
        }
    }

    // Cluster DB 0 restriction.
    if s.topology.mode == TopologyMode::Cluster {
        if w.preload.enabled && w.preload.db != 0 {
            return err(
                ValidationErrorKind::ClusterModeRequired,
                "cluster mode requires preload.db == 0",
            );
        }
        for pool in &w.worker_pools {
            if pool.dbs.as_slice() != [0] {
                return err(
                    ValidationErrorKind::ClusterModeRequired,
                    format!(
                        "cluster mode requires worker_pool `{}` dbs == [0]",
                        pool.pool_id
                    ),
                );
            }
        }
        for obs in &w.observer_pools {
            if let ObserverPoolSpec::ScanPttlReader {
                observer_id, dbs, ..
            } = obs
            {
                if dbs.as_slice() != [0] {
                    return err(
                        ValidationErrorKind::ClusterModeRequired,
                        format!(
                            "cluster mode requires scan_pttl_reader `{observer_id}` dbs == [0]"
                        ),
                    );
                }
            }
        }
        if let Some(scripts) = &w.explicit_worker_ops {
            for sc in scripts {
                for step in &sc.steps {
                    if let ExplicitOpStep::SelectDb { db } = step {
                        if *db != 0 {
                            return err(
                                ValidationErrorKind::ClusterModeRequired,
                                format!(
                                    "cluster mode explicit worker {} cannot SelectDb({db})",
                                    sc.worker_id
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    // ClientDirective pool_id cross-references.
    let known_pools: BTreeSet<&str> = w.worker_pools.iter().map(|p| p.pool_id.as_str()).collect();
    for atom in &s.atoms {
        if let FaultAction::ClientDirective { directive } = &atom.action {
            if let Some(pid) = directive.pool_id() {
                if !known_pools.contains(pid) {
                    return err(
                        ValidationErrorKind::UnknownWorkerPool,
                        format!(
                            "atom {} ClientDirective references unknown worker_pool `{pid}`",
                            atom.id
                        ),
                    );
                }
            }
        }
    }

    Ok(())
}
