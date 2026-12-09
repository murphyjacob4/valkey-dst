// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic Shadow v3.3.0 YAML and `valkey.conf` generator.

use crate::paths::ValidatedShadowBins;
use dst_schema::{
    FaultAction, FaultSchedule, InitialRole, ServerNodeSpec, WorkloadSpec, ENV_PLANTED_BUG,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Inputs required to render a deterministic Shadow v3.3.0 configuration YAML.
#[derive(Debug, Clone)]
pub struct ShadowRunSpec {
    pub schedule: FaultSchedule,
    pub work_root: PathBuf,
    pub valkey_server_bin: PathBuf,
    pub simfaults_supervisor_bin: PathBuf,
    pub simdisk_server_bin: PathBuf,
    pub sim_client_bin: PathBuf,
    pub libsimdisk_preload: PathBuf,
    pub libsimfaults_preload: PathBuf,
    pub libshadow_compat: PathBuf,
    pub libshadow_libc: PathBuf,
    pub planted_bug: Option<String>,
}

impl ShadowRunSpec {
    /// Builds a [`ShadowRunSpec`] from validated runner binaries, schedule, work root,
    /// and optional negative-control planted bug.
    pub fn from_validated_bins(
        schedule: FaultSchedule,
        work_root: PathBuf,
        bins: &ValidatedShadowBins,
        planted_bug: Option<String>,
    ) -> Self {
        Self {
            schedule,
            work_root,
            valkey_server_bin: bins.valkey_server.clone(),
            simfaults_supervisor_bin: bins.simfaults_supervisor.clone(),
            simdisk_server_bin: bins.simdisk_server.clone(),
            sim_client_bin: bins.sim_client.clone(),
            libsimdisk_preload: bins.libsimdisk_preload.clone(),
            libsimfaults_preload: bins.libsimfaults_preload.clone(),
            libshadow_compat: bins.libshadow_compat.clone(),
            libshadow_libc: bins.shadow_libc.clone(),
            planted_bug,
        }
    }
}

/// Default initial `users.acl` content seeded before server boot when a node configures `aclfile`.
pub const DEFAULT_INITIAL_ACLFILE_CONTENT: &str = "user default on nopass ~* &* +@all\n";

/// Returns the configured `aclfile` path for `node`, if any non-empty value is present.
pub fn configured_aclfile(node: &ServerNodeSpec) -> Option<&str> {
    for (k, vals) in &node.valkey_config {
        if k.eq_ignore_ascii_case("aclfile") {
            if let Some(raw) = vals.last() {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

/// Returns the configured non-zero `tls-port` for `node`, if present.
pub fn configured_tls_port(node: &ServerNodeSpec) -> Option<u16> {
    for (k, vals) in &node.valkey_config {
        if k.eq_ignore_ascii_case("tls-port") {
            if let Some(raw) = vals.last() {
                if let Ok(port) = raw.trim().parse::<u16>() {
                    if port > 0 {
                        return Some(port);
                    }
                }
            }
        }
    }
    None
}

/// Returns `true` iff `node` enables `tls-replication yes`.
pub fn node_uses_tls_replication(node: &ServerNodeSpec) -> bool {
    node.valkey_config.iter().any(|(k, vals)| {
        k.eq_ignore_ascii_case("tls-replication")
            && vals
                .last()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
    })
}

/// Returns `true` iff `key` is a Valkey TLS certificate/key/CA filesystem directive.
pub fn is_tls_cert_conf_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("tls-cert-file")
        || key.eq_ignore_ascii_case("tls-key-file")
        || key.eq_ignore_ascii_case("tls-client-cert-file")
        || key.eq_ignore_ascii_case("tls-client-key-file")
        || key.eq_ignore_ascii_case("tls-ca-cert-file")
        || key.eq_ignore_ascii_case("tls-ca-cert-dir")
        || key.eq_ignore_ascii_case("tls-dh-params-file")
}

fn resolve_rel_path(raw: &str, dst_root: &Path) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || Path::new(trimmed).is_absolute() {
        return raw.to_owned();
    }
    let joined = dst_root.join(trimmed);
    if joined.exists() {
        joined.to_string_lossy().into_owned()
    } else {
        raw.to_owned()
    }
}

fn resolve_config_set_tls_args(argv: &mut [String], dst_root: &Path) {
    if argv.len() < 4
        || !argv[0].eq_ignore_ascii_case("CONFIG")
        || !argv[1].eq_ignore_ascii_case("SET")
    {
        return;
    }
    let mut i = 2usize;
    while i + 1 < argv.len() {
        if is_tls_cert_conf_key(&argv[i]) {
            argv[i + 1] = resolve_rel_path(&argv[i + 1], dst_root);
        }
        i += 2;
    }
}

/// Resolves relative TLS certificate/key paths (such as `suites/certs/server.crt`) against
/// `dst_root` in cloned staging copies of `workload` and `schedule` so simulated Shadow
/// processes running under ephemeral scratch working directories locate the static test PEMs
/// deterministically while keeping generated bundles portable.
pub fn resolve_tls_paths_for_staging(
    workload: &WorkloadSpec,
    schedule: &FaultSchedule,
    dst_root: &Path,
) -> (WorkloadSpec, FaultSchedule) {
    let mut w = workload.clone();
    let mut s = schedule.clone();

    if let Some(ref mut tls) = w.tls {
        tls.ca_cert_path = resolve_rel_path(&tls.ca_cert_path, dst_root);
        if let Some(ref mut cert) = tls.client_cert_path {
            *cert = resolve_rel_path(cert, dst_root);
        }
        if let Some(ref mut key) = tls.client_key_path {
            *key = resolve_rel_path(key, dst_root);
        }
    }
    for ic in &mut w.bootstrap.init_commands {
        resolve_config_set_tls_args(&mut ic.argv, dst_root);
    }

    for node in &mut s.topology.nodes {
        for (k, vals) in &mut node.valkey_config {
            if is_tls_cert_conf_key(k) {
                for v in vals.iter_mut() {
                    *v = resolve_rel_path(v, dst_root);
                }
            }
        }
    }
    for atom in &mut s.atoms {
        if let FaultAction::ValkeyAdmin {
            pipeline,
            quiesce_undo,
            ..
        } = &mut atom.action
        {
            for cmd in pipeline.iter_mut() {
                resolve_config_set_tls_args(cmd, dst_root);
            }
            if let Some(undo_cmds) = quiesce_undo.as_mut() {
                for cmd in undo_cmds.iter_mut() {
                    resolve_config_set_tls_args(cmd, dst_root);
                }
            }
        }
    }

    (w, s)
}

/// Parses `io-threads` from `node.valkey_config`, defaulting to `1`.
pub fn parsed_io_threads(node: &ServerNodeSpec) -> u32 {
    for (k, vals) in &node.valkey_config {
        if k.eq_ignore_ascii_case("io-threads") {
            if let Some(raw) = vals.last() {
                if let Ok(parsed) = raw.trim().parse::<u32>() {
                    return parsed.max(1);
                }
            }
        }
    }
    1
}

/// Returns `true` iff any server node enables `io-threads > 1`.
pub fn any_io_threads_gt_1(nodes: &[ServerNodeSpec]) -> bool {
    nodes.iter().any(|n| parsed_io_threads(n) > 1)
}

/// Folds a 64-bit simulation seed into a deterministic non-zero `u32` for Shadow's `general.seed`.
pub fn fold_shadow_seed(seed: u64) -> u32 {
    let folded = (seed ^ (seed >> 32)) as u32;
    if folded == 0 {
        1
    } else {
        folded
    }
}

/// Quotes a logical `valkey.conf` directive value using `sdscatrepr`-style escaping.
///
/// Empty strings render as `""`; values containing whitespace, quotes, `#`, backslashes,
/// or control bytes are wrapped in double quotes with standard escapes.
pub fn quote_valkey_conf_value(val: &str) -> String {
    if val.is_empty() {
        return "\"\"".to_owned();
    }
    let needs_quotes = val
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\'' || b == b'\\' || b == b'#');
    if !needs_quotes {
        return val.to_owned();
    }

    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for b in val.bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            other => {
                let _ = write!(out, "\\x{other:02x}");
            }
        }
    }
    out.push('"');
    out
}

/// Collects sorted, deduplicated relative subdirectories referenced via
/// `CONFIG SET dir __NODE_DATA_DIR__/<subdir>` in `schedule`'s `ValkeyAdmin` atoms.
pub fn collect_admin_seeded_subdirs(schedule: &FaultSchedule) -> Vec<String> {
    let prefix = format!("{}/", dst_schema::NODE_DATA_DIR_PLACEHOLDER);
    let mut subdirs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for atom in &schedule.atoms {
        let dst_schema::FaultAction::ValkeyAdmin {
            pipeline,
            quiesce_undo,
            ..
        } = &atom.action
        else {
            continue;
        };
        let all_cmds = pipeline
            .iter()
            .chain(quiesce_undo.iter().flat_map(|v| v.iter()));
        for cmd in all_cmds {
            if cmd.len() >= 4
                && cmd[0].eq_ignore_ascii_case("CONFIG")
                && cmd[1].eq_ignore_ascii_case("SET")
                && cmd[2].eq_ignore_ascii_case("dir")
            {
                if let Some(rest) = cmd[3].strip_prefix(&prefix) {
                    let trimmed = rest.trim_matches('/');
                    if !trimmed.is_empty()
                        && !trimmed
                            .split('/')
                            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                    {
                        subdirs.insert(trimmed.to_owned());
                    }
                }
            }
        }
    }
    subdirs.into_iter().collect()
}

/// Renders a deterministic `valkey.conf` for a single simulated server node.
///
/// Equivalent to [`render_valkey_conf_for_topology`] with an empty peer list.
pub fn render_valkey_conf(node: &ServerNodeSpec, data_dir: &Path) -> String {
    render_valkey_conf_for_topology(node, &[], data_dir)
}

/// Renders a deterministic `valkey.conf` for a simulated server node within `all_nodes`.
///
/// Emits harness-managed base directives (`bind`, `port`, `protected-mode`, `daemonize`,
/// `dir`, `logfile`, default `loglevel notice`, and `replicaof <ip> <port>` for replicas
/// referencing `initial_primary_node`), followed by every `(key, values)` entry in
/// `node.valkey_config` in sorted `BTreeMap` order. Keys already fixed by the runner
/// (`bind`, `port`, `protected-mode`, `daemonize`, `dir`, `logfile`) are skipped unless
/// overriding `loglevel`. Multi-argument directives like `replicaof` / `slaveof` emit each
/// whitespace-delimited token separately so Valkey's `argc == 2` config parser accepts them.
pub fn render_valkey_conf_for_topology(
    node: &ServerNodeSpec,
    all_nodes: &[ServerNodeSpec],
    data_dir: &Path,
) -> String {
    let mut out = String::new();
    let has_conf_key = |target: &str| {
        node.valkey_config
            .iter()
            .any(|(k, vals)| k.eq_ignore_ascii_case(target) && !vals.is_empty())
    };
    let has_loglevel_override = has_conf_key("loglevel");
    let has_replicaof_override = has_conf_key("replicaof") || has_conf_key("slaveof");
    let is_cluster_node = node.cluster_bus_port.is_some()
        || node.valkey_config.iter().any(|(k, vals)| {
            k.eq_ignore_ascii_case("cluster-enabled")
                && vals
                    .last()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"))
        });

    let _ = writeln!(out, "bind {}", quote_valkey_conf_value(&node.ip));
    let _ = writeln!(out, "port {}", node.port);
    let _ = writeln!(out, "protected-mode no");
    let _ = writeln!(out, "daemonize no");
    let _ = writeln!(
        out,
        "dir {}",
        quote_valkey_conf_value(&data_dir.to_string_lossy())
    );
    let _ = writeln!(out, "logfile \"\"");
    if !has_loglevel_override {
        let _ = writeln!(out, "loglevel notice");
    }
    if is_cluster_node {
        if !has_conf_key("cluster-enabled") {
            let _ = writeln!(out, "cluster-enabled yes");
        }
        if !has_conf_key("cluster-config-file") {
            let _ = writeln!(out, "cluster-config-file nodes.conf");
        }
        if !has_conf_key("cluster-announce-ip") {
            let _ = writeln!(
                out,
                "cluster-announce-ip {}",
                quote_valkey_conf_value(&node.ip)
            );
        }
        if let Some(bus_port) = node.cluster_bus_port {
            if !has_conf_key("cluster-port") {
                let _ = writeln!(out, "cluster-port {bus_port}");
            }
        }
    } else if node.initial_role == InitialRole::Replica && !has_replicaof_override {
        if let Some(ref primary_id) = node.initial_primary_node {
            if let Some(primary) = all_nodes.iter().find(|n| &n.node_id == primary_id) {
                let repl_port = if node_uses_tls_replication(node) {
                    configured_tls_port(primary).unwrap_or(primary.port)
                } else {
                    primary.port
                };
                let _ = writeln!(
                    out,
                    "replicaof {} {}",
                    quote_valkey_conf_value(&primary.ip),
                    repl_port
                );
            }
        }
    }

    for (key, vals) in &node.valkey_config {
        if is_runner_fixed_conf_key(key) {
            continue;
        }
        let is_multi_token_directive = is_multi_token_conf_key(key);
        for val in vals {
            if is_multi_token_directive {
                let parts: Vec<String> = val
                    .split_whitespace()
                    .map(quote_valkey_conf_value)
                    .collect();
                if parts.is_empty() {
                    let _ = writeln!(out, "{key} \"\"");
                } else {
                    let _ = writeln!(out, "{key} {}", parts.join(" "));
                }
            } else {
                let _ = writeln!(out, "{key} {}", quote_valkey_conf_value(val));
            }
        }
    }

    out
}

fn is_multi_token_conf_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("replicaof") || key.eq_ignore_ascii_case("slaveof")
}

fn is_runner_fixed_conf_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("bind")
        || key.eq_ignore_ascii_case("port")
        || key.eq_ignore_ascii_case("protected-mode")
        || key.eq_ignore_ascii_case("daemonize")
        || key.eq_ignore_ascii_case("dir")
        || key.eq_ignore_ascii_case("logfile")
}

/// Builds the deterministic `SIMFAULTS_NODE_MAP` value mapping all server nodes plus
/// `client` and `simdisk` endpoints to their virtual IPv4 addresses.
pub fn build_simfaults_node_map(schedule: &FaultSchedule) -> String {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut seen: BTreeMap<String, ()> = BTreeMap::new();

    for node in &schedule.topology.nodes {
        if seen.insert(node.node_id.clone(), ()).is_none() {
            entries.push((node.node_id.clone(), node.ip.clone()));
        }
    }
    if seen.insert("client".to_owned(), ()).is_none() {
        entries.push(("client".to_owned(), schedule.topology.client_ip.clone()));
    }
    if seen.insert("simdisk".to_owned(), ()).is_none() {
        entries.push(("simdisk".to_owned(), schedule.topology.simdisk.ip.clone()));
    }

    entries
        .into_iter()
        .map(|(id, ip)| format!("{id}={ip}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Renders a deterministic Shadow v3.3.0 `shadow.yaml` specification for `spec`.
pub fn render_shadow_yaml(spec: &ShadowRunSpec) -> String {
    let topo = &spec.schedule.topology;
    let nodes = &topo.nodes;
    let io_threads_gt_1 = any_io_threads_gt_1(nodes);
    let stop_time_ms = spec.schedule.quiesce.stop_time_ms.saturating_add(300);
    let shadow_seed = fold_shadow_seed(spec.schedule.seed);
    let switch_latency_us = topo.switch_latency_us.max(1);
    let client_net_id = 2 + nodes.len();
    let any_simdisk_enabled = nodes.iter().any(|n| n.simdisk_enabled);
    let node_map = build_simfaults_node_map(&spec.schedule);

    let compat_and_shadow = join_preload(&[&spec.libshadow_compat, &spec.libshadow_libc]);
    let shadow_only = path_str(&spec.libshadow_libc);

    let mut out = String::new();

    // 1. general
    let _ = writeln!(out, "general:");
    let _ = writeln!(out, "  stop_time: \"{stop_time_ms}ms\"");
    let _ = writeln!(out, "  seed: {shadow_seed}");
    let _ = writeln!(out, "  parallelism: 1");
    let _ = writeln!(out, "  model_unblocked_syscall_latency: {io_threads_gt_1}");
    let _ = writeln!(out);

    // 2. experimental
    let _ = writeln!(out, "experimental:");
    let _ = writeln!(out, "  use_preload_libc: false");
    let _ = writeln!(out, "  use_cpu_pinning: false");
    if io_threads_gt_1 {
        let _ = writeln!(out, "  unblocked_syscall_latency: \"50us\"");
        let _ = writeln!(out, "  max_unapplied_cpu_latency: \"50us\"");
    }
    let _ = writeln!(out);

    // 3. network (star graph rooted at switch node 0)
    let _ = writeln!(out, "network:");
    let _ = writeln!(out, "  graph:");
    let _ = writeln!(out, "    type: gml");
    let _ = writeln!(out, "    inline: |");
    let _ = writeln!(out, "      graph [");
    let _ = writeln!(out, "        directed 0");
    let _ = writeln!(out, "        node [");
    let _ = writeln!(out, "          id 0");
    let _ = writeln!(out, "          host_bandwidth_down \"10 Gbit\"");
    let _ = writeln!(out, "          host_bandwidth_up \"10 Gbit\"");
    let _ = writeln!(out, "        ]");
    let _ = writeln!(out, "        node [");
    let _ = writeln!(out, "          id 1");
    let _ = writeln!(out, "          host_bandwidth_down \"10 Gbit\"");
    let _ = writeln!(out, "          host_bandwidth_up \"10 Gbit\"");
    let _ = writeln!(out, "        ]");
    for (idx, node) in nodes.iter().enumerate() {
        let net_id = 2 + idx;
        let _ = writeln!(out, "        node [");
        let _ = writeln!(out, "          id {net_id}");
        let _ = writeln!(
            out,
            "          host_bandwidth_down \"{} Mbit\"",
            node.bandwidth_mbps
        );
        let _ = writeln!(
            out,
            "          host_bandwidth_up \"{} Mbit\"",
            node.bandwidth_mbps
        );
        let _ = writeln!(out, "        ]");
    }
    let _ = writeln!(out, "        node [");
    let _ = writeln!(out, "          id {client_net_id}");
    let _ = writeln!(out, "          host_bandwidth_down \"10 Gbit\"");
    let _ = writeln!(out, "          host_bandwidth_up \"10 Gbit\"");
    let _ = writeln!(out, "        ]");
    for node_id in 0..=client_net_id {
        let _ = writeln!(out, "        edge [");
        let _ = writeln!(out, "          source {node_id}");
        let _ = writeln!(out, "          target {node_id}");
        let _ = writeln!(out, "          latency \"100 us\"");
        let _ = writeln!(out, "          packet_loss 0.0");
        let _ = writeln!(out, "        ]");
    }
    for leaf_id in 1..=client_net_id {
        let _ = writeln!(out, "        edge [");
        let _ = writeln!(out, "          source 0");
        let _ = writeln!(out, "          target {leaf_id}");
        let _ = writeln!(out, "          latency \"{switch_latency_us} us\"");
        let _ = writeln!(out, "          packet_loss 0.0");
        let _ = writeln!(out, "        ]");
    }
    let _ = writeln!(out, "      ]");
    let _ = writeln!(out);

    // 4. hosts
    let _ = writeln!(out, "hosts:");

    // 4a. simdisk host (network_node_id: 1)
    let simdisk_data_addr = format!("{}:{}", topo.simdisk.ip, topo.simdisk.data_port);
    let simdisk_ctrl_addr = format!("{}:{}", topo.simdisk.ip, topo.simdisk.ctrl_port);
    let simdisk_history = spec.work_root.join("simdisk_history.jsonl");
    let snapshots_dir = spec.work_root.join("snapshots");

    let _ = writeln!(out, "  simdisk:");
    let _ = writeln!(out, "    network_node_id: 1");
    let _ = writeln!(out, "    ip_addr: {}", yaml_quote(&topo.simdisk.ip));
    let _ = writeln!(out, "    bandwidth_down: \"10 Gbit\"");
    let _ = writeln!(out, "    bandwidth_up: \"10 Gbit\"");
    let _ = writeln!(out, "    processes:");
    let _ = writeln!(
        out,
        "      - path: {}",
        yaml_quote(&path_str(&spec.simdisk_server_bin))
    );
    let mut simdisk_args = vec![
        "--data-addr".to_owned(),
        simdisk_data_addr.clone(),
        "--ctrl-addr".to_owned(),
        simdisk_ctrl_addr.clone(),
        "--history-file".to_owned(),
        path_str(&simdisk_history),
        "--snapshots-dir".to_owned(),
        path_str(&snapshots_dir),
        "--seed".to_owned(),
        spec.schedule.seed.to_string(),
    ];
    let has_seeded_files = nodes
        .iter()
        .any(|n| n.simdisk_enabled && configured_aclfile(n).is_some())
        || (nodes.iter().any(|n| n.simdisk_enabled)
            && !collect_admin_seeded_subdirs(&spec.schedule).is_empty());
    if has_seeded_files {
        simdisk_args.push("--seed-dir".to_owned());
        simdisk_args.push(path_str(&spec.work_root.join("data")));
    }
    write_yaml_args(&mut out, &simdisk_args);
    let _ = writeln!(out, "        start_time: \"0s\"");
    let _ = writeln!(out, "        expected_final_state: running");
    let _ = writeln!(out, "        environment:");
    let _ = writeln!(out, "          LD_PRELOAD: {}", yaml_quote(&shadow_only));

    // 4b. server hosts (network_node_id: 2 + idx)
    for (idx, node) in nodes.iter().enumerate() {
        let net_id = 2 + idx;
        let id = &node.node_id;
        let trace_dir = spec.work_root.join("traces").join(id);
        let events_file = trace_dir.join("supervisor_events.jsonl");
        let node_trace_file = trace_dir.join("node_trace.jsonl");
        let simfaults_trace_file = trace_dir.join("simfaults_trace.jsonl");
        let ctl_dir = spec.work_root.join("ctl");
        let sup_live_file = ctl_dir.join(format!("{id}.supervisor"));
        let simfaults_live_file = ctl_dir.join(format!("{id}.simfaults"));
        let data_dir = spec.work_root.join("data").join(id);
        let scratch_dir = spec.work_root.join("scratch").join(id);
        let conf_file = spec.work_root.join("conf").join(format!("{id}.conf"));

        let child_preload = if node.simdisk_enabled {
            join_preload(&[
                &spec.libsimdisk_preload,
                &spec.libsimfaults_preload,
                &spec.libshadow_compat,
                &spec.libshadow_libc,
            ])
        } else {
            join_preload(&[
                &spec.libsimfaults_preload,
                &spec.libshadow_compat,
                &spec.libshadow_libc,
            ])
        };

        let mut args = vec![
            "--node-id".to_owned(),
            id.clone(),
            "--events-file".to_owned(),
            path_str(&events_file),
            "--live-file".to_owned(),
            path_str(&sup_live_file),
            "--trace-file".to_owned(),
            path_str(&node_trace_file),
            "--auto-restart-ms".to_owned(),
            node.auto_restart_ms.unwrap_or(0).to_string(),
        ];
        if node.simdisk_enabled {
            args.push("--simdisk-ctrl".to_owned());
            args.push(simdisk_ctrl_addr.clone());
            args.push("--simdisk-dir".to_owned());
            args.push(path_str(&data_dir));
            args.push("--simdisk-addr".to_owned());
            args.push(simdisk_data_addr.clone());
            args.push("--simdisk-scratch-dir".to_owned());
            args.push(path_str(&scratch_dir));
        }
        args.push("--child-preload".to_owned());
        args.push(child_preload);
        args.push("--".to_owned());
        args.push(path_str(&spec.valkey_server_bin));
        args.push(path_str(&conf_file));

        let _ = writeln!(out, "  {}:", yaml_key(id));
        let _ = writeln!(out, "    network_node_id: {net_id}");
        let _ = writeln!(out, "    ip_addr: {}", yaml_quote(&node.ip));
        let _ = writeln!(out, "    bandwidth_down: \"{} Mbit\"", node.bandwidth_mbps);
        let _ = writeln!(out, "    bandwidth_up: \"{} Mbit\"", node.bandwidth_mbps);
        let _ = writeln!(out, "    processes:");
        let _ = writeln!(
            out,
            "      - path: {}",
            yaml_quote(&path_str(&spec.simfaults_supervisor_bin))
        );
        write_yaml_args(&mut out, &args);
        let _ = writeln!(out, "        start_time: \"200ms\"");
        let _ = writeln!(out, "        expected_final_state: running");
        let _ = writeln!(out, "        environment:");
        let _ = writeln!(
            out,
            "          LD_PRELOAD: {}",
            yaml_quote(&compat_and_shadow)
        );
        let _ = writeln!(out, "          SHADOW_COMPAT_FAKE_PROC_STAT: \"1\"");
        let _ = writeln!(out, "          SIMFAULTS_NODE_ID: {}", yaml_quote(id));
        let _ = writeln!(
            out,
            "          SIMFAULTS_NODE_MAP: {}",
            yaml_quote(&node_map)
        );
        let _ = writeln!(
            out,
            "          SIMFAULTS_TRACE_FILE: {}",
            yaml_quote(&path_str(&simfaults_trace_file))
        );
        let _ = writeln!(
            out,
            "          SIMFAULTS_LIVE: {}",
            yaml_quote(&path_str(&simfaults_live_file))
        );
        if let Some(ref bug) = spec.planted_bug {
            let _ = writeln!(out, "          {ENV_PLANTED_BUG}: {}", yaml_quote(bug));
        }
    }

    // 4c. client host (network_node_id: 2 + N)
    let client_simdisk_ctrl = if any_simdisk_enabled {
        simdisk_ctrl_addr
    } else {
        "none".to_owned()
    };
    let workload_file = spec.work_root.join("workload.json");
    let schedule_file = spec.work_root.join("fault_schedule.json");
    let ctl_dir = spec.work_root.join("ctl");

    let _ = writeln!(out, "  client:");
    let _ = writeln!(out, "    network_node_id: {client_net_id}");
    let _ = writeln!(out, "    ip_addr: {}", yaml_quote(&topo.client_ip));
    let _ = writeln!(out, "    bandwidth_down: \"10 Gbit\"");
    let _ = writeln!(out, "    bandwidth_up: \"10 Gbit\"");
    let _ = writeln!(out, "    processes:");
    let _ = writeln!(
        out,
        "      - path: {}",
        yaml_quote(&path_str(&spec.sim_client_bin))
    );
    write_yaml_args(
        &mut out,
        &[
            "--workload".to_owned(),
            path_str(&workload_file),
            "--schedule".to_owned(),
            path_str(&schedule_file),
            "--out-dir".to_owned(),
            path_str(&spec.work_root),
            "--ctl-dir".to_owned(),
            path_str(&ctl_dir),
            "--simdisk-ctrl".to_owned(),
            client_simdisk_ctrl,
        ],
    );
    let _ = writeln!(out, "        start_time: \"500ms\"");
    let _ = writeln!(out, "        expected_final_state: {{ exited: 0 }}");
    let _ = writeln!(out, "        environment:");
    let _ = writeln!(
        out,
        "          LD_PRELOAD: {}",
        yaml_quote(&compat_and_shadow)
    );

    out
}

fn write_yaml_args(out: &mut String, args: &[String]) {
    let _ = writeln!(out, "        args:");
    for arg in args {
        let _ = writeln!(out, "          - {}", yaml_quote(arg));
    }
}

fn join_preload(libs: &[&PathBuf]) -> String {
    libs.iter()
        .map(|p| path_str(p))
        .collect::<Vec<_>>()
        .join(":")
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn yaml_key(s: &str) -> String {
    let safe_bare = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if safe_bare {
        s.to_owned()
    } else {
        yaml_quote(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dst_schema::{
        InitialRole, QuiesceEnvelope, SimDiskEndpointSpec, TopologyMode, TopologySpec,
        SCHEMA_VERSION_V1,
    };

    fn sample_node(io_threads: Option<&str>) -> ServerNodeSpec {
        let mut cfg = BTreeMap::new();
        cfg.insert("save".to_owned(), vec![String::new()]);
        cfg.insert("appendonly".to_owned(), vec!["yes".to_owned()]);
        cfg.insert("appendfsync".to_owned(), vec!["always".to_owned()]);
        if let Some(t) = io_threads {
            cfg.insert("io-threads".to_owned(), vec![t.to_owned()]);
        }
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
            auto_restart_ms: Some(600),
            valkey_config: cfg,
        }
    }

    fn sample_spec(io_threads: Option<&str>, planted_bug: Option<&str>) -> ShadowRunSpec {
        let schedule = FaultSchedule {
            schema_version: SCHEMA_VERSION_V1,
            seed: 1001,
            scenario: "unit_test".to_owned(),
            topology: TopologySpec {
                mode: TopologyMode::Standalone,
                switch_latency_us: 250,
                simdisk: SimDiskEndpointSpec {
                    ip: "11.0.0.100".to_owned(),
                    data_port: 19001,
                    ctrl_port: 19002,
                },
                client_ip: "11.0.0.10".to_owned(),
                nodes: vec![sample_node(io_threads)],
            },
            quiesce: QuiesceEnvelope {
                fault_start_ms: 2500,
                fault_stop_ms: 5200,
                settle_ms: 600,
                quiesce_lead_ms: 400,
                liveness_bound_ms: 1200,
                liveness_sustain_ms: 500,
                stop_time_ms: 8500,
                no_quiesce: false,
            },
            expected_violations: Vec::new(),
            sometimes_assertions: Vec::new(),
            atoms: Vec::new(),
        };
        ShadowRunSpec {
            schedule,
            work_root: PathBuf::from("/tmp/work-root"),
            valkey_server_bin: PathBuf::from("/opt/valkey/src/valkey-server"),
            simfaults_supervisor_bin: PathBuf::from("/opt/valkey/c/build/simfaults_supervisor"),
            simdisk_server_bin: PathBuf::from("/opt/valkey/target/simdisk_server"),
            sim_client_bin: PathBuf::from("/opt/valkey/target/sim_client"),
            libsimdisk_preload: PathBuf::from("/opt/valkey/c/build/libsimdisk_preload.so"),
            libsimfaults_preload: PathBuf::from("/opt/valkey/c/build/libsimfaults_preload.so"),
            libshadow_compat: PathBuf::from("/opt/valkey/c/build/libshadow_compat.so"),
            libshadow_libc: PathBuf::from("/opt/shadow/lib/libshadow_libc.so"),
            planted_bug: planted_bug.map(str::to_owned),
        }
    }

    #[test]
    fn render_valkey_conf_quotes_empty_spaces_and_preserves_sorted_order() {
        let mut node = sample_node(Some("2"));
        node.valkey_config.insert(
            "client-output-buffer-limit".to_owned(),
            vec![
                "normal 0 0 0".to_owned(),
                "replica 256mb 64mb 60".to_owned(),
            ],
        );
        node.valkey_config.insert(
            "requirepass".to_owned(),
            vec!["p@ss \"quoted\" \\word".to_owned()],
        );
        // Harness-managed keys must not duplicate.
        node.valkey_config
            .insert("bind".to_owned(), vec!["0.0.0.0".to_owned()]);
        node.valkey_config
            .insert("port".to_owned(), vec!["9999".to_owned()]);
        node.valkey_config
            .insert("daemonize".to_owned(), vec!["yes".to_owned()]);

        let rendered = render_valkey_conf(&node, Path::new("/tmp/data dir/n1"));
        let lines: Vec<&str> = rendered.lines().collect();

        assert_eq!(lines[0], "bind 11.0.0.1");
        assert_eq!(lines[1], "port 6379");
        assert_eq!(lines[2], "protected-mode no");
        assert_eq!(lines[3], "daemonize no");
        assert_eq!(lines[4], "dir \"/tmp/data dir/n1\"");
        assert_eq!(lines[5], "logfile \"\"");
        assert_eq!(lines[6], "loglevel notice");

        // Remaining lines must appear in exact sorted BTreeMap key order.
        let tail = &lines[7..];
        assert_eq!(
            tail,
            &[
                "appendfsync always",
                "appendonly yes",
                "client-output-buffer-limit \"normal 0 0 0\"",
                "client-output-buffer-limit \"replica 256mb 64mb 60\"",
                "io-threads 2",
                "requirepass \"p@ss \\\"quoted\\\" \\\\word\"",
                "save \"\"",
            ]
        );
    }

    #[test]
    fn render_valkey_conf_allows_loglevel_override() {
        let mut node = sample_node(None);
        node.valkey_config
            .insert("loglevel".to_owned(), vec!["debug".to_owned()]);
        let rendered = render_valkey_conf(&node, Path::new("/tmp/data/n1"));
        assert!(!rendered.contains("loglevel notice"));
        assert!(rendered.contains("loglevel debug"));
    }

    #[test]
    fn render_shadow_yaml_io_threads_1_vs_multi_and_preloads() {
        let yaml_1 = render_shadow_yaml(&sample_spec(Some("1"), None));
        assert!(yaml_1.contains("stop_time: \"8800ms\""));
        assert!(yaml_1.contains("seed: 1001"));
        assert!(yaml_1.contains("parallelism: 1"));
        assert!(yaml_1.contains("model_unblocked_syscall_latency: false"));
        assert!(yaml_1.contains("use_preload_libc: false"));
        assert!(yaml_1.contains("use_cpu_pinning: false"));
        assert!(!yaml_1.contains("\n  unblocked_syscall_latency:"));
        assert!(!yaml_1.contains("\n  max_unapplied_cpu_latency:"));
        assert!(!yaml_1.contains("VALKEY_DST_PLANTED_BUG"));
        assert!(!yaml_1.contains("--origin-ns"));

        let expected_4_preload = "/opt/valkey/c/build/libsimdisk_preload.so:\
            /opt/valkey/c/build/libsimfaults_preload.so:\
            /opt/valkey/c/build/libshadow_compat.so:\
            /opt/shadow/lib/libshadow_libc.so";
        assert!(yaml_1.contains(expected_4_preload));
        assert!(yaml_1.contains("expected_final_state: { exited: 0 }"));

        for t in ["2", "4"] {
            let yaml_mt = render_shadow_yaml(&sample_spec(Some(t), Some("skip_aof_fdatasync")));
            assert!(yaml_mt.contains("model_unblocked_syscall_latency: true"));
            assert!(yaml_mt.contains("unblocked_syscall_latency: \"50us\""));
            assert!(yaml_mt.contains("max_unapplied_cpu_latency: \"50us\""));
            assert!(yaml_mt.contains("VALKEY_DST_PLANTED_BUG: \"skip_aof_fdatasync\""));
            assert!(!yaml_mt.contains("--origin-ns"));
        }
    }

    #[test]
    fn fold_shadow_seed_is_nonzero_and_deterministic() {
        assert_eq!(fold_shadow_seed(0), 1);
        assert_eq!(fold_shadow_seed(0x0000_0001_0000_0001), 1);
        assert_eq!(fold_shadow_seed(1001), 1001);
        assert_ne!(fold_shadow_seed(1001), fold_shadow_seed(1002));
    }

    #[test]
    fn render_valkey_conf_cluster_node_omits_replicaof_and_sets_bus_port() {
        let mut primary = sample_node(None);
        primary.node_id = "n1".to_owned();
        primary.ip = "11.0.0.1".to_owned();
        primary.cluster_bus_port = Some(16379);

        let mut replica = sample_node(None);
        replica.node_id = "n4".to_owned();
        replica.ip = "11.0.0.4".to_owned();
        replica.initial_role = InitialRole::Replica;
        replica.initial_primary_node = Some("n1".to_owned());
        replica.cluster_bus_port = Some(16379);

        let rendered = render_valkey_conf_for_topology(
            &replica,
            &[primary, replica.clone()],
            Path::new("/tmp/data/n4"),
        );
        assert!(!rendered.contains("replicaof "));
        assert!(rendered.contains("cluster-enabled yes\n"));
        assert!(rendered.contains("cluster-config-file nodes.conf\n"));
        assert!(rendered.contains("cluster-announce-ip 11.0.0.4\n"));
        assert!(rendered.contains("cluster-port 16379\n"));
    }

    #[test]
    fn render_shadow_yaml_adds_simdisk_seed_dir_only_when_aclfile_configured() {
        let base_yaml = render_shadow_yaml(&sample_spec(None, None));
        assert!(
            !base_yaml.contains("--seed-dir"),
            "non-ACL shadow.yaml must omit --seed-dir"
        );

        let mut acl_spec = sample_spec(None, None);
        acl_spec.schedule.topology.nodes[0]
            .valkey_config
            .insert("aclfile".to_owned(), vec!["users.acl".to_owned()]);
        let acl_yaml = render_shadow_yaml(&acl_spec);
        assert!(
            acl_yaml.contains("--seed-dir"),
            "ACL shadow.yaml must pass --seed-dir to simdisk_server"
        );
        let expected_seed_dir = format!("\"{}\"", acl_spec.work_root.join("data").display());
        assert!(
            acl_yaml.contains(&expected_seed_dir),
            "expected `{expected_seed_dir}` in:\n{acl_yaml}"
        );

        let conf = render_valkey_conf(
            &acl_spec.schedule.topology.nodes[0],
            Path::new("/tmp/work/data/n1"),
        );
        assert!(conf.contains("aclfile users.acl\n"));
    }

    #[test]
    fn render_valkey_conf_tls_replication_targets_tls_port_and_resolves_cert_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let certs = tmp.path().join("suites/certs");
        std::fs::create_dir_all(&certs).unwrap();
        for name in [
            "ca.crt",
            "server.crt",
            "server.key",
            "server2.crt",
            "client.crt",
            "client.key",
        ] {
            std::fs::write(certs.join(name), b"pem").unwrap();
        }

        let mut primary = sample_node(None);
        primary.node_id = "n1".to_owned();
        primary.ip = "11.0.0.1".to_owned();
        primary
            .valkey_config
            .insert("tls-port".to_owned(), vec!["6380".to_owned()]);
        primary.valkey_config.insert(
            "tls-cert-file".to_owned(),
            vec!["suites/certs/server.crt".to_owned()],
        );
        primary.valkey_config.insert(
            "tls-ca-cert-file".to_owned(),
            vec!["suites/certs/ca.crt".to_owned()],
        );

        let mut replica = sample_node(None);
        replica.node_id = "n2".to_owned();
        replica.ip = "11.0.0.2".to_owned();
        replica.initial_role = InitialRole::Replica;
        replica.initial_primary_node = Some("n1".to_owned());
        replica
            .valkey_config
            .insert("tls-port".to_owned(), vec!["6380".to_owned()]);
        replica
            .valkey_config
            .insert("tls-replication".to_owned(), vec!["yes".to_owned()]);

        let conf = render_valkey_conf_for_topology(
            &replica,
            &[primary.clone(), replica.clone()],
            Path::new("/tmp/work/data/n2"),
        );
        assert!(
            conf.contains("replicaof 11.0.0.1 6380\n"),
            "tls-replication replicaof must target primary tls-port 6380:\n{conf}"
        );

        let mut sched = sample_spec(None, None).schedule;
        sched.topology.nodes = vec![primary, replica];
        sched.atoms.push(dst_schema::FaultAtom {
            id: 1,
            rng_seed: 1,
            trigger: dst_schema::AtomTrigger::Time { at_ms: 3000 },
            window: dst_schema::AtomWindow {
                after_ms: 2500,
                until_ms: 4000,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: dst_schema::FaultNodeRef::Node {
                    node_id: "n1".to_owned(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![vec![
                    "CONFIG".to_owned(),
                    "SET".to_owned(),
                    "tls-cert-file".to_owned(),
                    "suites/certs/server2.crt".to_owned(),
                ]],
                undo_after_ms: None,
                quiesce_undo: None,
            },
        });

        let wl = WorkloadSpec {
            schema_version: 1,
            seed: 1,
            suite: "tls".to_owned(),
            timing: dst_schema::WorkloadTiming {
                start_ms: 1000,
                fault_start_ms: 2500,
                fault_stop_ms: 5000,
                stop_time_ms: 8500,
                drain_lead_ms: 400,
                op_timeout_ms: 1000,
                no_quiesce: false,
            },
            nodes: vec![],
            bootstrap: dst_schema::BootstrapSpec {
                ready_timeout_ms: 1000,
                wait_repl_connected: false,
                wait_cluster_ok: false,
                init_commands: vec![],
            },
            preload: dst_schema::PreloadSpec {
                enabled: false,
                target_node: "n1".to_owned(),
                db: 0,
                key_prefix: "p:".to_owned(),
                key_count: 0,
                hash_tag_mode: dst_schema::PreloadHashTagMode::None,
                value_bytes: 16,
                trigger_bgrewriteaof_min_bytes: None,
                stop_on_oom: true,
            },
            redirect_policy: dst_schema::RedirectPolicy {
                mode: dst_schema::RedirectMode::None,
                max_hops: 0,
                update_slot_table_on_moved: false,
                send_readonly_on_replica: false,
            },
            preexec_error_rules: dst_schema::PreExecErrorRules::default_v1(),
            keyspaces: vec![],
            value_generators: BTreeMap::new(),
            command_templates: vec![],
            worker_pools: vec![],
            observer_pools: vec![],
            tls: Some(dst_schema::ClientTlsSpec {
                ca_cert_path: "suites/certs/ca.crt".to_owned(),
                client_cert_path: Some("suites/certs/client.crt".to_owned()),
                client_key_path: Some("suites/certs/client.key".to_owned()),
                server_name: None,
            }),
            tls_fault_pools: vec![],
            explicit_worker_ops: None,
        };

        let (sw, ss) = resolve_tls_paths_for_staging(&wl, &sched, tmp.path());
        let expected_ca = certs.join("ca.crt").to_string_lossy().into_owned();
        let expected_s1 = certs.join("server.crt").to_string_lossy().into_owned();
        let expected_s2 = certs.join("server2.crt").to_string_lossy().into_owned();
        assert_eq!(sw.tls.unwrap().ca_cert_path, expected_ca);
        assert_eq!(
            ss.topology.nodes[0].valkey_config.get("tls-cert-file"),
            Some(&vec![expected_s1])
        );
        if let FaultAction::ValkeyAdmin { pipeline, .. } = &ss.atoms[0].action {
            assert_eq!(pipeline[0][3], expected_s2);
        } else {
            panic!("expected ValkeyAdmin");
        }
    }

    #[test]
    fn collect_admin_seeded_subdirs_enables_simdisk_seed_dir() {
        let mut spec = sample_spec(None, None);
        spec.schedule.atoms.push(dst_schema::FaultAtom {
            id: 99,
            rng_seed: 99,
            trigger: dst_schema::AtomTrigger::Time { at_ms: 2000 },
            window: dst_schema::AtomWindow {
                after_ms: 1900,
                until_ms: 2500,
                delay_ms: 0,
            },
            action: FaultAction::ValkeyAdmin {
                target: dst_schema::FaultNodeRef::Node {
                    node_id: "n1".into(),
                },
                settle_sensitive: false,
                bind_to_current_run_id: false,
                pipeline: vec![
                    vec!["BGSAVE".into()],
                    vec![
                        "CONFIG".into(),
                        "SET".into(),
                        "dir".into(),
                        format!("{}/altdir", dst_schema::NODE_DATA_DIR_PLACEHOLDER),
                    ],
                ],
                undo_after_ms: Some(300),
                quiesce_undo: Some(vec![vec![
                    "CONFIG".into(),
                    "SET".into(),
                    "dir".into(),
                    dst_schema::NODE_DATA_DIR_PLACEHOLDER.to_owned(),
                ]]),
            },
        });
        assert_eq!(collect_admin_seeded_subdirs(&spec.schedule), vec!["altdir"]);
        let yaml = render_shadow_yaml(&spec);
        assert!(
            yaml.contains("--seed-dir"),
            "CONFIG SET dir into __NODE_DATA_DIR__/altdir must pass --seed-dir to simdisk_server"
        );
    }
}
