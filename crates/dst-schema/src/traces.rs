// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use crate::bytestr::ByteStr;
use crate::resp::RespValue;
use crate::schedule::{
    ClockTarget, CrashPolicy, DiskOpKind, ErrorDirtyBehavior, InjectedErrno, ReleaseOrder,
};
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

/// Canonical environment variable setting the logical node ID (`"n1"`, `"n2"`, ...) in `dst_trace.c`.
pub const ENV_NODE_ID: &str = "VALKEY_DST_NODE_ID";

/// Canonical environment variable setting the 1-based boot incarnation counter in `dst_trace.c`.
pub const ENV_BOOT_ID: &str = "VALKEY_DST_BOOT_ID";

/// Canonical environment variable setting the `node_trace.jsonl` file path in `dst_trace.c`.
pub const ENV_TRACE_FILE: &str = "VALKEY_DST_TRACE_FILE";

/// Canonical environment variable enabling surgical planted-bug negative controls in `dst_trace.c`.
pub const ENV_PLANTED_BUG: &str = "VALKEY_DST_PLANTED_BUG";

/// Shadow v3.3.0 simulated epoch (`2000-01-01T00:00:00Z`) in microseconds.
pub const SHADOW_EPOCH_US: u64 = 946_684_800_000_000;

// ============================================================================
// 1. client_history.jsonl
// ============================================================================

/// Single network attempt of a logical client operation in `client_history.jsonl`.
///
/// Timestamp invariant: when `outcome == ClientOutcome::Unknown` and no reply arrived
/// before disconnect/timeout (`reply.is_none()`), `complete_us` is `None`. Whenever a
/// complete wire reply arrived (`reply.is_some()`), including semantic `-WRONGTYPE` /
/// `-ERR` replies on single commands (`outcome == ClientOutcome::Ok`) and runtime errors
/// inside `EVAL`/`FCALL` (`outcome == ClientOutcome::Unknown`), `complete_us` is `Some`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHistoryRecord {
    pub op_id: u64,
    pub attempt: u32,
    pub worker_id: u32,
    pub pipe_id: Option<u64>,
    pub target_node: String,
    pub conn_id: String,
    pub wire_seq: Option<u64>,
    pub slot: Option<u16>,
    pub db: u32,
    pub cmd: ByteStr,
    pub args: Vec<ByteStr>,
    pub sub_ops: Option<Vec<SubOpRecord>>,
    pub outcome: ClientOutcome,
    pub error: Option<String>,
    pub reply: Option<RespValue>,
    pub invoke_us: u64,
    pub complete_us: Option<u64>,
    pub disconnect_us: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubOpRecord {
    pub wire_seq: u64,
    pub cmd: ByteStr,
    pub args: Vec<ByteStr>,
    pub slot: Option<u16>,
    pub queue_reply: Option<RespValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientOutcome {
    Ok,
    Failed,
    Unknown,
}

// ============================================================================
// 2. node_trace.jsonl
// ============================================================================

/// Single record emitted by `src/dst_trace.c` to `traces/<node_id>/node_trace.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTraceRecord {
    pub node_id: String,
    pub boot_id: u32,
    pub seq: u64,
    pub t_us: u64,
    pub wall_ms: i64,
    pub payload: NodeTracePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeTracePayload {
    Mutate(MutateRecord),
    Lifecycle(LifecycleEvent),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutateRecord {
    pub conn_id: Option<String>,
    pub wire_seq: Option<u64>,
    pub tx_index: u32,
    pub cause: MutateCause,
    pub db: i32,
    pub slot: i32,
    pub argv: Vec<ByteStr>,
    pub aof: Option<AofAnchor>,
    pub repl: Option<ReplAnchor>,
    pub migration_job: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutateCause {
    Client,
    Internal,
    Repl,
    SlotImport,
    Module,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AofAnchor {
    pub file: String,
    pub end_off: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplAnchor {
    pub replid: String,
    pub end_off: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Primary,
    Replica,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootMode {
    Empty,
    Aof,
    Rdb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceAofState {
    Off,
    On,
    WaitRewrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForkPurpose {
    Rdb,
    Aof,
    SlotMigration,
    Module,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForklessTarget {
    Disk,
    Socket,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum LifecycleEvent {
    Boot {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_version: Option<u32>,
        mode: BootMode,
        run_id: String,
        role: NodeRole,
        aof_state: TraceAofState,
        replid: String,
        repl_offset: i64,
        replid2: String,
        second_replid_offset: i64,
        aof_base_file: Option<String>,
        aof_incr_files: Vec<String>,
    },
    SnapshotFork {
        purpose: ForkPurpose,
        child_pid: u32,
        cut_seq: u64,
        repl_offset: i64,
        temp_file: Option<String>,
        final_file: Option<String>,
    },
    RdbSave {
        cut_seq: u64,
        temp_file: String,
        filename: String,
        req: i32,
        rdbflags: i32,
        repl_offset: i64,
        ok: bool,
    },
    ForklessComplete {
        target: ForklessTarget,
        cut_seq: u64,
        temp_file: Option<String>,
        final_file: Option<String>,
        repl_offset: i64,
        ok: bool,
    },
    ReplSync {
        primary_replid: String,
        primary_initial_offset: i64,
        full_sync: bool,
    },
    RoleChange {
        role: NodeRole,
        replid: String,
        repl_offset: i64,
        replid2: String,
        second_replid_offset: i64,
        primary_host: Option<String>,
        primary_port: Option<u16>,
    },
    ClusterConfig {
        current_epoch: u64,
        config_epoch: u64,
        myself_id: String,
        role: NodeRole,
        primary_id: Option<String>,
        owned_slots: Vec<(u16, u16)>,
        importing_slots: Vec<(u16, String)>,
        exporting_slots: Vec<(u16, String)>,
        use_bio: bool,
        do_fsync: bool,
    },
    #[serde(rename = "eventloop_state")]
    EventLoopState {
        ae_registered_fds: u32,
        ae_high_priority_fds: u32,
        ae_maxfd: i32,
        ae_poll_wakeups: u64,
        clients_count: u32,
        clients_to_close: u32,
        clients_pending_read: u32,
        clients_pending_write: u32,
        blocked_clients: u32,
        tls_pending_list_len: u32,
    },
}

impl Serialize for NodeTraceRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let NodeTracePayload::Lifecycle(LifecycleEvent::Boot {
            schema_version: Some(sv),
            ..
        }) = &self.payload
        {
            map.serialize_entry("schema_version", sv)?;
        }
        map.serialize_entry("node_id", &self.node_id)?;
        map.serialize_entry("boot_id", &self.boot_id)?;
        map.serialize_entry("seq", &self.seq)?;
        map.serialize_entry("t_us", &self.t_us)?;
        map.serialize_entry("wall_ms", &self.wall_ms)?;

        match &self.payload {
            NodeTracePayload::Mutate(m) => {
                map.serialize_entry("kind", "mutate")?;
                map.serialize_entry("conn_id", &m.conn_id)?;
                map.serialize_entry("wire_seq", &m.wire_seq)?;
                map.serialize_entry("tx_index", &m.tx_index)?;
                map.serialize_entry("cause", &m.cause)?;
                map.serialize_entry("db", &m.db)?;
                map.serialize_entry("slot", &m.slot)?;
                map.serialize_entry("argv", &m.argv)?;
                map.serialize_entry("aof", &m.aof)?;
                map.serialize_entry("repl", &m.repl)?;
                map.serialize_entry("migration_job", &m.migration_job)?;
            }
            NodeTracePayload::Lifecycle(ev) => {
                map.serialize_entry("kind", "lifecycle")?;
                match ev {
                    LifecycleEvent::Boot {
                        schema_version: _,
                        mode,
                        run_id,
                        role,
                        aof_state,
                        replid,
                        repl_offset,
                        replid2,
                        second_replid_offset,
                        aof_base_file,
                        aof_incr_files,
                    } => {
                        map.serialize_entry("event", "boot")?;
                        map.serialize_entry("mode", mode)?;
                        map.serialize_entry("run_id", run_id)?;
                        map.serialize_entry("role", role)?;
                        map.serialize_entry("aof_state", aof_state)?;
                        map.serialize_entry("replid", replid)?;
                        map.serialize_entry("repl_offset", repl_offset)?;
                        map.serialize_entry("replid2", replid2)?;
                        map.serialize_entry("second_replid_offset", second_replid_offset)?;
                        map.serialize_entry("aof_base_file", aof_base_file)?;
                        map.serialize_entry("aof_incr_files", aof_incr_files)?;
                    }
                    LifecycleEvent::SnapshotFork {
                        purpose,
                        child_pid,
                        cut_seq,
                        repl_offset,
                        temp_file,
                        final_file,
                    } => {
                        map.serialize_entry("event", "snapshot_fork")?;
                        map.serialize_entry("purpose", purpose)?;
                        map.serialize_entry("child_pid", child_pid)?;
                        map.serialize_entry("cut_seq", cut_seq)?;
                        map.serialize_entry("repl_offset", repl_offset)?;
                        map.serialize_entry("temp_file", temp_file)?;
                        map.serialize_entry("final_file", final_file)?;
                    }
                    LifecycleEvent::RdbSave {
                        cut_seq,
                        temp_file,
                        filename,
                        req,
                        rdbflags,
                        repl_offset,
                        ok,
                    } => {
                        map.serialize_entry("event", "rdb_save")?;
                        map.serialize_entry("cut_seq", cut_seq)?;
                        map.serialize_entry("temp_file", temp_file)?;
                        map.serialize_entry("filename", filename)?;
                        map.serialize_entry("req", req)?;
                        map.serialize_entry("rdbflags", rdbflags)?;
                        map.serialize_entry("repl_offset", repl_offset)?;
                        map.serialize_entry("ok", ok)?;
                    }
                    LifecycleEvent::ForklessComplete {
                        target,
                        cut_seq,
                        temp_file,
                        final_file,
                        repl_offset,
                        ok,
                    } => {
                        map.serialize_entry("event", "forkless_complete")?;
                        map.serialize_entry("target", target)?;
                        map.serialize_entry("cut_seq", cut_seq)?;
                        map.serialize_entry("temp_file", temp_file)?;
                        map.serialize_entry("final_file", final_file)?;
                        map.serialize_entry("repl_offset", repl_offset)?;
                        map.serialize_entry("ok", ok)?;
                    }
                    LifecycleEvent::ReplSync {
                        primary_replid,
                        primary_initial_offset,
                        full_sync,
                    } => {
                        map.serialize_entry("event", "repl_sync")?;
                        map.serialize_entry("primary_replid", primary_replid)?;
                        map.serialize_entry("primary_initial_offset", primary_initial_offset)?;
                        map.serialize_entry("full_sync", full_sync)?;
                    }
                    LifecycleEvent::RoleChange {
                        role,
                        replid,
                        repl_offset,
                        replid2,
                        second_replid_offset,
                        primary_host,
                        primary_port,
                    } => {
                        map.serialize_entry("event", "role_change")?;
                        map.serialize_entry("role", role)?;
                        map.serialize_entry("replid", replid)?;
                        map.serialize_entry("repl_offset", repl_offset)?;
                        map.serialize_entry("replid2", replid2)?;
                        map.serialize_entry("second_replid_offset", second_replid_offset)?;
                        map.serialize_entry("primary_host", primary_host)?;
                        map.serialize_entry("primary_port", primary_port)?;
                    }
                    LifecycleEvent::ClusterConfig {
                        current_epoch,
                        config_epoch,
                        myself_id,
                        role,
                        primary_id,
                        owned_slots,
                        importing_slots,
                        exporting_slots,
                        use_bio,
                        do_fsync,
                    } => {
                        map.serialize_entry("event", "cluster_config")?;
                        map.serialize_entry("current_epoch", current_epoch)?;
                        map.serialize_entry("config_epoch", config_epoch)?;
                        map.serialize_entry("myself_id", myself_id)?;
                        map.serialize_entry("role", role)?;
                        map.serialize_entry("primary_id", primary_id)?;
                        map.serialize_entry("owned_slots", owned_slots)?;
                        map.serialize_entry("importing_slots", importing_slots)?;
                        map.serialize_entry("exporting_slots", exporting_slots)?;
                        map.serialize_entry("use_bio", use_bio)?;
                        map.serialize_entry("do_fsync", do_fsync)?;
                    }
                    LifecycleEvent::EventLoopState {
                        ae_registered_fds,
                        ae_high_priority_fds,
                        ae_maxfd,
                        ae_poll_wakeups,
                        clients_count,
                        clients_to_close,
                        clients_pending_read,
                        clients_pending_write,
                        blocked_clients,
                        tls_pending_list_len,
                    } => {
                        map.serialize_entry("event", "eventloop_state")?;
                        map.serialize_entry("ae_registered_fds", ae_registered_fds)?;
                        map.serialize_entry("ae_high_priority_fds", ae_high_priority_fds)?;
                        map.serialize_entry("ae_maxfd", ae_maxfd)?;
                        map.serialize_entry("ae_poll_wakeups", ae_poll_wakeups)?;
                        map.serialize_entry("clients_count", clients_count)?;
                        map.serialize_entry("clients_to_close", clients_to_close)?;
                        map.serialize_entry("clients_pending_read", clients_pending_read)?;
                        map.serialize_entry("clients_pending_write", clients_pending_write)?;
                        map.serialize_entry("blocked_clients", blocked_clients)?;
                        map.serialize_entry("tls_pending_list_len", tls_pending_list_len)?;
                    }
                }
            }
        }
        map.end()
    }
}

fn take_required_field<T, E>(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    name: &'static str,
) -> Result<T, E>
where
    T: for<'de> Deserialize<'de>,
    E: de::Error,
{
    let raw = obj
        .remove(name)
        .ok_or_else(|| de::Error::missing_field(name))?;
    serde_json::from_value(raw).map_err(de::Error::custom)
}

fn collect_unique_json_object<'de, A>(
    mut map: A,
) -> Result<serde_json::Map<String, serde_json::Value>, A::Error>
where
    A: MapAccess<'de>,
{
    let mut obj = serde_json::Map::new();
    while let Some((key, val)) = map.next_entry::<String, serde_json::Value>()? {
        if obj.contains_key(&key) {
            return Err(de::Error::custom(format!("duplicate field `{key}`")));
        }
        obj.insert(key, val);
    }
    Ok(obj)
}

impl<'de> Deserialize<'de> for NodeTraceRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NodeTraceVisitor;

        impl<'de> Visitor<'de> for NodeTraceVisitor {
            type Value = NodeTraceRecord;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a node_trace.jsonl JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let mut obj = collect_unique_json_object(map)?;
                let node_id: String = take_required_field(&mut obj, "node_id")?;
                let boot_id: u32 = take_required_field(&mut obj, "boot_id")?;
                let seq: u64 = take_required_field(&mut obj, "seq")?;
                let t_us: u64 = take_required_field(&mut obj, "t_us")?;
                let wall_ms: i64 = take_required_field(&mut obj, "wall_ms")?;
                let kind: String = take_required_field(&mut obj, "kind")?;

                let payload = match kind.as_str() {
                    "mutate" => {
                        let m: MutateRecord =
                            serde_json::from_value(serde_json::Value::Object(obj))
                                .map_err(de::Error::custom)?;
                        NodeTracePayload::Mutate(m)
                    }
                    "lifecycle" => {
                        let ev: LifecycleEvent =
                            serde_json::from_value(serde_json::Value::Object(obj))
                                .map_err(de::Error::custom)?;
                        NodeTracePayload::Lifecycle(ev)
                    }
                    other => {
                        return Err(de::Error::unknown_variant(other, &["mutate", "lifecycle"]));
                    }
                };

                Ok(NodeTraceRecord {
                    node_id,
                    boot_id,
                    seq,
                    t_us,
                    wall_ms,
                    payload,
                })
            }
        }

        deserializer.deserialize_map(NodeTraceVisitor)
    }
}

// ============================================================================
// 3. simdisk_history.jsonl & :19002 Control Protocol
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimDiskEventRecord {
    pub seq: u64,
    pub node_id: String,
    pub t_us: u64,
    pub submit_us: u64,
    pub phase: SimDiskPhase,
    pub op: SimDiskOp,
    pub inode: Option<u64>,
    pub dir_inode: Option<u64>,
    pub path: Option<String>,
    pub old_path: Option<String>,
    pub write_off: Option<u64>,
    pub write_len: Option<u64>,
    pub staged_size: Option<u64>,
    pub durable_size: Option<u64>,
    pub errno: i32,
    pub crash_id: Option<u32>,
    pub crash_policy: Option<CrashPolicy>,
    pub durable_files: Option<Vec<DurableFileEntry>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimDiskPhase {
    Held,
    Complete,
    Crash,
    FinalSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimDiskOp {
    Open,
    Read,
    Write,
    Pwrite,
    Truncate,
    Ftruncate,
    Fsync,
    Fdatasync,
    FsyncDir,
    Rename,
    Unlink,
    Mkdir,
    Rmdir,
    Stat,
    Fstat,
    Readdir,
    Access,
    Crash,
    FinalSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableFileEntry {
    pub path: String,
    pub inode: u64,
    pub size: u64,
    pub sha256: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Fault-rule payload installed on `simdisk_server` via `SimDiskCtrlCmd::SetFault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimDiskFaultRule {
    pub rule_id: u64,
    pub ops: Vec<DiskOpKind>,
    pub path_glob: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub skip_hits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hits: Option<u32>,
    #[serde(default)]
    pub hold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_min_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_max_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_errno: Option<InjectedErrno>,
    #[serde(default)]
    pub error_dirty_behavior: ErrorDirtyBehavior,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_write_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rng_seed: Option<u64>,
}

/// Line-delimited JSON control command accepted by `simdisk_server` (`:19002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum SimDiskCtrlCmd {
    SetFault {
        node_id: String,
        rule: SimDiskFaultRule,
    },
    ReleaseHolds {
        node_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<u64>,
        #[serde(default)]
        order: ReleaseOrder,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seed: Option<u64>,
    },
    ClearFaults {
        node_id: String,
    },
    SetCrashPolicy {
        node_id: String,
        policy: CrashPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seed: Option<u64>,
    },
    FenceCrash {
        node_id: String,
        incarnation_id: u32,
    },
    Finalize,
    Subscribe,
}

/// Line-delimited JSON control reply emitted by `simdisk_server` (`:19002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimDiskCtrlResp {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ============================================================================
// 4. side_effects.jsonl
// ============================================================================

/// Lossless asynchronous observer frame recorded in `side_effects.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideEffectRecord {
    pub seq: u64,
    pub recv_us: u64,
    pub observer_id: String,
    pub node_id: String,
    pub conn_id: String,
    pub kind: SideEffectKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SideEffectKind {
    Monitor {
        server_ts_raw: String,
        db: u32,
        client_addr: String,
        argv: Vec<ByteStr>,
    },
    KeyspaceNotify {
        db: u32,
        channel: ByteStr,
        key: ByteStr,
        event: ByteStr,
    },
    #[serde(rename = "pubsub")]
    PubSub {
        sub_kind: PubSubSubKind,
        pattern: Option<ByteStr>,
        channel: ByteStr,
        payload: ByteStr,
    },
    TrackingInvalidation {
        mode: TrackingInvalidationMode,
        flush: bool,
        keys: Option<Vec<ByteStr>>,
    },
    TrackingArm {
        mode: TrackingInvalidationMode,
        db: u32,
        keys: Vec<ByteStr>,
        prefixes: Vec<ByteStr>,
        #[serde(default)]
        noloop: bool,
        #[serde(default)]
        optin: bool,
    },
    #[serde(rename = "pubsub_subscribe_ack")]
    PubSubSubscribeAck {
        sub_kind: PubSubSubKind,
        target: ByteStr,
    },
    ObserverDisconnect {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PubSubSubKind {
    Message,
    Pmessage,
    Smessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackingInvalidationMode {
    Standard,
    Bcast,
}

impl Serialize for SideEffectRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("seq", &self.seq)?;
        map.serialize_entry("recv_us", &self.recv_us)?;
        map.serialize_entry("observer_id", &self.observer_id)?;
        map.serialize_entry("node_id", &self.node_id)?;
        map.serialize_entry("conn_id", &self.conn_id)?;
        match &self.kind {
            SideEffectKind::Monitor {
                server_ts_raw,
                db,
                client_addr,
                argv,
            } => {
                map.serialize_entry("kind", "monitor")?;
                map.serialize_entry("server_ts_raw", server_ts_raw)?;
                map.serialize_entry("db", db)?;
                map.serialize_entry("client_addr", client_addr)?;
                map.serialize_entry("argv", argv)?;
            }
            SideEffectKind::KeyspaceNotify {
                db,
                channel,
                key,
                event,
            } => {
                map.serialize_entry("kind", "keyspace_notify")?;
                map.serialize_entry("db", db)?;
                map.serialize_entry("channel", channel)?;
                map.serialize_entry("key", key)?;
                map.serialize_entry("event", event)?;
            }
            SideEffectKind::PubSub {
                sub_kind,
                pattern,
                channel,
                payload,
            } => {
                map.serialize_entry("kind", "pubsub")?;
                map.serialize_entry("sub_kind", sub_kind)?;
                map.serialize_entry("pattern", pattern)?;
                map.serialize_entry("channel", channel)?;
                map.serialize_entry("payload", payload)?;
            }
            SideEffectKind::TrackingInvalidation { mode, flush, keys } => {
                map.serialize_entry("kind", "tracking_invalidation")?;
                map.serialize_entry("mode", mode)?;
                map.serialize_entry("flush", flush)?;
                map.serialize_entry("keys", keys)?;
            }
            SideEffectKind::TrackingArm {
                mode,
                db,
                keys,
                prefixes,
                noloop,
                optin,
            } => {
                map.serialize_entry("kind", "tracking_arm")?;
                map.serialize_entry("mode", mode)?;
                map.serialize_entry("db", db)?;
                map.serialize_entry("keys", keys)?;
                map.serialize_entry("prefixes", prefixes)?;
                map.serialize_entry("noloop", noloop)?;
                map.serialize_entry("optin", optin)?;
            }
            SideEffectKind::PubSubSubscribeAck { sub_kind, target } => {
                map.serialize_entry("kind", "pubsub_subscribe_ack")?;
                map.serialize_entry("sub_kind", sub_kind)?;
                map.serialize_entry("target", target)?;
            }
            SideEffectKind::ObserverDisconnect { reason } => {
                map.serialize_entry("kind", "observer_disconnect")?;
                map.serialize_entry("reason", reason)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for SideEffectRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SideEffectVisitor;

        impl<'de> Visitor<'de> for SideEffectVisitor {
            type Value = SideEffectRecord;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a side_effects.jsonl JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let mut obj = collect_unique_json_object(map)?;
                let seq: u64 = take_required_field(&mut obj, "seq")?;
                let recv_us: u64 = take_required_field(&mut obj, "recv_us")?;
                let observer_id: String = take_required_field(&mut obj, "observer_id")?;
                let node_id: String = take_required_field(&mut obj, "node_id")?;
                let conn_id: String = take_required_field(&mut obj, "conn_id")?;
                let kind: SideEffectKind = serde_json::from_value(serde_json::Value::Object(obj))
                    .map_err(de::Error::custom)?;
                Ok(SideEffectRecord {
                    seq,
                    recv_us,
                    observer_id,
                    node_id,
                    conn_id,
                    kind,
                })
            }
        }

        deserializer.deserialize_map(SideEffectVisitor)
    }
}

// ============================================================================
// 5. node_samples.jsonl, supervisor_events.jsonl, simfaults_trace.jsonl, director_trace.jsonl
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSampleRecord {
    pub seq: u64,
    pub node_id: String,
    pub invoke_us: u64,
    pub t_us: u64,
    pub reachable: bool,
    pub error: Option<String>,
    pub fields: BTreeMap<String, String>,
}

/// Process lifecycle event logged by `simfaults_supervisor.c` to `supervisor_events.jsonl`.
///
/// Unsolicited `self_exit` (`exit_code != 0`) and `unexpected_signal` terminations carry
/// `expected: false` so `dst-oracle` corroborates every abnormal exit against injected faults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorEventRecord {
    pub t_us: u64,
    pub node_id: String,
    pub boot_id: u32,
    pub event: SupervisorEventKind,
    pub pid: u32,
    pub expected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorEventKind {
    BootSpawn,
    ScheduledCrash,
    SelfExit,
    UnexpectedSignal,
}

/// Fault-injection transition event logged by `libsimfaults_preload.c` to `simfaults_trace.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimFaultsTraceRecord {
    pub t_us: u64,
    pub node_id: String,
    pub event: SimFaultsEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<ClockTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_us: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_monotonic: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_accepted_tcp_fds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_connect_tcp_fds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoll_registered_fds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_accepts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_closes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_while_in_epoll_count: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimFaultsEventKind {
    ClockSet,
    ClockStep,
    ClockSkew,
    PauseEnter,
    PauseExit,
    PartitionApply,
    PartitionHeal,
    FdCloseWhileInEpoll,
    FdEpollSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectorTraceRecord {
    pub seq: u64,
    pub t_us: u64,
    pub event: DirectorEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atom_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectorEventKind {
    AtomArmed,
    AtomTriggered,
    AtomFired,
    AtomEnded,
    AtomExpired,
    AdminReply,
    QuiesceStart,
    QuiesceComplete,
}

// ============================================================================
// 6. protocol_events.jsonl (Lean 4 Formal Trace Projection Seam — valkey#5586)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableMechanism {
    AofFsync,
    AofFdatasync,
    AofManifestCommit,
    RdbSnapshot,
    CrashWriteback,
}

/// Abstract protocol transition projected into `protocol_events.jsonl` for Lean 4 trace checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProtocolEvent {
    ClientInvoke {
        t_us: u64,
        op_id: u64,
        attempt: u32,
        node_id: String,
        cmd: String,
        keys: Vec<ByteStr>,
    },
    PrimaryMutate {
        t_us: u64,
        node_id: String,
        boot_id: u32,
        seq: u64,
        op_id: Option<u64>,
        replid: String,
        repl_off: i64,
        db: i32,
        argv: Vec<ByteStr>,
    },
    LocalDurable {
        t_us: u64,
        node_id: String,
        mechanism: DurableMechanism,
        up_to_seq: u64,
        replid: Option<String>,
        up_to_repl_off: Option<i64>,
    },
    ReplicaSync {
        t_us: u64,
        node_id: String,
        boot_id: u32,
        primary_replid: String,
        initial_off: i64,
        full_sync: bool,
    },
    ReplicaApply {
        t_us: u64,
        node_id: String,
        boot_id: u32,
        seq: u64,
        replid: String,
        repl_off: i64,
    },
    ClientComplete {
        t_us: u64,
        op_id: u64,
        attempt: u32,
        node_id: String,
        outcome: ClientOutcome,
        reply: Option<RespValue>,
    },
    NodeCrash {
        t_us: u64,
        node_id: String,
        crash_id: u32,
        policy: CrashPolicy,
        durable_seq: u64,
    },
    NodeBoot {
        t_us: u64,
        node_id: String,
        boot_id: u32,
        role: NodeRole,
        replid: String,
        repl_off: i64,
    },
    RoleChange {
        t_us: u64,
        node_id: String,
        boot_id: u32,
        new_role: NodeRole,
        replid: String,
        replid2: String,
        second_replid_off: i64,
    },
}
