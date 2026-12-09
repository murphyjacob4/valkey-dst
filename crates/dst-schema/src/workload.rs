// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Complete `workload.json` input specification (`schema_version: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSpec {
    pub schema_version: u32,
    pub seed: u64,
    pub suite: String,
    pub timing: WorkloadTiming,
    pub nodes: Vec<ClientNodeEndpoint>,
    pub bootstrap: BootstrapSpec,
    pub preload: PreloadSpec,
    pub redirect_policy: RedirectPolicy,
    pub preexec_error_rules: PreExecErrorRules,
    pub keyspaces: Vec<KeyspaceSpec>,
    pub value_generators: BTreeMap<String, ValueGenSpec>,
    pub command_templates: Vec<CommandTemplate>,
    pub worker_pools: Vec<WorkerPoolSpec>,
    pub observer_pools: Vec<ObserverPoolSpec>,
    /// Optional client-side TLS configuration (CA certificate and optional mTLS identity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ClientTlsSpec>,
    /// Optional adversarial raw-TCP TLS fault attacker pools targeting server `tls_port`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_fault_pools: Vec<TlsFaultPoolSpec>,
    /// Optional recorded per-worker operation scripts used by `dst-minimise` when
    /// shrinking concrete client operations. `None` during normal generative runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_worker_ops: Option<Vec<ExplicitWorkerScript>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadTiming {
    pub start_ms: u64,
    pub fault_start_ms: u64,
    pub fault_stop_ms: u64,
    pub stop_time_ms: u64,
    pub drain_lead_ms: u64,
    pub op_timeout_ms: u64,
    pub no_quiesce: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientNodeEndpoint {
    pub node_id: String,
    pub ip: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_port: Option<u16>,
    pub role_hint: NodeRoleHint,
}

/// Client-side TLS configuration for `rustls` worker connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTlsSpec {
    pub ca_cert_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_path: Option<String>,
    /// Optional SNI / server certificate verification name; when omitted, verified against
    /// the target endpoint IP address (via IP SAN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

/// Adversarial raw-TCP fault mode exercised against a Valkey server's `tls-port`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsFaultKind {
    ImmediateFin,
    PartialClientHelloFin,
    PartialClientHelloStall,
    CorruptRecord,
    PlaintextOnTlsPort,
    FatalAlertMidHandshake,
}

/// Raw-TCP adversarial TLS fault pool driven deterministically by `sim-client`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFaultPoolSpec {
    pub pool_id: String,
    pub count: u32,
    pub target: EndpointSelector,
    pub pacing_us: RangeU64,
    pub modes: Vec<TlsFaultKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall_ms: Option<RangeU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRoleHint {
    Primary,
    Replica,
    ClusterMember,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSpec {
    pub ready_timeout_ms: u64,
    pub wait_repl_connected: bool,
    pub wait_cluster_ok: bool,
    pub init_commands: Vec<InitCmdSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitCmdSpec {
    pub target: EndpointSelector,
    pub argv: Vec<String>,
    pub reapply_on_run_id_change: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EndpointSelector {
    Node { node_id: String },
    Role { role: NodeRoleHint },
    AllNodes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreloadSpec {
    pub enabled: bool,
    pub target_node: String,
    pub db: u32,
    pub key_prefix: String,
    pub key_count: u32,
    pub hash_tag_mode: PreloadHashTagMode,
    pub value_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_bgrewriteaof_min_bytes: Option<u64>,
    pub stop_on_oom: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreloadHashTagMode {
    None,
    UniformSlots { slot_buckets: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectPolicy {
    pub mode: RedirectMode,
    pub max_hops: u8,
    pub update_slot_table_on_moved: bool,
    pub send_readonly_on_replica: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectMode {
    None,
    FollowMovedAsk,
}

/// Declarative rules classifying operational/admission RESP error prefixes as pre-execution
/// rejections (`outcome = "failed"`, guaranteed zero dataset mutations).
///
/// Semantic command errors such as `-WRONGTYPE` and `-ERR` on single commands are
/// deliberately excluded so they classify as `outcome = "ok"` with full `RespValue::Error`
/// replies and have their error preconditions checked against `KvModel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreExecErrorRules {
    /// RESP error prefixes emitted inside `processCommand()` / `execCommand()` strictly
    /// before invoking `c->cmd->proc` for all commands (including Lua `EVAL` and `MULTI`).
    pub process_command_codes: Vec<String>,
    /// Additional operational RESP error prefixes guaranteed to be pre-mutation only on
    /// single non-script commands (`cmd` not in `EVAL*`, `FCALL*`, `MULTI`).
    pub single_command_codes: Vec<String>,
}

impl Default for PreExecErrorRules {
    fn default() -> Self {
        Self::default_v1()
    }
}

impl PreExecErrorRules {
    pub fn default_v1() -> Self {
        Self {
            process_command_codes: vec![
                "LOADING".into(),
                "READONLY".into(),
                "MASTERDOWN".into(),
                "MOVED".into(),
                "ASK".into(),
                "TRYAGAIN".into(),
                "CROSSSLOT".into(),
                "CLUSTERDOWN".into(),
                "NOREPLICAS".into(),
                "MISCONF".into(),
                "BUSY".into(),
                "EXECABORT".into(),
                "NOSCRIPT".into(),
                "NOPERM".into(),
                "NOAUTH".into(),
                "WRONGPASS".into(),
                "UNBLOCKED".into(),
            ],
            single_command_codes: vec!["OOM".into()],
        }
    }

    pub fn is_script_or_tx_command(cmd: &[u8]) -> bool {
        cmd.eq_ignore_ascii_case(b"EVAL")
            || cmd.eq_ignore_ascii_case(b"EVALSHA")
            || cmd.eq_ignore_ascii_case(b"EVAL_RO")
            || cmd.eq_ignore_ascii_case(b"EVALSHA_RO")
            || cmd.eq_ignore_ascii_case(b"FCALL")
            || cmd.eq_ignore_ascii_case(b"FCALL_RO")
            || cmd.eq_ignore_ascii_case(b"MULTI")
    }

    pub fn is_preexec_rejection(&self, cmd: &[u8], error_code: &str) -> bool {
        if self.process_command_codes.iter().any(|c| c == error_code) {
            return true;
        }
        !Self::is_script_or_tx_command(cmd)
            && self.single_command_codes.iter().any(|c| c == error_code)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyspaceSpec {
    pub id: String,
    pub data_type: KeyDataType,
    pub prefix: String,
    pub count: u32,
    pub hot_key_bias_pct: u8,
    pub slot_spec: KeySlotSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyDataType {
    String,
    IntCounter,
    List,
    Hash,
    Set,
    ZSet,
    Stream,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeySlotSpec {
    Untagged,
    HashTaggedSlots { slots: Vec<u16> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueGenSpec {
    TaggedAscii {
        min_bytes: u32,
        max_bytes: u32,
    },
    IntRange {
        min: i64,
        max: i64,
    },
    FixedDecimal {
        min_scaled: i64,
        max_scaled: i64,
        scale: u32,
    },
    EnumSet {
        values: Vec<String>,
    },
    /// Deterministic binary-hostile byte payloads (`\0`, `\r\n`, `$`, `*`, `:`, `-`, `+`,
    /// `"`, `\`, `0x80..=0xFF`, and empty `""` when `min_bytes == 0`).
    Binary {
        min_bytes: u32,
        max_bytes: u32,
    },
    /// Large deterministic bulk payloads (e.g. 64KB..128KB) mixing repeated runs and
    /// high-entropy segments to exercise `PROTO_IOBUF_LEN`, `readToQueryBuf`, `SSL_write`
    /// `WANT_WRITE`, and incremental fsync.
    LargeBulk {
        min_bytes: u32,
        max_bytes: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandTemplate {
    pub id: String,
    pub mode: TemplateMode,
    pub mutates_state_hint: bool,
    pub pipeline_eligible: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<ArgExpr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub watch_keys: Vec<ArgExpr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_commands: Vec<Vec<ArgExpr>>,
}

/// Sentinel literal in `TemplateMode::DumpRestore` `sub_commands[1]` replaced at runtime
/// with the raw RDB payload bytes returned by `sub_commands[0]` (`DUMP`).
pub const DUMP_PAYLOAD_PLACEHOLDER: &str = "__DUMP_PAYLOAD__";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateMode {
    Single,
    MultiExec,
    DumpRestore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArgExpr {
    Lit {
        val: String,
    },
    Key {
        keyspace: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        same_slot_as: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        distinct_from: Option<String>,
    },
    KeyList {
        keyspace: String,
        min_count: u8,
        max_count: u8,
        same_slot: bool,
    },
    Val {
        gen: String,
    },
    PairList {
        first: Box<ArgExpr>,
        second: Box<ArgExpr>,
        min_pairs: u8,
        max_pairs: u8,
    },
    Int {
        min: i64,
        max: i64,
    },
    Field {
        prefix: String,
        count: u32,
    },
    /// Evaluates deterministically to `<prefix>:<worker_id>:<op_seq>` (strictly monotonic per worker).
    Seq {
        prefix: String,
    },
    /// Evaluates deterministically to a recently observed `XADD` stream entry ID for the bound key
    /// `bind` (on the current DB), or `fallback` when no `XADD` ID has been recorded yet.
    RecentStreamId {
        bind: String,
        fallback: String,
    },
    OtherDb,
}

/// Optional multi-user ACL authentication credentials (`AUTH <username> <password>`)
/// sent during worker connection handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerAuthSpec {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPoolSpec {
    pub pool_id: String,
    pub count: u32,
    pub target: WorkerTargetPolicy,
    pub protocol: RespProtocolVersion,
    pub tracking: ClientTrackingMode,
    pub dbs: Vec<u32>,
    pub db_switch_prob_pct: u8,
    pub pacing_us: RangeU64,
    pub pipeline: PipelineSpec,
    pub abrupt_disconnect: AbruptDisconnectSpec,
    /// Optional per-pool operation timeout in milliseconds overriding `timing.op_timeout_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_timeout_ms: Option<u64>,
    /// Optional per-pool ACL authentication credentials sent during connection handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<WorkerAuthSpec>,
    /// When `true`, workers connect to the target node's `tls_port` using `WorkloadSpec::tls`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_tls: bool,
    /// Optional dynamic `MULTI/EXEC` composition over eligible weighted `Single` templates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_multi: Option<DynamicMultiSpec>,
    /// Optional dynamic `EVAL` / `EVAL_RO` composition over eligible weighted `Single` templates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_eval: Option<DynamicEvalSpec>,
    /// Optional adversarial wire framing (chunked/1-byte fragmented writes and inline text protocol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_framing: Option<WireFramingSpec>,
    /// Optional slow-reader backpressure deferring socket reads (`POLLIN`) after read commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow_reader: Option<SlowReaderSpec>,
    /// Optional time-windowed traffic phases overriding pacing and pipelining across waves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic_phases: Vec<TrafficPhaseSpec>,
    /// Optional stateful multi-step cursor (`SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`) and stream
    /// (`XPENDING` -> `XCLAIM` -> `XACK`) workflows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful_workflow: Option<StatefulWorkflowSpec>,
    pub weights: Vec<TemplateWeight>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerTargetPolicy {
    FixedNode { node_id: String },
    Role { role: NodeRoleHint },
    ClusterSlotMap { seed_nodes: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RespProtocolVersion {
    Resp2,
    Resp3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientTrackingMode {
    Off,
    Standard,
    Bcast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeU64 {
    pub min: u64,
    pub max: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineSpec {
    pub prob_pct: u8,
    pub min_depth: u8,
    pub max_depth: u8,
}

/// Configuration for dynamically composing arbitrary weighted `Single` commands into
/// ad-hoc `MULTI/EXEC` (optionally `WATCH`-prefixed) transactions at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicMultiSpec {
    pub prob_pct: u8,
    pub min_cmds: u8,
    pub max_cmds: u8,
    pub watch_prob_pct: u8,
    #[serde(default)]
    pub allow_blocking_cmds: bool,
}

/// Configuration for dynamically composing arbitrary weighted `Single` commands into
/// ad-hoc `EVAL` (`server.pcall` / `server.call`) or `EVAL_RO` Lua scripts at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicEvalSpec {
    pub prob_pct: u8,
    pub min_cmds: u8,
    pub max_cmds: u8,
    pub pcall_prob_pct: u8,
    pub ro_prob_pct: u8,
    #[serde(default)]
    pub allow_blocking_cmds: bool,
}

/// Configuration for adversarial client-side wire framing (fragmented chunked writes
/// and inline text protocol encoding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireFramingSpec {
    pub fragment_prob_pct: u8,
    pub min_chunk_bytes: u16,
    pub max_chunk_bytes: u16,
    pub inter_chunk_delay_us: RangeU64,
    pub inline_prob_pct: u8,
}

/// Configuration for slow-reader backpressure deferring socket `POLLIN` reads after
/// issuing read commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlowReaderSpec {
    pub pause_prob_pct: u8,
    pub pause_duration_us: RangeU64,
}

/// Time-windowed traffic phase overriding base `pacing_us` and `pipeline` settings
/// relative to `timing.start_ms` (`[start_offset_ms, end_offset_ms)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficPhaseSpec {
    pub start_offset_ms: u64,
    pub end_offset_ms: u64,
    pub pacing_us: RangeU64,
    pub pipeline: PipelineSpec,
}

/// Configuration for stateful multi-step cursor (`SCAN`/`HSCAN`/`SSCAN`/`ZSCAN`) and
/// stream PEL (`XPENDING` -> `XCLAIM` -> `XACK`) client workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatefulWorkflowSpec {
    pub scan_prob_pct: u8,
    pub stream_claim_prob_pct: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbruptDisconnectSpec {
    pub prob_pct: u8,
    pub mechanism: DisconnectMechanism,
    pub delay_after_send_us: RangeU64,
}

/// Client socket teardown mechanism under Shadow v3.3.0.
///
/// Only normal `FIN` close (`CloseFin`) is supported on client sockets because Shadow v3.3.0
/// does not implement `SO_LINGER` TCP `RST` teardown; `ECONNRESET` faults are injected via
/// `PartitionDropMode::RejectEconnreset` in `libsimfaults_preload.so`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisconnectMechanism {
    CloseFin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateWeight {
    pub template_id: String,
    pub weight: u32,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObserverPoolSpec {
    Monitor {
        observer_id: String,
        target: EndpointSelector,
    },
    PubSub {
        observer_id: String,
        target: EndpointSelector,
        protocol: RespProtocolVersion,
        patterns: Vec<String>,
        channels: Vec<String>,
        sharded_channels: Vec<String>,
    },
    TrackingProbe {
        observer_id: String,
        target: EndpointSelector,
        mode: ClientTrackingMode,
        arm_interval_ms: u64,
        probe_keyspaces: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        prefixes: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        noloop: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        optin: bool,
    },
    ScanPttlReader {
        observer_id: String,
        target: EndpointSelector,
        dbs: Vec<u32>,
        interval_ms: u64,
        count_hint: u32,
    },
    InfoSampler {
        observer_id: String,
        target: EndpointSelector,
        interval_ms: u64,
        sections: Vec<String>,
    },
}

impl ObserverPoolSpec {
    pub fn observer_id(&self) -> &str {
        match self {
            Self::Monitor { observer_id, .. }
            | Self::PubSub { observer_id, .. }
            | Self::TrackingProbe { observer_id, .. }
            | Self::ScanPttlReader { observer_id, .. }
            | Self::InfoSampler { observer_id, .. } => observer_id,
        }
    }

    pub fn target(&self) -> &EndpointSelector {
        match self {
            Self::Monitor { target, .. }
            | Self::PubSub { target, .. }
            | Self::TrackingProbe { target, .. }
            | Self::ScanPttlReader { target, .. }
            | Self::InfoSampler { target, .. } => target,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplicitWorkerScript {
    pub worker_id: u32,
    pub target_node: String,
    pub protocol: RespProtocolVersion,
    pub tracking: ClientTrackingMode,
    pub steps: Vec<ExplicitOpStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExplicitOpStep {
    WaitUntilUs {
        t_us: u64,
    },
    SelectDb {
        db: u32,
    },
    Single {
        argv: Vec<String>,
        mutates_hint: bool,
    },
    Pipeline {
        commands: Vec<Vec<String>>,
        mutates_hints: Vec<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        abrupt_close: Option<DisconnectMechanism>,
    },
    MultiExec {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watch_keys: Vec<String>,
        sub_commands: Vec<Vec<String>>,
    },
}
