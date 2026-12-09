// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use dst_schema::*;

pub const SAMPLE_WORKLOAD_JSON: &str = r#"{
  "schema_version": 1,
  "seed": 1001,
  "suite": "replication_persistence",
  "timing": {
    "start_ms": 2000,
    "fault_start_ms": 5000,
    "fault_stop_ms": 15000,
    "stop_time_ms": 23000,
    "drain_lead_ms": 800,
    "op_timeout_ms": 3000,
    "no_quiesce": false
  },
  "nodes": [
    { "node_id": "n1", "ip": "11.0.0.1", "port": 6379, "role_hint": "primary" },
    { "node_id": "n2", "ip": "11.0.0.2", "port": 6379, "role_hint": "replica" }
  ],
  "bootstrap": {
    "ready_timeout_ms": 4000,
    "wait_repl_connected": true,
    "wait_cluster_ok": false,
    "init_commands": [
      {
        "target": { "kind": "role", "role": "primary" },
        "argv": ["DEBUG", "client-enforce-reply-list", "1"],
        "reapply_on_run_id_change": true
      },
      {
        "target": { "kind": "role", "role": "primary" },
        "argv": ["CONFIG", "SET", "busy-reply-threshold", "50"],
        "reapply_on_run_id_change": true
      }
    ]
  },
  "preload": {
    "enabled": true,
    "target_node": "n1",
    "db": 0,
    "key_prefix": "p:",
    "key_count": 128,
    "hash_tag_mode": { "mode": "none" },
    "value_bytes": 512,
    "trigger_bgrewriteaof_min_bytes": 65536,
    "stop_on_oom": true
  },
  "redirect_policy": {
    "mode": "none",
    "max_hops": 0,
    "update_slot_table_on_moved": false,
    "send_readonly_on_replica": false
  },
  "preexec_error_rules": {
    "process_command_codes": [
      "LOADING", "READONLY", "MASTERDOWN", "MOVED", "ASK", "TRYAGAIN",
      "CROSSSLOT", "CLUSTERDOWN", "NOREPLICAS", "MISCONF", "BUSY",
      "EXECABORT", "NOSCRIPT", "NOPERM", "NOAUTH", "WRONGPASS", "UNBLOCKED"
    ],
    "single_command_codes": ["OOM"]
  },
  "keyspaces": [
    { "id": "str_hot", "data_type": "string", "prefix": "k:", "count": 8, "hot_key_bias_pct": 35, "slot_spec": { "mode": "untagged" } },
    { "id": "hash_doc", "data_type": "hash", "prefix": "h:", "count": 4, "hot_key_bias_pct": 20, "slot_spec": { "mode": "untagged" } },
    { "id": "list_q", "data_type": "list", "prefix": "l:", "count": 4, "hot_key_bias_pct": 20, "slot_spec": { "mode": "untagged" } }
  ],
  "value_generators": {
    "tagged_val": { "kind": "tagged_ascii", "min_bytes": 16, "max_bytes": 256 }
  },
  "command_templates": [
    {
      "id": "set_px",
      "mode": "single",
      "mutates_state_hint": true,
      "pipeline_eligible": true,
      "argv": [
        { "kind": "lit", "val": "SET" },
        { "kind": "key", "keyspace": "str_hot" },
        { "kind": "val", "gen": "tagged_val" },
        { "kind": "lit", "val": "PX" },
        { "kind": "int", "min": 100, "max": 2500 }
      ]
    },
    {
      "id": "mget_var",
      "mode": "single",
      "mutates_state_hint": false,
      "pipeline_eligible": true,
      "argv": [
        { "kind": "lit", "val": "MGET" },
        { "kind": "key_list", "keyspace": "str_hot", "min_count": 1, "max_count": 5, "same_slot": false }
      ]
    },
    {
      "id": "hset_multi",
      "mode": "single",
      "mutates_state_hint": true,
      "pipeline_eligible": true,
      "argv": [
        { "kind": "lit", "val": "HSET" },
        { "kind": "key", "keyspace": "hash_doc" },
        {
          "kind": "pair_list",
          "first": { "kind": "field", "prefix": "f", "count": 6 },
          "second": { "kind": "val", "gen": "tagged_val" },
          "min_pairs": 1,
          "max_pairs": 3
        }
      ]
    },
    {
      "id": "tx_push_and_set",
      "mode": "multi_exec",
      "mutates_state_hint": true,
      "pipeline_eligible": false,
      "sub_commands": [
        [
          { "kind": "lit", "val": "LPUSH" },
          { "kind": "key", "keyspace": "list_q" },
          { "kind": "val", "gen": "tagged_val" }
        ],
        [
          { "kind": "lit", "val": "SET" },
          { "kind": "key", "keyspace": "str_hot" },
          { "kind": "val", "gen": "tagged_val" }
        ]
      ]
    },
    {
      "id": "waitaof_barrier",
      "mode": "single",
      "mutates_state_hint": false,
      "pipeline_eligible": false,
      "argv": [
        { "kind": "lit", "val": "WAITAOF" },
        { "kind": "lit", "val": "1" },
        { "kind": "lit", "val": "1" },
        { "kind": "int", "min": 50, "max": 250 }
      ]
    }
  ],
  "worker_pools": [
    {
      "pool_id": "rw_primary",
      "count": 3,
      "target": { "kind": "fixed_node", "node_id": "n1" },
      "protocol": "resp3",
      "tracking": "standard",
      "dbs": [0, 1],
      "db_switch_prob_pct": 15,
      "pacing_us": { "min": 15000, "max": 35000 },
      "pipeline": { "prob_pct": 30, "min_depth": 2, "max_depth": 8 },
      "abrupt_disconnect": { "prob_pct": 5, "mechanism": "close_fin", "delay_after_send_us": { "min": 0, "max": 20000 } },
      "weights": [
        { "template_id": "set_px", "weight": 8 },
        { "template_id": "mget_var", "weight": 5 },
        { "template_id": "hset_multi", "weight": 4 },
        { "template_id": "tx_push_and_set", "weight": 3 },
        { "template_id": "waitaof_barrier", "weight": 2 }
      ]
    },
    {
      "pool_id": "ro_replica",
      "count": 2,
      "target": { "kind": "fixed_node", "node_id": "n2" },
      "protocol": "resp2",
      "tracking": "off",
      "dbs": [0, 1],
      "db_switch_prob_pct": 15,
      "pacing_us": { "min": 15000, "max": 35000 },
      "pipeline": { "prob_pct": 20, "min_depth": 2, "max_depth": 4 },
      "abrupt_disconnect": { "prob_pct": 0, "mechanism": "close_fin", "delay_after_send_us": { "min": 0, "max": 0 } },
      "weights": [
        { "template_id": "mget_var", "weight": 10 }
      ]
    }
  ],
  "observer_pools": [
    { "kind": "monitor", "observer_id": "mon_n1", "target": { "kind": "node", "node_id": "n1" } },
    {
      "kind": "pub_sub",
      "observer_id": "psub_n1",
      "target": { "kind": "node", "node_id": "n1" },
      "protocol": "resp3",
      "patterns": ["__keyspace@*__:*", "__keyevent@*__:*"],
      "channels": [],
      "sharded_channels": []
    },
    {
      "kind": "scan_pttl_reader",
      "observer_id": "scan_all",
      "target": { "kind": "all_nodes" },
      "dbs": [0, 1],
      "interval_ms": 250,
      "count_hint": 32
    },
    {
      "kind": "info_sampler",
      "observer_id": "info_all",
      "target": { "kind": "all_nodes" },
      "interval_ms": 100,
      "sections": ["server", "replication", "persistence", "stats", "memory", "debug"]
    }
  ]
}"#;

pub const SAMPLE_SCHEDULE_JSON: &str = r#"{
  "schema_version": 1,
  "seed": 1001,
  "scenario": "replication_compose",
  "topology": {
    "mode": "replication",
    "switch_latency_us": 1000,
    "simdisk": { "ip": "11.0.0.100", "data_port": 19001, "ctrl_port": 19002 },
    "client_ip": "11.0.0.10",
    "nodes": [
      {
        "node_id": "n1",
        "ip": "11.0.0.1",
        "port": 6379,
        "bandwidth_mbps": 1000,
        "initial_role": "primary",
        "simdisk_enabled": true,
        "auto_restart_ms": 1000,
        "valkey_config": {
          "appendonly": ["yes"],
          "appendfsync": ["always"],
          "aof-use-rdb-preamble": ["yes"],
          "io-threads": ["2"],
          "io-threads-do-reads": ["yes"],
          "forkless-infrastructure-enabled": ["yes"],
          "forkless-policy": ["prefer-forkless"],
          "notify-keyspace-events": ["KEA"],
          "repl-diskless-sync": ["yes"],
          "repl-diskless-sync-delay": ["0"],
          "save": [""]
        }
      },
      {
        "node_id": "n2",
        "ip": "11.0.0.2",
        "port": 6379,
        "bandwidth_mbps": 1000,
        "initial_role": "replica",
        "initial_primary_node": "n1",
        "simdisk_enabled": true,
        "auto_restart_ms": 1000,
        "valkey_config": {
          "appendonly": ["no"],
          "replica-serve-stale-data": ["yes"],
          "save": [""]
        }
      }
    ]
  },
  "quiesce": {
    "fault_start_ms": 5000,
    "fault_stop_ms": 15000,
    "settle_ms": 1800,
    "quiesce_lead_ms": 300,
    "liveness_bound_ms": 5000,
    "liveness_sustain_ms": 2000,
    "stop_time_ms": 23000,
    "no_quiesce": false
  },
  "expected_violations": [],
  "sometimes_assertions": [
    { "id": "crash_while_fsync_held", "min_hits_per_100_seeds": 10 },
    { "id": "asymmetric_partition_healed", "min_hits_per_100_seeds": 15 }
  ],
  "atoms": [
    {
      "id": 1,
      "rng_seed": 7192837465102938471,
      "trigger": { "kind": "time", "at_ms": 5400 },
      "window": { "after_ms": 5000, "until_ms": 14000, "delay_ms": 0 },
      "action": {
        "kind": "disk_stall",
        "target": { "select": "node", "node_id": "n1" },
        "ops": ["fsync", "fdatasync"],
        "path_glob": "appendonlydir/*.incr.aof",
        "release_ms": 900,
        "release_order": "lifo",
        "permanent": false
      }
    },
    {
      "id": 2,
      "rng_seed": 3391827364551029383,
      "trigger": {
        "kind": "disk_event",
        "node": { "select": "node", "node_id": "n1" },
        "ops": ["fsync", "fdatasync"],
        "path_glob": "appendonlydir/*.incr.aof",
        "phase": "held"
      },
      "window": { "after_ms": 5400, "until_ms": 12500, "delay_ms": 40 },
      "action": {
        "kind": "crash",
        "target": { "select": "node", "node_id": "n1" },
        "crash_policy": "unsynced_prefix",
        "restart_after_ms": 600
      }
    },
    {
      "id": 3,
      "rng_seed": 9012837461928374615,
      "trigger": { "kind": "atom_chain", "ref_id": 2, "on": "end" },
      "window": { "after_ms": 6000, "until_ms": 13000, "delay_ms": 100 },
      "action": {
        "kind": "network_partition",
        "links": [
          {
            "src": { "kind": "node", "node_id": "n1" },
            "dst": { "kind": "node", "node_id": "n2" },
            "direction": "outbound_only",
            "port_filter": { "kind": "data_port" },
            "mode": "blackhole"
          }
        ],
        "duration_ms": 1200
      }
    },
    {
      "id": 4,
      "rng_seed": 5519283746501928377,
      "trigger": { "kind": "atom_chain", "ref_id": 3, "on": "end" },
      "window": { "after_ms": 7200, "until_ms": 13000, "delay_ms": 50 },
      "action": {
        "kind": "valkey_admin",
        "target": { "select": "node", "node_id": "n1" },
        "settle_sensitive": true,
        "bind_to_current_run_id": true,
        "pipeline": [
          ["CONFIG", "SET", "appendfsync", "everysec"],
          ["CONFIG", "SET", "appendfsync", "always"]
        ]
      }
    }
  ]
}"#;

#[test]
fn canonical_env_vars_use_valkey_dst_prefix() {
    assert_eq!(ENV_NODE_ID, "VALKEY_DST_NODE_ID");
    assert_eq!(ENV_BOOT_ID, "VALKEY_DST_BOOT_ID");
    assert_eq!(ENV_TRACE_FILE, "VALKEY_DST_TRACE_FILE");
    assert_eq!(ENV_PLANTED_BUG, "VALKEY_DST_PLANTED_BUG");
    assert_eq!(SHADOW_EPOCH_US, 946_684_800_000_000);
}

#[test]
fn workload_and_schedule_examples_roundtrip_and_validate() {
    let w: WorkloadSpec = serde_json::from_str(SAMPLE_WORKLOAD_JSON).unwrap();
    let s: FaultSchedule = serde_json::from_str(SAMPLE_SCHEDULE_JSON).unwrap();

    assert_eq!(w.preexec_error_rules, PreExecErrorRules::default_v1());
    assert_eq!(
        s.topology.nodes[0].valkey_config.get("save"),
        Some(&vec![String::new()])
    );

    validate_workload(&w).unwrap();
    validate_schedule(&s).unwrap();
    validate_pair(&w, &s).unwrap();

    let w_json = serde_json::to_string_pretty(&w).unwrap();
    let s_json = serde_json::to_string_pretty(&s).unwrap();
    let w2: WorkloadSpec = serde_json::from_str(&w_json).unwrap();
    let s2: FaultSchedule = serde_json::from_str(&s_json).unwrap();
    assert_eq!(w, w2);
    assert_eq!(s, s2);
}

#[test]
fn preexec_error_rules_default_v1_excludes_semantic_errors_and_guards_scripts() {
    let rules = PreExecErrorRules::default_v1();

    // Operational rejections classify as pre-exec on every command, including EVAL and MULTI.
    assert!(rules.is_preexec_rejection(b"SET", "LOADING"));
    assert!(rules.is_preexec_rejection(b"EVAL", "MOVED"));
    assert!(rules.is_preexec_rejection(b"MULTI", "EXECABORT"));
    assert!(rules.is_preexec_rejection(b"WAITAOF", "UNBLOCKED"));

    // OOM is pre-exec on single commands, but NOT on EVAL/FCALL/MULTI (partial mutations possible).
    assert!(rules.is_preexec_rejection(b"SET", "OOM"));
    assert!(!rules.is_preexec_rejection(b"EVAL", "OOM"));
    assert!(!rules.is_preexec_rejection(b"evalsha", "OOM"));
    assert!(!rules.is_preexec_rejection(b"FCALL", "OOM"));
    assert!(!rules.is_preexec_rejection(b"MULTI", "OOM"));

    // WRONGTYPE and ERR on single commands must NOT match preexec_error_rules so KvModel
    // validates semantic error preconditions under outcome="ok".
    assert!(!rules.is_preexec_rejection(b"LPUSH", "WRONGTYPE"));
    assert!(!rules.is_preexec_rejection(b"INCR", "ERR"));
}

#[test]
fn disconnect_mechanism_rejects_linger_rst_and_crash_policy_supports_sabotage() {
    assert_eq!(
        serde_json::from_str::<DisconnectMechanism>(r#""close_fin""#).unwrap(),
        DisconnectMechanism::CloseFin
    );
    assert!(serde_json::from_str::<DisconnectMechanism>(r#""linger_rst""#).is_err());

    let sabotage = CrashPolicy::SabotageDropDurableBytes { max_bytes: 128 };
    let sab_json = serde_json::to_string(&sabotage).unwrap();
    assert_eq!(
        sab_json,
        r#"{"sabotage_drop_durable_bytes":{"max_bytes":128}}"#
    );
    assert_eq!(
        serde_json::from_str::<CrashPolicy>(&sab_json).unwrap(),
        sabotage
    );
    assert!(serde_json::from_str::<CrashPolicy>(
        r#"{"sabotage_drop_durable_bytes":{"max_bytes":128,"extra":1}}"#
    )
    .is_err());
}

#[test]
fn client_history_jsonl_examples_roundtrip_and_deny_unknown_fields() {
    let lines = [
        r#"{"op_id":1,"attempt":1,"worker_id":0,"pipe_id":null,"target_node":"n1","conn_id":"c1","wire_seq":3,"slot":12182,"db":0,"cmd":"SET","args":["k:0","v:1:0:0:9aBcDeFgHiJk","PX","500"],"sub_ops":null,"outcome":"ok","error":null,"reply":{"type":"status","val":"OK"},"invoke_us":5012000,"complete_us":5014000,"disconnect_us":null}"#,
        r#"{"op_id":2,"attempt":1,"worker_id":0,"pipe_id":2,"target_node":"n1","conn_id":"c1","wire_seq":4,"slot":12182,"db":0,"cmd":"GET","args":["k:0"],"sub_ops":null,"outcome":"ok","error":null,"reply":{"type":"bulk","val":"v:1:0:0:9aBcDeFgHiJk"},"invoke_us":5030000,"complete_us":5032000,"disconnect_us":null}"#,
        r#"{"op_id":3,"attempt":1,"worker_id":0,"pipe_id":2,"target_node":"n1","conn_id":"c1","wire_seq":5,"slot":4109,"db":0,"cmd":"SET","args":["k:1","v:3:0:0:XyZ123456789"],"sub_ops":null,"outcome":"unknown","error":"eof","reply":null,"invoke_us":5030000,"complete_us":null,"disconnect_us":5441000}"#,
        r#"{"op_id":4,"attempt":1,"worker_id":1,"pipe_id":null,"target_node":"n1","conn_id":"c5","wire_seq":7,"slot":null,"db":0,"cmd":"MULTI","args":[],"sub_ops":[{"wire_seq":5,"cmd":"LPUSH","args":["l:0","v:4:1:0:aaBBccDD"],"slot":8912,"queue_reply":{"type":"status","val":"QUEUED"}},{"wire_seq":6,"cmd":"INCR","args":["k:0"],"slot":12182,"queue_reply":{"type":"status","val":"QUEUED"}}],"outcome":"ok","error":null,"reply":{"type":"array","elements":[{"type":"int","val":1},{"type":"error","code":"ERR","val":"ERR value is not an integer or out of range"}]},"invoke_us":6120000,"complete_us":6122000,"disconnect_us":null}"#,
        r#"{"op_id":5,"attempt":1,"worker_id":2,"pipe_id":null,"target_node":"n1","conn_id":"c8","wire_seq":2,"slot":5798,"db":0,"cmd":"SET","args":["{06S}:k:2","v:5:2:0:pQrStUvW"],"sub_ops":null,"outcome":"failed","error":"preexec:ASK","reply":{"type":"error","code":"ASK","val":"ASK 5798 11.0.0.2:6379"},"invoke_us":8100000,"complete_us":8102000,"disconnect_us":null}"#,
        r#"{"op_id":6,"attempt":1,"worker_id":1,"pipe_id":null,"target_node":"n1","conn_id":"c5","wire_seq":8,"slot":12182,"db":0,"cmd":"EVAL","args":["return redis.call('INCR','k:0')","1","k:0"],"sub_ops":null,"outcome":"unknown","error":"script_runtime_err","reply":{"type":"error","code":"ERR","val":"ERR value is not an integer"},"invoke_us":8200000,"complete_us":8202000,"disconnect_us":null}"#,
    ];

    for line in lines {
        let rec: ClientHistoryRecord = serde_json::from_str(line).unwrap();
        assert_eq!(
            rec.reply.is_none() && rec.outcome == ClientOutcome::Unknown,
            rec.complete_us.is_none()
        );
        let encoded = serde_json::to_string(&rec).unwrap();
        let rec2: ClientHistoryRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(rec, rec2);
    }

    assert!(serde_json::from_str::<ClientHistoryRecord>(
        r#"{"op_id":1,"attempt":1,"worker_id":0,"pipe_id":null,"target_node":"n1","conn_id":"c1","wire_seq":3,"slot":0,"db":0,"cmd":"GET","args":["k"],"sub_ops":null,"outcome":"ok","error":null,"reply":null,"invoke_us":1,"complete_us":2,"disconnect_us":null,"unknown_key":1}"#
    )
    .is_err());
}

#[test]
fn node_trace_jsonl_all_mutate_and_7_lifecycle_variants_roundtrip_and_deny_unknown_fields() {
    let lines = [
        r#"{"schema_version":1,"node_id":"n1","boot_id":1,"seq":1,"t_us":1042000,"wall_ms":946684801042,"kind":"lifecycle","event":"boot","mode":"aof","run_id":"8f1c9a02e4b711d39081726354aabbccddeeff01","role":"primary","aof_state":"on","replid":"4b9910c7a2e88102938475610293847561029384","repl_offset":0,"replid2":"0000000000000000000000000000000000000000","second_replid_offset":-1,"aof_base_file":"appendonlydir/appendonly.aof.1.base.rdb","aof_incr_files":["appendonlydir/appendonly.aof.1.incr.aof"]}"#,
        // Boot with optional schema_version omitted.
        r#"{"node_id":"n1","boot_id":2,"seq":1,"t_us":9000000,"wall_ms":946684809000,"kind":"lifecycle","event":"boot","mode":"empty","run_id":"8f1c9a02e4b711d39081726354aabbccddeeff02","role":"primary","aof_state":"off","replid":"4b9910c7a2e88102938475610293847561029384","repl_offset":0,"replid2":"0000000000000000000000000000000000000000","second_replid_offset":-1,"aof_base_file":null,"aof_incr_files":[]}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":2,"t_us":5013000,"wall_ms":946684805013,"kind":"mutate","conn_id":"c1","wire_seq":3,"tx_index":0,"cause":"client","db":0,"slot":12182,"argv":["SET","k:0",{"hex":"00ff80fe"},"PXAT","946684805513"],"aof":{"file":"appendonlydir/appendonly.aof.1.incr.aof","end_off":91},"repl":{"replid":"4b9910c7a2e88102938475610293847561029384","end_off":91},"migration_job":null}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":3,"t_us":5520000,"wall_ms":946684805520,"kind":"mutate","conn_id":null,"wire_seq":null,"tx_index":0,"cause":"internal","db":0,"slot":12182,"argv":["DEL","k:0"],"aof":{"file":"appendonlydir/appendonly.aof.1.incr.aof","end_off":114},"repl":{"replid":"4b9910c7a2e88102938475610293847561029384","end_off":114},"migration_job":null}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":5,"t_us":7200000,"wall_ms":946684807200,"kind":"lifecycle","event":"snapshot_fork","purpose":"aof","child_pid":1014,"cut_seq":4,"repl_offset":156,"temp_file":"temp-rewriteaof-1014.aof","final_file":null}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":6,"t_us":7500000,"wall_ms":946684807500,"kind":"lifecycle","event":"rdb_save","cut_seq":5,"temp_file":"temp-1000.rdb","filename":"dump.rdb","req":0,"rdbflags":0,"repl_offset":156,"ok":true}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":7,"t_us":7600000,"wall_ms":946684807600,"kind":"lifecycle","event":"forkless_complete","target":"disk","cut_seq":5,"temp_file":"temp-forkless-1000-1.rdb","final_file":"dump.rdb","repl_offset":156,"ok":true}"#,
        r#"{"node_id":"n2","boot_id":1,"seq":12,"t_us":5015000,"wall_ms":946684805015,"kind":"lifecycle","event":"repl_sync","primary_replid":"4b9910c7a2e88102938475610293847561029384","primary_initial_offset":0,"full_sync":true}"#,
        r#"{"node_id":"n2","boot_id":1,"seq":14,"t_us":8000000,"wall_ms":946684808000,"kind":"lifecycle","event":"role_change","role":"primary","replid":"9999999999999999999999999999999999999999","repl_offset":156,"replid2":"4b9910c7a2e88102938475610293847561029384","second_replid_offset":156,"primary_host":null,"primary_port":null}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":20,"t_us":8500000,"wall_ms":946684808500,"kind":"lifecycle","event":"cluster_config","current_epoch":2,"config_epoch":1,"myself_id":"0123456789abcdef0123456789abcdef01234567","role":"primary","primary_id":null,"owned_slots":[[0,5460]],"importing_slots":[[5461,"fedcba9876543210fedcba9876543210fedcba98"]],"exporting_slots":[],"use_bio":true,"do_fsync":true}"#,
    ];

    for line in lines {
        let rec: NodeTraceRecord = serde_json::from_str(line).unwrap();
        let encoded = serde_json::to_string(&rec).unwrap();
        let rec2: NodeTraceRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(rec, rec2);
    }

    // Reject unknown field on mutate, unknown field on lifecycle, duplicate key, and unknown kind.
    assert!(serde_json::from_str::<NodeTraceRecord>(
        r#"{"node_id":"n1","boot_id":1,"seq":2,"t_us":1,"wall_ms":1,"kind":"mutate","conn_id":null,"wire_seq":null,"tx_index":0,"cause":"internal","db":0,"slot":-1,"argv":["DEL","k"],"aof":null,"repl":null,"migration_job":null,"extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<NodeTraceRecord>(
        r#"{"node_id":"n1","boot_id":1,"seq":2,"t_us":1,"wall_ms":1,"kind":"lifecycle","event":"repl_sync","primary_replid":"abc","primary_initial_offset":0,"full_sync":false,"bogus":true}"#
    )
    .is_err());
    assert!(serde_json::from_str::<NodeTraceRecord>(
        r#"{"node_id":"n1","node_id":"n2","boot_id":1,"seq":2,"t_us":1,"wall_ms":1,"kind":"lifecycle","event":"repl_sync","primary_replid":"abc","primary_initial_offset":0,"full_sync":false}"#
    )
    .is_err());
    assert!(serde_json::from_str::<NodeTraceRecord>(
        r#"{"node_id":"n1","boot_id":1,"seq":2,"t_us":1,"wall_ms":1,"kind":"other"}"#
    )
    .is_err());
}

#[test]
fn simdisk_history_and_ctrl_commands_roundtrip_and_deny_unknown_fields() {
    let history_lines = [
        r#"{"seq":41,"node_id":"n1","t_us":5013500,"submit_us":5013500,"phase":"complete","op":"write","inode":7,"dir_inode":2,"path":"appendonlydir/appendonly.aof.1.incr.aof","old_path":null,"write_off":0,"write_len":91,"staged_size":91,"durable_size":0,"errno":0,"crash_id":null,"crash_policy":null,"durable_files":null}"#,
        r#"{"seq":42,"node_id":"n1","t_us":5013800,"submit_us":5013800,"phase":"held","op":"fdatasync","inode":7,"dir_inode":2,"path":"appendonlydir/appendonly.aof.1.incr.aof","old_path":null,"write_off":null,"write_len":null,"staged_size":91,"durable_size":0,"errno":0,"crash_id":null,"crash_policy":null,"durable_files":null}"#,
        r#"{"seq":92,"node_id":"n1","t_us":7414000,"submit_us":7414000,"phase":"complete","op":"fsync_dir","inode":2,"dir_inode":1,"path":"appendonlydir","old_path":null,"write_off":null,"write_len":null,"staged_size":null,"durable_size":null,"errno":0,"crash_id":null,"crash_policy":null,"durable_files":null}"#,
        r#"{"seq":105,"node_id":"n1","t_us":8250000,"submit_us":8250000,"phase":"crash","op":"crash","inode":null,"dir_inode":null,"path":null,"old_path":null,"write_off":null,"write_len":null,"staged_size":null,"durable_size":null,"errno":0,"crash_id":1,"crash_policy":"unsynced_prefix","durable_files":[{"path":"appendonlydir/appendonly.aof.2.base.rdb","inode":12,"size":4192,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]}"#,
    ];
    for line in history_lines {
        let ev: SimDiskEventRecord = serde_json::from_str(line).unwrap();
        let s = serde_json::to_string(&ev).unwrap();
        assert_eq!(serde_json::from_str::<SimDiskEventRecord>(&s).unwrap(), ev);
    }

    let ctrl_cmds = [
        r#"{"cmd":"set_fault","node_id":"n1","rule":{"rule_id":1,"ops":["fsync_dir"],"path_glob":"*","max_hits":1,"fail_errno":"EIO","error_dirty_behavior":"discard_dirty_pages"}}"#,
        r#"{"cmd":"release_holds","node_id":"n1","rule_id":1,"order":"lifo","seed":99}"#,
        r#"{"cmd":"clear_faults","node_id":"n1"}"#,
        r#"{"cmd":"set_crash_policy","node_id":"n1","policy":"unsynced_prefix","seed":3391827364551029383}"#,
        r#"{"cmd":"set_crash_policy","node_id":"n1","policy":{"sabotage_drop_durable_bytes":{"max_bytes":64}},"seed":7}"#,
        r#"{"cmd":"fence_crash","node_id":"n1","incarnation_id":1}"#,
        r#"{"cmd":"finalize"}"#,
        r#"{"cmd":"subscribe"}"#,
    ];
    for line in ctrl_cmds {
        let cmd: SimDiskCtrlCmd = serde_json::from_str(line).unwrap();
        let s = serde_json::to_string(&cmd).unwrap();
        assert_eq!(serde_json::from_str::<SimDiskCtrlCmd>(&s).unwrap(), cmd);
    }

    // Legacy policy_override on fence_crash must be rejected per Fix #2.
    assert!(serde_json::from_str::<SimDiskCtrlCmd>(
        r#"{"cmd":"fence_crash","node_id":"n1","incarnation_id":1,"policy_override":"drop"}"#
    )
    .is_err());

    let resp: SimDiskCtrlResp = serde_json::from_str(r#"{"ok":true,"crash_id":1}"#).unwrap();
    assert!(resp.ok);
    assert_eq!(resp.crash_id, Some(1));
}

#[test]
fn side_effects_samples_supervisor_director_and_lean_events_roundtrip() {
    let side_effects = [
        r#"{"seq":1,"recv_us":5014000,"observer_id":"mon_n1","node_id":"n1","conn_id":"obs1","kind":"monitor","server_ts_raw":"946684805.013000","db":0,"client_addr":"11.0.0.10:40112","argv":["SET","k:0","v:1:0:0:9aBcDeFgHiJk","PX","500"]}"#,
        r#"{"seq":2,"recv_us":5014000,"observer_id":"psub_n1","node_id":"n1","conn_id":"obs2","kind":"keyspace_notify","db":0,"channel":"__keyspace@0__:k:0","key":"k:0","event":"set"}"#,
        r#"{"seq":3,"recv_us":5014000,"observer_id":"psub_n1","node_id":"n1","conn_id":"obs2","kind":"pubsub","sub_kind":"pmessage","pattern":"ch:*","channel":"ch:1","payload":{"hex":"ff00"}}"#,
        r#"{"seq":4,"recv_us":5014000,"observer_id":"inline_w0","node_id":"n1","conn_id":"c1","kind":"tracking_invalidation","mode":"standard","flush":false,"keys":["k:0"]}"#,
        r#"{"seq":5,"recv_us":5015000,"observer_id":"obs_trk_std","node_id":"n1","conn_id":"obs3","kind":"tracking_arm","mode":"standard","db":0,"keys":["s:0","s:1"],"prefixes":[],"noloop":false,"optin":true}"#,
        r#"{"seq":6,"recv_us":5015100,"observer_id":"obs_trk_bcast","node_id":"n1","conn_id":"obs4","kind":"tracking_arm","mode":"bcast","db":0,"keys":[],"prefixes":["s:","h:"],"noloop":true,"optin":false}"#,
        r#"{"seq":7,"recv_us":5015200,"observer_id":"psub_n1","node_id":"n1","conn_id":"obs2","kind":"pubsub_subscribe_ack","sub_kind":"message","target":"ch:0"}"#,
        r#"{"seq":8,"recv_us":5015300,"observer_id":"psub_n1","node_id":"n1","conn_id":"obs2","kind":"pubsub_subscribe_ack","sub_kind":"pmessage","target":"ch:*"}"#,
        r#"{"seq":9,"recv_us":5015400,"observer_id":"psub_n1","node_id":"n1","conn_id":"obs2","kind":"pubsub_subscribe_ack","sub_kind":"smessage","target":"sch:0"}"#,
        r#"{"seq":10,"recv_us":5020000,"observer_id":"obs_trk_std","node_id":"n1","conn_id":"obs3","kind":"observer_disconnect","reason":"eof"}"#,
    ];
    for line in side_effects {
        let se: SideEffectRecord = serde_json::from_str(line).unwrap();
        let s = serde_json::to_string(&se).unwrap();
        assert_eq!(serde_json::from_str::<SideEffectRecord>(&s).unwrap(), se);
    }
    assert!(serde_json::from_str::<SideEffectRecord>(
        r#"{"seq":1,"recv_us":1,"observer_id":"o","node_id":"n1","conn_id":"c1","kind":"monitor","server_ts_raw":"1","db":0,"client_addr":"a","argv":[],"bogus":1}"#
    )
    .is_err());

    let sample: NodeSampleRecord = serde_json::from_str(
        r#"{"seq":1,"node_id":"n1","invoke_us":2100000,"t_us":2102000,"reachable":true,"error":null,"fields":{"role":"master","run_id":"abc"}}"#,
    )
    .unwrap();
    assert!(sample.reachable);
    assert_eq!(
        serde_json::from_str::<NodeSampleRecord>(&serde_json::to_string(&sample).unwrap()).unwrap(),
        sample
    );

    let sup: SupervisorEventRecord = serde_json::from_str(
        r#"{"t_us":8300000,"node_id":"n1","boot_id":1,"event":"self_exit","pid":1002,"exit_code":1,"expected":false,"crash_id":1}"#,
    )
    .unwrap();
    assert!(!sup.expected);
    assert_eq!(
        serde_json::from_str::<SupervisorEventRecord>(&serde_json::to_string(&sup).unwrap())
            .unwrap(),
        sup
    );

    let dir: DirectorTraceRecord = serde_json::from_str(
        r#"{"seq":1,"t_us":5400000,"event":"atom_fired","atom_id":1,"action_kind":"disk_stall","resolved_target":"n1"}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::from_str::<DirectorTraceRecord>(&serde_json::to_string(&dir).unwrap()).unwrap(),
        dir
    );

    let lean_lines = [
        r#"{"step":"client_invoke","t_us":5012000,"op_id":1,"attempt":1,"node_id":"n1","cmd":"SET","keys":["k:0"]}"#,
        r#"{"step":"primary_mutate","t_us":5013000,"node_id":"n1","boot_id":1,"seq":2,"op_id":1,"replid":"4b99","repl_off":91,"db":0,"argv":["SET","k:0","v"]}"#,
        r#"{"step":"local_durable","t_us":5013800,"node_id":"n1","mechanism":"aof_fdatasync","up_to_seq":2,"replid":"4b99","up_to_repl_off":91}"#,
        r#"{"step":"replica_sync","t_us":5015000,"node_id":"n2","boot_id":1,"primary_replid":"4b99","initial_off":0,"full_sync":true}"#,
        r#"{"step":"replica_apply","t_us":5016000,"node_id":"n2","boot_id":1,"seq":13,"replid":"4b99","repl_off":91}"#,
        r#"{"step":"client_complete","t_us":5014000,"op_id":1,"attempt":1,"node_id":"n1","outcome":"ok","reply":{"type":"status","val":"OK"}}"#,
        r#"{"step":"node_crash","t_us":8250000,"node_id":"n1","crash_id":1,"policy":"unsynced_prefix","durable_seq":2}"#,
        r#"{"step":"node_boot","t_us":8850000,"node_id":"n1","boot_id":2,"role":"primary","replid":"4b99","repl_off":91}"#,
        r#"{"step":"role_change","t_us":9000000,"node_id":"n2","boot_id":1,"new_role":"primary","replid":"aaaa","replid2":"4b99","second_replid_off":91}"#,
    ];
    for line in lean_lines {
        let ev: ProtocolEvent = serde_json::from_str(line).unwrap();
        let s = serde_json::to_string(&ev).unwrap();
        assert_eq!(serde_json::from_str::<ProtocolEvent>(&s).unwrap(), ev);
    }
}

#[test]
fn workload_and_schedule_deny_unknown_fields() {
    let mut w_val: serde_json::Value = serde_json::from_str(SAMPLE_WORKLOAD_JSON).unwrap();
    w_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<WorkloadSpec>(w_val).is_err());

    let mut s_val: serde_json::Value = serde_json::from_str(SAMPLE_SCHEDULE_JSON).unwrap();
    s_val
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::json!(123));
    assert!(serde_json::from_value::<FaultSchedule>(s_val).is_err());
}

#[test]
fn auxiliary_trace_records_deny_unknown_fields() {
    assert!(serde_json::from_str::<NodeSampleRecord>(
        r#"{"seq":1,"node_id":"n1","invoke_us":1,"t_us":2,"reachable":true,"error":null,"fields":{},"extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SupervisorEventRecord>(
        r#"{"t_us":1,"node_id":"n1","boot_id":1,"event":"boot_spawn","pid":10,"expected":true,"extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<DirectorTraceRecord>(
        r#"{"seq":1,"t_us":1,"event":"quiesce_start","extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<ProtocolEvent>(
        r#"{"step":"node_boot","t_us":1,"node_id":"n1","boot_id":1,"role":"primary","replid":"aa","repl_off":0,"extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SimDiskEventRecord>(
        r#"{"seq":1,"node_id":"n1","t_us":1,"submit_us":1,"phase":"complete","op":"fsync","inode":2,"dir_inode":1,"path":"a","old_path":null,"write_off":null,"write_len":null,"staged_size":0,"durable_size":0,"errno":0,"crash_id":null,"crash_policy":null,"durable_files":null,"extra":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SimFaultsTraceRecord>(
        r#"{"t_us":50000,"node_id":"n1","event":"clock_set","clock":"realtime","wall_ms":1000000,"extra":1}"#
    )
    .is_err());
}

#[test]
fn simfaults_trace_jsonl_all_events_roundtrip_and_deny_unknown_fields() {
    let lines = [
        (
            r#"{"t_us":50000,"node_id":"n1","event":"clock_set","clock":"realtime","wall_ms":1000000}"#,
            SimFaultsEventKind::ClockSet,
        ),
        (
            r#"{"t_us":100000,"node_id":"n1","event":"clock_step","clock":"both","delta_us":500000}"#,
            SimFaultsEventKind::ClockStep,
        ),
        (
            r#"{"t_us":100000,"node_id":"n1","event":"clock_skew","clock":"realtime","ppm":50000,"start_ms":100,"end_ms":300}"#,
            SimFaultsEventKind::ClockSkew,
        ),
        (
            r#"{"t_us":50000,"node_id":"n1","event":"pause_enter","start_ms":50,"end_ms":220,"freeze_monotonic":true}"#,
            SimFaultsEventKind::PauseEnter,
        ),
        (
            r#"{"t_us":220000,"node_id":"n1","event":"pause_exit","start_ms":50,"end_ms":220,"freeze_monotonic":true,"duration_us":170000}"#,
            SimFaultsEventKind::PauseExit,
        ),
        (
            r#"{"t_us":300000,"node_id":"n1","event":"partition_apply","start_ms":300,"end_ms":1500,"src":"n1","dst":"n2","port":6379,"mode":"blackhole","direction":"outbound_only"}"#,
            SimFaultsEventKind::PartitionApply,
        ),
        (
            r#"{"t_us":1500000,"node_id":"n1","event":"partition_heal","src":"n1","dst":"n2","port":6379}"#,
            SimFaultsEventKind::PartitionHeal,
        ),
    ];

    for (line, expected_event) in lines {
        let rec: SimFaultsTraceRecord = serde_json::from_str(line).unwrap();
        assert_eq!(rec.event, expected_event);
        let encoded = serde_json::to_string(&rec).unwrap();
        assert_eq!(encoded, line);
        let rec2: SimFaultsTraceRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(rec, rec2);
    }

    // Reject unknown fields, unknown event kinds, and invalid clock targets.
    assert!(serde_json::from_str::<SimFaultsTraceRecord>(
        r#"{"t_us":50000,"node_id":"n1","event":"pause_enter","start_ms":50,"end_ms":220,"freeze_monotonic":true,"unexpected":true}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SimFaultsTraceRecord>(
        r#"{"t_us":50000,"node_id":"n1","event":"unknown_event"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<SimFaultsTraceRecord>(
        r#"{"t_us":50000,"node_id":"n1","event":"clock_step","clock":"boottime","delta_us":1}"#
    )
    .is_err());
}

#[test]
fn s2_1_c_emitter_wire_lines_deserialize_strictly() {
    let node_lines = [
        r#"{"node_id":"n1","boot_id":1,"seq":3,"t_us":120000,"wall_ms":946684800120,"kind":"lifecycle","event":"forkless_complete","target":"disk","cut_seq":1,"temp_file":"temp-forkless-100-1.rdb","final_file":"dump.rdb","repl_offset":100,"ok":true}"#,
        r#"{"node_id":"n1","boot_id":1,"seq":6,"t_us":220000,"wall_ms":946684800220,"kind":"lifecycle","event":"forkless_complete","target":"socket","cut_seq":4,"temp_file":null,"final_file":null,"repl_offset":200,"ok":true}"#,
        r#"{"node_id":"n2","boot_id":1,"seq":2,"t_us":320000,"wall_ms":946684800320,"kind":"lifecycle","event":"repl_sync","primary_replid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","primary_initial_offset":1234,"full_sync":true}"#,
        r#"{"node_id":"n2","boot_id":1,"seq":3,"t_us":420000,"wall_ms":946684800420,"kind":"lifecycle","event":"role_change","role":"replica","replid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repl_offset":1234,"replid2":"0000000000000000000000000000000000000000","second_replid_offset":-1,"primary_host":"11.0.0.1","primary_port":6379}"#,
        r#"{"node_id":"n2","boot_id":1,"seq":4,"t_us":520000,"wall_ms":946684800520,"kind":"lifecycle","event":"role_change","role":"primary","replid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repl_offset":1500,"replid2":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","second_replid_offset":1501,"primary_host":null,"primary_port":null}"#,
    ];
    for line in node_lines {
        let rec: NodeTraceRecord = serde_json::from_str(line).expect("NodeTraceRecord");
        let reenc = serde_json::to_string(&rec).unwrap();
        assert_eq!(reenc, line);
    }

    let sf_lines = [
        r#"{"t_us":100000,"node_id":"n1","event":"partition_apply","start_ms":80,"end_ms":10000,"src":"n1","dst":"n2","port":16379,"mode":"blackhole","direction":"symmetric"}"#,
        r#"{"t_us":500000,"node_id":"n1","event":"partition_heal","src":"n1","dst":"n2","port":16379,"mode":"blackhole","direction":"symmetric"}"#,
        r#"{"t_us":100000,"node_id":"n1","event":"partition_apply","start_ms":80,"end_ms":10000,"src":"n1","dst":"n2","mode":"reject_econnreset","direction":"oneway"}"#,
        r#"{"t_us":500000,"node_id":"n1","event":"partition_heal","src":"n1","dst":"n2","mode":"reject_econnreset","direction":"oneway"}"#,
    ];
    for line in sf_lines {
        let rec: SimFaultsTraceRecord = serde_json::from_str(line).expect("SimFaultsTraceRecord");
        let reenc = serde_json::to_string(&rec).unwrap();
        assert_eq!(reenc, line);
    }
}

#[test]
fn m8_eventloop_state_and_fd_epoll_wire_lines_roundtrip() {
    let ev_line = r#"{"node_id":"n1","boot_id":1,"seq":2,"t_us":1000,"wall_ms":946684800001,"kind":"lifecycle","event":"eventloop_state","ae_registered_fds":3,"ae_high_priority_fds":0,"ae_maxfd":12,"ae_poll_wakeups":0,"clients_count":0,"clients_to_close":0,"clients_pending_read":0,"clients_pending_write":0,"blocked_clients":0,"tls_pending_list_len":0}"#;
    let rec: NodeTraceRecord = serde_json::from_str(ev_line).expect("eventloop_state");
    assert_eq!(serde_json::to_string(&rec).unwrap(), ev_line);
    assert!(matches!(
        rec.payload,
        NodeTracePayload::Lifecycle(LifecycleEvent::EventLoopState {
            ae_registered_fds: 3,
            ae_maxfd: 12,
            ..
        })
    ));

    let sf_lines = [
        (
            r#"{"t_us":123456,"node_id":"n1","event":"fd_close_while_in_epoll","fd":17}"#,
            SimFaultsEventKind::FdCloseWhileInEpoll,
        ),
        (
            r#"{"t_us":250000,"node_id":"n1","event":"fd_epoll_summary","open_accepted_tcp_fds":1,"open_connect_tcp_fds":0,"epoll_registered_fds":4,"total_accepts":142,"total_closes":141,"close_while_in_epoll_count":0}"#,
            SimFaultsEventKind::FdEpollSummary,
        ),
    ];
    for (line, expected) in sf_lines {
        let sf: SimFaultsTraceRecord = serde_json::from_str(line).expect("m8 simfaults line");
        assert_eq!(sf.event, expected);
        assert_eq!(serde_json::to_string(&sf).unwrap(), line);
    }
}

#[test]
fn disk_errno_and_simdisk_rule_skip_hits_backwards_compatible() {
    // Legacy JSON omitting `skip_hits` deserializes to skip_hits=0 and omits it on re-encode.
    let legacy_action = r#"{"kind":"disk_errno","target":{"select":"node","node_id":"n1"},"ops":["write"],"path_glob":"temp-rewriteaof*","errno":"EIO","count":1,"error_dirty_behavior":"retain_dirty"}"#;
    let act: FaultAction = serde_json::from_str(legacy_action).expect("legacy DiskErrno");
    assert!(matches!(act, FaultAction::DiskErrno { skip_hits: 0, .. }));
    assert_eq!(serde_json::to_string(&act).unwrap(), legacy_action);

    let with_skip = r#"{"kind":"disk_errno","target":{"select":"node","node_id":"n1"},"ops":["write"],"path_glob":"temp-rewriteaof*","errno":"EIO","count":2,"skip_hits":5,"error_dirty_behavior":"retain_dirty"}"#;
    let act2: FaultAction = serde_json::from_str(with_skip).expect("DiskErrno with skip_hits");
    assert!(matches!(
        act2,
        FaultAction::DiskErrno {
            count: 2,
            skip_hits: 5,
            ..
        }
    ));
    assert_eq!(serde_json::to_string(&act2).unwrap(), with_skip);

    let legacy_cmd = r#"{"cmd":"set_fault","node_id":"n1","rule":{"rule_id":7,"ops":["write"],"path_glob":"temp-*.rdb","max_hits":1,"hold":false,"fail_errno":"ENOSPC","error_dirty_behavior":"retain_dirty"}}"#;
    let cmd: SimDiskCtrlCmd = serde_json::from_str(legacy_cmd).expect("legacy SetFault");
    assert!(matches!(
        &cmd,
        SimDiskCtrlCmd::SetFault {
            rule: SimDiskFaultRule { skip_hits: 0, .. },
            ..
        }
    ));
    assert_eq!(serde_json::to_string(&cmd).unwrap(), legacy_cmd);

    let with_skip_cmd = r#"{"cmd":"set_fault","node_id":"n1","rule":{"rule_id":7,"ops":["write"],"path_glob":"temp-*.rdb","skip_hits":3,"max_hits":1,"hold":false,"fail_errno":"ENOSPC","error_dirty_behavior":"retain_dirty"}}"#;
    let cmd2: SimDiskCtrlCmd =
        serde_json::from_str(with_skip_cmd).expect("SetFault with skip_hits");
    assert!(matches!(
        &cmd2,
        SimDiskCtrlCmd::SetFault {
            rule: SimDiskFaultRule { skip_hits: 3, .. },
            ..
        }
    ));
    assert_eq!(serde_json::to_string(&cmd2).unwrap(), with_skip_cmd);
}
