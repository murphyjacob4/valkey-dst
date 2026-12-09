// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use dst_gen::{
    builtin_profile, compute_pairwise_matrix, default_suites_dir, generate_run, known_bugs,
    load_profile_from_file, load_profile_from_file_with_suites_dir, ConfigAxisSpec,
    ConfigAxisVariant, GenOptions, ProfileResolver, TopologyLayout, WeightedTopologyLayout,
};
use dst_schema::{validate_pair, FaultAction, InitialRole, TopologyMode};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "valkey_dst_profile_schema_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

#[test]
fn all_28_profiles_load_and_validate_across_30_seeds_each() {
    let suites = default_suites_dir();
    let mut paths: Vec<PathBuf> = fs::read_dir(suites.join("profiles"))
        .expect("read suites/profiles")
        .filter_map(|e| {
            let p = e.ok()?.path();
            p.extension().is_some_and(|ext| ext == "json").then_some(p)
        })
        .collect();
    paths.push(suites.join("cluster/profiles/cluster.json"));
    paths.sort();
    assert_eq!(
        paths.len(),
        28,
        "expected 27 profiles + 1 cluster profile = 28 total"
    );

    for path in &paths {
        let profile = load_profile_from_file_with_suites_dir(path, &suites)
            .unwrap_or_else(|e| panic!("failed to load `{}`: {e}", path.display()));
        // Verify builtin_profile(profile_id) resolves identically.
        let via_builtin = builtin_profile(&profile.profile_id)
            .unwrap_or_else(|e| panic!("builtin_profile(`{}`) failed: {e}", profile.profile_id));
        assert_eq!(profile, via_builtin);

        for seed in 1..=30u64 {
            let run = generate_run(&GenOptions {
                seed,
                profile: profile.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap_or_else(|e| {
                panic!(
                    "generate_run failed for `{}` seed={seed}: {e}",
                    profile.profile_id
                )
            });
            validate_pair(&run.workload, &run.schedule).unwrap_or_else(|e| {
                panic!(
                    "validate_pair failed for `{}` seed={seed}: {e}",
                    profile.profile_id
                )
            });
        }
    }
}

#[test]
fn byte_identical_determinism_and_keyed_rng_perturbation_isolation() {
    let base = builtin_profile("hash_expiry").expect("load hash_expiry");
    let run_a = generate_run(&GenOptions {
        seed: 4242,
        profile: base.clone(),
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("run_a");
    let run_b = generate_run(&GenOptions {
        seed: 4242,
        profile: base.clone(),
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("run_b");
    assert_eq!(
        serde_json::to_vec(&run_a.workload).unwrap(),
        serde_json::to_vec(&run_b.workload).unwrap(),
        "identical seed must produce byte-identical workload.json"
    );
    assert_eq!(
        serde_json::to_vec(&run_a.schedule).unwrap(),
        serde_json::to_vec(&run_b.schedule).unwrap(),
        "identical seed must produce byte-identical fault_schedule.json"
    );

    // Insert a brand-new unrelated config_axis in front of all existing axes:
    // keyed sub-RNGs guarantee unrelated axes, keyspaces, and fault atoms remain untouched!
    let mut extended = base.clone();
    let mut new_conf = BTreeMap::new();
    new_conf.insert("hz".to_owned(), vec!["20".to_owned()]);
    extended.config_axes.insert(
        0,
        ConfigAxisSpec {
            id: "custom_unrelated_hz".to_owned(),
            enabled: true,
            stage: dst_gen::ConfigAxisStage::PreFault,
            when: None,
            skip_if_conf_overridden: Vec::new(),
            prob_pct: 50,
            variants: vec![ConfigAxisVariant {
                id: "hz20".to_owned(),
                weight: 1,
                when: None,
                conf: new_conf,
                conf_sampled: BTreeMap::new(),
                ensure_non_uniform: false,
            }],
            track_in_matrix: true,
        },
    );

    let run_ext = generate_run(&GenOptions {
        seed: 4242,
        profile: extended,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("run_ext");

    assert_eq!(
        run_a.coverage.persistence_mode,
        run_ext.coverage.persistence_mode
    );
    assert_eq!(run_a.coverage.io_threads, run_ext.coverage.io_threads);
    assert_eq!(run_a.coverage.eviction_mode, run_ext.coverage.eviction_mode);
    assert_eq!(run_a.coverage.bg_op, run_ext.coverage.bg_op);
    assert_eq!(
        run_a.coverage.active_fault_classes,
        run_ext.coverage.active_fault_classes
    );
    for (axis_id, val) in &run_a.coverage.axis_values {
        assert_eq!(
            run_ext.coverage.axis_values.get(axis_id),
            Some(val),
            "unrelated axis `{axis_id}` was perturbed by adding custom_unrelated_hz"
        );
    }
    assert_eq!(run_a.workload.keyspaces, run_ext.workload.keyspaces);
    assert_eq!(run_a.schedule.atoms, run_ext.schedule.atoms);
}

#[test]
fn cluster_supports_zero_one_and_two_replicas_per_shard() {
    let cluster = builtin_profile("cluster").expect("load cluster");
    let mut seen_layouts: BTreeSet<String> = BTreeSet::new();
    let mut seen_node_counts: BTreeSet<usize> = BTreeSet::new();

    for seed in 1..=120u64 {
        let run = generate_run(&GenOptions {
            seed,
            profile: cluster.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("cluster run");
        validate_pair(&run.workload, &run.schedule).expect("valid cluster pair");
        assert_eq!(run.schedule.topology.mode, TopologyMode::Cluster);

        let n = run.schedule.topology.nodes.len();
        seen_node_counts.insert(n);
        seen_layouts.insert(run.coverage.topology_layout.clone());

        if n == 9 {
            // 3 primaries (n1..n3) + 6 replicas (n4..n9, 2 per shard)
            let primaries: Vec<_> = run
                .schedule
                .topology
                .nodes
                .iter()
                .filter(|nd| nd.initial_role == InitialRole::Primary)
                .collect();
            let replicas: Vec<_> = run
                .schedule
                .topology
                .nodes
                .iter()
                .filter(|nd| nd.initial_role == InitialRole::Replica)
                .collect();
            assert_eq!(primaries.len(), 3);
            assert_eq!(replicas.len(), 6);
            // Each primary must have exactly 2 replicas assigned.
            let mut per_primary: BTreeMap<&str, usize> = BTreeMap::new();
            for r in &replicas {
                let p = r.initial_primary_node.as_deref().expect("replica primary");
                *per_primary.entry(p).or_default() += 1;
            }
            assert_eq!(per_primary.get("n1"), Some(&2));
            assert_eq!(per_primary.get("n2"), Some(&2));
            assert_eq!(per_primary.get("n3"), Some(&2));
            // Bootstrap must issue CLUSTER REPLICATE for all 6 replicas.
            let replicate_cmds = run
                .workload
                .bootstrap
                .init_commands
                .iter()
                .filter(|c| c.argv.len() >= 2 && c.argv[0] == "CLUSTER" && c.argv[1] == "REPLICATE")
                .count();
            assert_eq!(replicate_cmds, 6);
            assert!(run.workload.bootstrap.wait_repl_connected);
        }
    }

    assert_eq!(
        seen_node_counts,
        BTreeSet::from([3, 6, 9]),
        "cluster profile must cover 0, 1, and 2 replicas per shard (3, 6, 9 nodes)"
    );
    assert_eq!(
        seen_layouts,
        BTreeSet::from([
            "cluster_3x0".to_owned(),
            "cluster_3x1".to_owned(),
            "cluster_3x2".to_owned(),
        ])
    );
}

#[test]
fn replication_chained_multi_hop_and_tree_topologies() {
    // 1. Dedicated 4-node linear chain: n1 -> n2 -> n3 -> n4
    let mut chained4 = builtin_profile("replication_waitaof").expect("load replication_waitaof");
    chained4.topology.layouts = vec![WeightedTopologyLayout {
        layout: TopologyLayout::ReplicationChained { nodes: 4 },
        weight: 1,
    }];
    let run = generate_run(&GenOptions {
        seed: 77,
        profile: chained4,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("chained 4-node");
    validate_pair(&run.workload, &run.schedule).expect("valid chained 4-node");
    assert_eq!(run.coverage.topology_layout, "replication_chained_4");
    assert_eq!(run.schedule.topology.nodes.len(), 4);
    assert!(!run.schedule.topology.nodes[1]
        .valkey_config
        .contains_key("replicaof"));
    assert_eq!(
        run.schedule.topology.nodes[2]
            .valkey_config
            .get("replicaof"),
        Some(&vec!["11.0.0.2 6379".to_owned()])
    );
    assert_eq!(
        run.schedule.topology.nodes[3]
            .valkey_config
            .get("replicaof"),
        Some(&vec!["11.0.0.3 6379".to_owned()])
    );

    // 2. Hybrid 4-node tree: n1 -> n2 -> n3 AND n1 -> n4 (parents = [0, 1, 0])
    let mut tree4 = builtin_profile("replication_async").expect("load replication_async");
    tree4.topology.layouts = vec![WeightedTopologyLayout {
        layout: TopologyLayout::ReplicationTree {
            parents: vec![0, 1, 0],
        },
        weight: 1,
    }];
    let run_t = generate_run(&GenOptions {
        seed: 88,
        profile: tree4,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("tree 4-node");
    validate_pair(&run_t.workload, &run_t.schedule).expect("valid tree 4-node");
    assert_eq!(
        run_t.schedule.topology.nodes[2]
            .valkey_config
            .get("replicaof"),
        Some(&vec!["11.0.0.2 6379".to_owned()])
    );
    assert!(
        !run_t.schedule.topology.nodes[3]
            .valkey_config
            .contains_key("replicaof"),
        "n4 replicates directly from n1"
    );
}

#[test]
fn resolver_rejects_cycles_abstract_direct_run_traversal_and_phase_errors() {
    let tmp = unique_tmp_dir("errors");
    let suites = default_suites_dir();

    // 1. Direct execution of abstract pack must fail
    let err = load_profile_from_file(&suites.join("packs/hash_expiry.json"))
        .expect_err("abstract pack must not run directly");
    assert!(err.contains("abstract"), "unexpected error: {err}");

    // 2. Extends cycle detection
    fs::write(
        tmp.join("a.json"),
        r#"{"schema_version":1,"profile_id":"a","extends":["./b"]}"#,
    )
    .unwrap();
    fs::write(
        tmp.join("b.json"),
        r#"{"schema_version":1,"profile_id":"b","extends":["./a"]}"#,
    )
    .unwrap();
    let err = load_profile_from_file_with_suites_dir(&tmp.join("a.json"), &suites)
        .expect_err("cycle must fail");
    assert!(err.contains("cycle"), "unexpected error: {err}");

    // 3. $file: path traversal guard
    fs::write(
        tmp.join("traversal.json"),
        r#"{
          "schema_version": 1,
          "profile_id": "traversal",
          "extends": ["packs/base_standalone"],
          "bootstrap_commands": [{
            "id": "bad_file",
            "target": {"kind": "primary"},
            "argv": ["SET", "k", "$file:../../etc/passwd"]
          }]
        }"#,
    )
    .unwrap();
    let err = load_profile_from_file_with_suites_dir(&tmp.join("traversal.json"), &suites)
        .expect_err("path traversal must fail");
    assert!(err.contains("traversal"), "unexpected error: {err}");

    // 4. Phase-order violation (PreFault config_axis referencing Phase-4 keyspaces)
    fs::write(
        tmp.join("phase_bad.json"),
        r#"{
          "schema_version": 1,
          "profile_id": "phase_bad",
          "extends": ["packs/base_standalone"],
          "config_axes": [{
            "id": "bad_axis",
            "stage": "pre_fault",
            "when": {"require_keyspaces": ["ks_hash"]},
            "variants": [{"id": "on", "conf": {"hz": ["20"]}}]
          }]
        }"#,
    )
    .unwrap();
    let err = load_profile_from_file_with_suites_dir(&tmp.join("phase_bad.json"), &suites)
        .expect_err("phase violation must fail");
    assert!(err.contains("keyspaces"), "unexpected error: {err}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn zero_code_custom_external_profile_composes_packs_and_dynamic_matrix() {
    let tmp = unique_tmp_dir("custom");
    let suites = default_suites_dir();
    let custom_path = tmp.join("custom_defrag_hll.json");
    fs::write(
        &custom_path,
        r#"{
          "schema_version": 1,
          "profile_id": "custom_defrag_hll",
          "description": "Zero-code external profile composing packs with custom config axis & director action.",
          "extends": ["packs/base_standalone", "packs/encoding_churn", "packs/extended_types"],
          "config_axes": [
            {
              "id": "custom_list_lp",
              "prob_pct": 50,
              "track_in_matrix": true,
              "variants": [
                { "id": "lp4", "weight": 1, "conf": { "list-max-listpack-size": ["4"] } }
              ]
            }
          ],
          "faults": {
            "director_actions": [
              {
                "id": "toggle_hll_sparse",
                "schedule": { "kind": "dedicated_window", "prob_pct": 100, "count": 1, "min_gap_ms": 200 },
                "target": { "kind": "primary" },
                "settle_sensitive": false,
                "bind_to_current_run_id": false,
                "pipeline": [["CONFIG", "SET", "hll-sparse-max-bytes", "3000"]],
                "undo_after_ms": { "prob_pct": 100, "min_ms": 400, "max_ms": 600 },
                "quiesce_undo": [["CONFIG", "SET", "hll-sparse-max-bytes", "128"]]
              }
            ]
          }
        }"#,
    )
    .unwrap();

    let mut resolver = ProfileResolver::new(suites);
    let prof = resolver
        .resolve_name_or_path(custom_path.to_str().unwrap())
        .expect("load custom external profile");

    let seeds: Vec<u64> = (0..250).collect();
    let report = compute_pairwise_matrix(&prof, &seeds).expect("matrix report");
    assert!(
        report.uncovered_pairs.is_empty(),
        "expected 0 uncovered pairs on custom profile, got: {:?}",
        report.uncovered_pairs
    );
    assert!(report.total_pairs > 100);

    // Verify dedicated custom director action actually emitted on seed 1
    let run = generate_run(&GenOptions {
        seed: 1,
        profile: prof,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("custom run");
    let has_toggle = run.schedule.atoms.iter().any(|a| {
        matches!(
            &a.action,
            FaultAction::ValkeyAdmin { pipeline, .. }
                if pipeline.iter().any(|cmd| cmd.get(2).map(String::as_str) == Some("hll-sparse-max-bytes"))
        )
    });
    assert!(has_toggle, "custom director action must be scheduled");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn dynamic_matrix_achieves_100_pct_coverage_across_core_profiles() {
    for (name, n_seeds) in [
        ("persistence_single", 250u64),
        ("engine_stress", 250),
        ("hash_expiry", 250),
        ("adversarial_load", 250),
        ("replication_waitaof", 450),
        ("cluster", 450),
    ] {
        let seeds: Vec<u64> = (0..n_seeds).collect();
        let prof = builtin_profile(name).unwrap_or_else(|e| panic!("load {name}: {e}"));
        let report =
            compute_pairwise_matrix(&prof, &seeds).unwrap_or_else(|e| panic!("matrix {name}: {e}"));
        assert!(
            report.uncovered_pairs.is_empty(),
            "profile `{name}` had {} uncovered pairs over {n_seeds} seeds: {:?}",
            report.uncovered_pairs.len(),
            report.uncovered_pairs
        );
    }
}

#[test]
fn known_bug_gates_are_string_based_and_functional() {
    // 1. Arbitrary custom string gate on a command template activates with zero schema edits.
    let mut prof = builtin_profile("extended_types").expect("extended_types");
    let custom_gate = "custom_feature_known_bug_gate".to_owned();
    let tpl = prof
        .command_templates
        .iter_mut()
        .find(|t| t.template.id == "bm_bitfield_overflow_fail_all")
        .expect("bm_bitfield_overflow_fail_all");
    tpl.when = Some(dst_gen::ConditionExpr {
        require_known_bugs: vec![custom_gate.clone()],
        ..Default::default()
    });

    let clean = generate_run(&GenOptions {
        seed: 7,
        profile: prof.clone(),
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("clean");
    assert!(!clean
        .workload
        .command_templates
        .iter()
        .any(|t| t.id == "bm_bitfield_overflow_fail_all"));

    prof.allow_known_bugs.insert(custom_gate);
    let opt_in = generate_run(&GenOptions {
        seed: 7,
        profile: prof,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("opt_in");
    assert!(opt_in
        .workload
        .command_templates
        .iter()
        .any(|t| t.id == "bm_bitfield_overflow_fail_all"));

    // 2. Bug #3 (#5803) is fixed upstream: io-threads > 1 + appendfsync=always is now unlocked by default.
    let mut b3_prof = builtin_profile("aof_crash").expect("aof_crash");
    b3_prof.persistence.modes = vec![dst_gen::PersistenceMode::AofAlways];
    b3_prof.persistence.io_threads_choices = vec![2];
    let b3_unlocked = generate_run(&GenOptions {
        seed: 7,
        profile: b3_prof,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("b3_unlocked");
    assert_eq!(b3_unlocked.coverage.io_threads, 2);

    // 3. Built-in active gate (Bug #2: BGREWRITEAOF + FsyncDir EIO on appendonlydir) toggles cleanly.
    let mut b2_prof = builtin_profile("aof_crash").expect("aof_crash");
    b2_prof.persistence.modes = vec![dst_gen::PersistenceMode::AofAlways];
    b2_prof.faults.classes = vec![
        dst_gen::FaultClass::BackgroundRewrite,
        dst_gen::FaultClass::DiskErrno,
    ];
    let has_fsync_dir = |run: &dst_gen::GeneratedRun| {
        run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                dst_schema::FaultAction::DiskErrno { ops, path_glob, .. }
                    if ops.contains(&dst_schema::DiskOpKind::FsyncDir)
                        && path_glob == "appendonlydir"
            )
        })
    };
    for seed in 1u64..=100 {
        let clean = generate_run(&GenOptions {
            seed,
            profile: b2_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("b2_clean");
        assert!(
            !has_fsync_dir(&clean),
            "clean profile must not emit Bug #2 FsyncDir EIO (seed={seed})"
        );
    }
    b2_prof
        .allow_known_bugs
        .insert(known_bugs::BUG2_FSYNC_DIR_EIO_BGREWRITE.to_owned());
    let saw_b2_opt_in = (1u64..=100).any(|seed| {
        let run = generate_run(&GenOptions {
            seed,
            profile: b2_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("b2_opt_in");
        has_fsync_dir(&run)
    });
    assert!(
        saw_b2_opt_in,
        "expected BUG2_FSYNC_DIR_EIO_BGREWRITE opt-in to emit FsyncDir EIO"
    );
}
