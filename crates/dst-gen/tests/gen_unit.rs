// Copyright (c) Valkey Contributors
// All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use dst_gen::{
    builtin_profile, compute_pairwise_matrix, generate_run, known_bugs, load_profile_from_file,
    load_scenario_bundle, DirectorActionSchedule, FaultClass, GenOptions, PersistenceMode,
    ProfileCommandTemplate, ProfileDirectorAction, SampledUndoSpec, SymbolicFaultTarget,
};
use dst_schema::{
    validate_pair, ArgExpr, AtomTrigger, ClockTarget, CommandTemplate, CrashPolicy, DiskOpKind,
    ErrorDirtyBehavior, FaultAction, ObserverPoolSpec, TemplateMode,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn suites_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../suites")
}

fn json_files_in(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read dir `{}`: {e}", dir.display()))
        .map(|ent| ent.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

#[test]
fn identical_seed_produces_byte_identical_json() {
    for profile_name in [
        "smoke",
        "aof_crash",
        "rdb_crash",
        "hybrid_crash",
        "persistence_single",
        "engine_stress",
        "hash_expiry",
        "scripting_functions",
        "blocking_and_pause",
        "extended_types",
        "side_effects_completeness",
        "acl_durability",
        "tls_state_machine",
        "dynamic_tx_lua",
        "adversarial_load",
        "replication_async",
        "replication_waitaof",
        "replication_engine_stress",
        "replication_hash_expiry",
        "replication_scripting_functions",
        "replication_blocking_and_pause",
        "replication_extended_types",
        "replication_side_effects_completeness",
        "replication_acl_durability",
        "replication_tls_state_machine",
        "replication_dynamic_tx_lua",
        "replication_adversarial_load",
    ] {
        let profile = builtin_profile(profile_name).expect("builtin profile");
        let opts = GenOptions {
            seed: 424242,
            profile,
            io_threads_override: None,
            duration_ms_override: None,
        };
        let run_a = generate_run(&opts).expect("first generate_run");
        let run_b = generate_run(&opts).expect("second generate_run");

        let wl_a = serde_json::to_vec(&run_a.workload).expect("serialize workload a");
        let wl_b = serde_json::to_vec(&run_b.workload).expect("serialize workload b");
        let sc_a = serde_json::to_vec(&run_a.schedule).expect("serialize schedule a");
        let sc_b = serde_json::to_vec(&run_b.schedule).expect("serialize schedule b");

        assert_eq!(
            wl_a, wl_b,
            "workload JSON must be byte-identical for {profile_name}"
        );
        assert_eq!(
            sc_a, sc_b,
            "schedule JSON must be byte-identical for {profile_name}"
        );
        assert_eq!(run_a.coverage, run_b.coverage);
    }
}

#[test]
fn distinct_seeds_produce_divergent_outputs() {
    let profile = builtin_profile("persistence_single").expect("builtin profile");
    let mut workload_jsons: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut schedule_jsons: BTreeSet<Vec<u8>> = BTreeSet::new();

    for seed in 1u64..=32 {
        let run = generate_run(&GenOptions {
            seed,
            profile: profile.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate_run");
        workload_jsons.insert(serde_json::to_vec(&run.workload).expect("serialize workload"));
        schedule_jsons.insert(serde_json::to_vec(&run.schedule).expect("serialize schedule"));
    }

    assert_eq!(
        workload_jsons.len(),
        32,
        "every distinct seed should produce a unique workload"
    );
    assert_eq!(
        schedule_jsons.len(),
        32,
        "every distinct seed should produce a unique schedule"
    );
}

#[test]
fn schema_validity_and_stock_valkey_caveats_across_250_seeds_per_profile() {
    let profile_names = [
        "persistence_single",
        "smoke",
        "aof_crash",
        "rdb_crash",
        "hybrid_crash",
    ];

    let mut saw_waitaof_on_aof_always = false;
    let mut saw_crash_atom = 0usize;
    let mut saw_disk_fault_atom = 0usize;

    for profile_name in profile_names {
        let profile = builtin_profile(profile_name).expect("builtin profile");
        for seed in 1u64..=250 {
            let run = generate_run(&GenOptions {
                seed,
                profile: profile.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap_or_else(|e| panic!("generate_run failed ({profile_name}, seed={seed}): {e}"));

            validate_pair(&run.workload, &run.schedule).unwrap_or_else(|e| {
                panic!("validate_pair failed ({profile_name}, seed={seed}): {e}")
            });

            // Atom invariants: 2..=5 atoms, ids 1..=N, rng_seed != 0.
            let n = run.schedule.atoms.len();
            assert!(
                (2..=5).contains(&n),
                "expected 2..=5 atoms for {profile_name} seed={seed}, got {n}"
            );
            for (idx, atom) in run.schedule.atoms.iter().enumerate() {
                assert_eq!(atom.id, (idx + 1) as u32);
                assert_ne!(atom.rng_seed, 0);
                match &atom.action {
                    FaultAction::Crash {
                        crash_policy,
                        restart_after_ms,
                        ..
                    } => {
                        assert!(
                            !matches!(crash_policy, CrashPolicy::SabotageDropDurableBytes { .. }),
                            "generator must never emit sabotage crash policy"
                        );
                        assert!(restart_after_ms.is_some());
                    }
                    FaultAction::ClockJump {
                        clock, delta_us, ..
                    } => {
                        if matches!(clock, ClockTarget::Monotonic | ClockTarget::Both) {
                            assert!(*delta_us > 0);
                        }
                    }
                    FaultAction::ClockSkew { clock, ppm, .. } => {
                        assert_ne!(*clock, ClockTarget::Monotonic);
                        assert!(*ppm >= -500_000);
                    }
                    _ => {}
                }
            }

            // Always include InfoSampler observer and bootstrap SAVE.
            assert!(run
                .workload
                .observer_pools
                .iter()
                .any(|o| matches!(o, ObserverPoolSpec::InfoSampler { .. })));
            assert!(run
                .workload
                .bootstrap
                .init_commands
                .iter()
                .any(|c| c.argv == ["SAVE"]));

            // Stock Valkey caveat #1: WAITAOF only on AofAlways without everysec/no reconfig.
            let has_waitaof = run.workload.command_templates.iter().any(|tpl| {
                tpl.argv
                    .first()
                    .is_some_and(|a| matches!(a, ArgExpr::Lit { val } if val == "WAITAOF"))
            });
            let toggles_fsync_non_always = run.schedule.atoms.iter().any(|atom| {
                if let FaultAction::ValkeyAdmin { pipeline, .. } = &atom.action {
                    pipeline.iter().any(|cmd| {
                        cmd.len() >= 4
                            && cmd[0].eq_ignore_ascii_case("CONFIG")
                            && cmd[1].eq_ignore_ascii_case("SET")
                            && ((cmd[2].eq_ignore_ascii_case("appendfsync")
                                && !cmd[3].eq_ignore_ascii_case("always"))
                                || (cmd[2].eq_ignore_ascii_case("appendonly")
                                    && cmd[3].eq_ignore_ascii_case("no")))
                    })
                } else {
                    false
                }
            });
            if run.coverage.persistence_mode != PersistenceMode::AofAlways
                || toggles_fsync_non_always
            {
                assert!(
                    !has_waitaof,
                    "WAITAOF emitted when appendfsync could be non-always ({profile_name}, seed={seed})"
                );
            } else {
                assert!(
                    has_waitaof,
                    "WAITAOF missing on clean AofAlways seed ({profile_name}, seed={seed})"
                );
                saw_waitaof_on_aof_always = true;
            }

            // Stock Valkey caveat #2: no BGREWRITEAOF + FsyncDir EIO on appendonlydir unless allowed.
            let has_bgrewrite = run.schedule.atoms.iter().any(|a| {
                matches!(
                    &a.action,
                    FaultAction::ValkeyAdmin { pipeline, .. }
                        if pipeline.iter().any(|c| c.first().is_some_and(|s| s == "BGREWRITEAOF"))
                )
            });
            let has_fsync_dir_errno = run.schedule.atoms.iter().any(|a| {
                matches!(
                    &a.action,
                    FaultAction::DiskErrno { ops, path_glob, .. }
                        if ops.contains(&DiskOpKind::FsyncDir) && path_glob == "appendonlydir"
                )
            });
            assert!(
                !(has_bgrewrite && has_fsync_dir_errno),
                "Stock Bug 2 combination must not be generated in clean profiles ({profile_name}, seed={seed})"
            );

            // Check sometimes_assertions metadata.
            let assertion_ids: BTreeSet<&str> = run
                .schedule
                .sometimes_assertions
                .iter()
                .map(|a| a.id.as_str())
                .collect();
            assert!(assertion_ids.contains("crash_executed"));
            assert!(assertion_ids.contains("disk_fault_injected"));
            assert!(assertion_ids.contains("snapshot_verified"));

            if profile_name == "persistence_single" {
                if run
                    .schedule
                    .atoms
                    .iter()
                    .any(|a| matches!(a.action, FaultAction::Crash { .. }))
                {
                    saw_crash_atom += 1;
                }
                if run.schedule.atoms.iter().any(|a| {
                    matches!(
                        a.action,
                        FaultAction::DiskStall { .. }
                            | FaultAction::DiskDelay { .. }
                            | FaultAction::DiskErrno { .. }
                    )
                }) {
                    saw_disk_fault_atom += 1;
                }
            }
        }
    }

    assert!(saw_waitaof_on_aof_always);
    // Comfortably clear 20/100 sometimes_assertions thresholds.
    assert!(
        saw_crash_atom >= 100,
        "expected >= 40% crash hit rate over 250 seeds, got {saw_crash_atom}/250"
    );
    assert!(
        saw_disk_fault_atom >= 100,
        "expected >= 40% disk fault hit rate over 250 seeds, got {saw_disk_fault_atom}/250"
    );
}

#[test]
fn pairwise_matrix_achieves_zero_uncovered_pairs_across_250_seeds() {
    let profile = builtin_profile("persistence_single").expect("persistence_single");
    let seeds: Vec<u64> = (1..=250).collect();
    let report = compute_pairwise_matrix(&profile, &seeds).expect("compute_pairwise_matrix");

    assert_eq!(report.profile_id, "persistence_single");
    assert_eq!(report.seed_count, 250);
    assert!(report.total_pairs > 200);
    assert_eq!(
        report.uncovered_pairs,
        Vec::<String>::new(),
        "uncovered pairs remain: {:?}",
        report.uncovered_pairs
    );
    assert_eq!(report.covered_pairs, report.total_pairs);
}

#[test]
fn overrides_and_profile_extensions_validate_cleanly() {
    let mut profile = builtin_profile("aof_crash").expect("aof_crash");
    profile.extra_info_sections.push("memory".to_owned());
    profile
        .server_conf_overrides
        .insert("hz".to_owned(), vec!["20".to_owned()]);
    profile.command_templates.push(ProfileCommandTemplate {
        template: CommandTemplate {
            id: "custom_echo_ping".to_owned(),
            mode: TemplateMode::Single,
            mutates_state_hint: false,
            pipeline_eligible: true,
            argv: vec![
                ArgExpr::Lit {
                    val: "PING".to_owned(),
                },
                ArgExpr::Lit {
                    val: "dst".to_owned(),
                },
            ],
            watch_keys: Vec::new(),
            sub_commands: Vec::new(),
        },
        when: None,
        weights: BTreeMap::from([("writer".to_owned(), 10)]),
        tags: BTreeSet::new(),
    });
    profile.faults.director_actions.push(ProfileDirectorAction {
        id: "set_hz_40".to_owned(),
        when: None,
        schedule: DirectorActionSchedule::AdminReconfigPool { weight: 1 },
        target: SymbolicFaultTarget::Primary,
        settle_sensitive: false,
        bind_to_current_run_id: false,
        vars: BTreeMap::new(),
        pipeline: vec![vec![
            "CONFIG".to_owned(),
            "SET".to_owned(),
            "hz".to_owned(),
            "40".to_owned(),
        ]],
        pipelines: Vec::new(),
        undo_after_ms: Some(SampledUndoSpec {
            prob_pct: 100,
            min_ms: 500,
            max_ms: 500,
            max_var_minus: None,
        }),
        quiesce_undo: Some(vec![vec![
            "CONFIG".to_owned(),
            "SET".to_owned(),
            "hz".to_owned(),
            "20".to_owned(),
        ]]),
    });

    for &dur in &[8500u64, 15000, 30000] {
        let run = generate_run(&GenOptions {
            seed: 9001,
            profile: profile.clone(),
            io_threads_override: Some(4),
            duration_ms_override: Some(dur),
        })
        .expect("generate_run with overrides");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        assert_eq!(run.coverage.io_threads, 4);
        assert_eq!(run.workload.timing.stop_time_ms, dur);
        assert_eq!(run.schedule.quiesce.stop_time_ms, dur);
        assert_eq!(
            run.schedule.topology.nodes[0].valkey_config.get("hz"),
            Some(&vec!["20".to_owned()])
        );
        assert!(run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "custom_echo_ping"));
    }

    assert!(builtin_profile("nonexistent_profile").is_err());
    assert!(generate_run(&GenOptions {
        seed: 1,
        profile: builtin_profile("smoke").unwrap(),
        io_threads_override: Some(0),
        duration_ms_override: None,
    })
    .is_err());
    assert!(generate_run(&GenOptions {
        seed: 1,
        profile: builtin_profile("smoke").unwrap(),
        io_threads_override: None,
        duration_ms_override: Some(1000),
    })
    .is_err());
}

#[test]
fn validate_all_suite_json_files_under_tests_dst_suites() {
    let root = suites_root();

    // 1. Profiles.
    let profile_files = json_files_in(&root.join("profiles"));
    assert!(
        profile_files.len() >= 4,
        "expected >= 4 profile JSON files, found {}",
        profile_files.len()
    );
    let mut loaded_profiles: BTreeSet<String> = BTreeSet::new();
    for path in &profile_files {
        let prof = load_profile_from_file(path)
            .unwrap_or_else(|e| panic!("failed to load profile `{}`: {e}", path.display()));
        assert_ne!(
            prof.primary_topology_mode(),
            dst_schema::TopologyMode::Cluster,
            "cluster profile `{}` belongs under suites/cluster/profiles/",
            path.display()
        );
        loaded_profiles.insert(prof.profile_id.clone());

        // Built-in parity check + run generation check.
        if let Ok(builtin) = builtin_profile(&prof.profile_id) {
            assert_eq!(
                prof,
                builtin,
                "profile JSON `{}` diverged from builtin_profile(\"{}\")",
                path.display(),
                prof.profile_id
            );
        }
        for seed in [1u64, 7, 42] {
            let run = generate_run(&GenOptions {
                seed,
                profile: prof.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap_or_else(|e| panic!("profile `{}` seed {seed} failed: {e}", prof.profile_id));
            validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        }
    }
    for required in [
        "smoke",
        "aof_crash",
        "rdb_crash",
        "hybrid_crash",
        "persistence_single",
        "engine_stress",
        "hash_expiry",
        "scripting_functions",
        "blocking_and_pause",
        "extended_types",
        "side_effects_completeness",
        "acl_durability",
        "tls_state_machine",
        "dynamic_tx_lua",
        "adversarial_load",
        "replication_async",
        "replication_waitaof",
        "replication_engine_stress",
        "replication_hash_expiry",
        "replication_scripting_functions",
        "replication_blocking_and_pause",
        "replication_extended_types",
        "replication_side_effects_completeness",
        "replication_acl_durability",
        "replication_tls_state_machine",
        "replication_dynamic_tx_lua",
        "replication_adversarial_load",
    ] {
        assert!(
            loaded_profiles.contains(required),
            "missing profile JSON `{required}.json`"
        );
    }

    // 2. Regressions.
    let regression_files = json_files_in(&root.join("regressions"));
    assert!(
        regression_files.len() >= 14,
        "expected >= 14 regression bundles, found {}",
        regression_files.len()
    );
    let mut loaded_regressions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in &regression_files {
        let bundle = load_scenario_bundle(path)
            .unwrap_or_else(|e| panic!("failed to load regression `{}`: {e}", path.display()));
        assert_ne!(
            bundle.schedule.topology.mode,
            dst_schema::TopologyMode::Cluster,
            "cluster regression `{}` belongs under suites/cluster/regressions/",
            path.display()
        );
        assert_eq!(
            bundle.required_violations, bundle.schedule.expected_violations,
            "regression `{}` required_violations != schedule.expected_violations",
            bundle.id
        );
        loaded_regressions.insert(bundle.id, bundle.required_violations);
    }
    assert_eq!(
        loaded_regressions.get("stock_bug_u1_manifest_stat_eio"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug2_manifest_fsync_dir_eio"),
        Some(&vec!["PersistenceIntegrity".to_owned()])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_u3_stale_incr_case_a"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_u3_doomed_incr_case_b"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug3_io_threads_fsync_always"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug4_resp_aof_stream_pel_loss"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug5_everysec_bio_fsync_discard_dirty"),
        Some(&vec![
            "PersistenceIntegrity".to_owned(),
            "Linearizable".to_owned()
        ])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug6_everysec_bgrewrite_nonfinal_torn_incr"),
        Some(&vec![
            "PersistenceIntegrity".to_owned(),
            "ProcessCrash".to_owned()
        ])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug7_everysec_fsync_misconf_deadlock"),
        Some(&vec!["RecoveryLiveness".to_owned()])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug8_valkey_check_rdb_opcode_update"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug9_bgiteration_update_ptr_assert"),
        Some(&vec!["ProcessCrash".to_owned()])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug11_forkless_copy_torn_snapshot"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug16_bitfield_overflow_fail_unpropagated_key"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug17_swapdb_missing_tracking_invalidation"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug18_replica_aof_rewrite_drops_expired_hash_fields"),
        Some(&Vec::<String>::new())
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_pr4953_tls_mid_writev_leak"),
        Some(&vec!["NoFdOrEventLoopLeak".to_owned()])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_dual_channel_aof_rdb_reuse_drops_buffered_writes"),
        Some(&vec![
            "NoLostVisibility".to_owned(),
            "WaitDurability".to_owned(),
        ])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_dual_channel_chained_wrong_db_divergence"),
        Some(&vec![
            "ReplicaLineage".to_owned(),
            "ReplicationReplicaConvergence".to_owned(),
        ])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_pr5782_aof_rewrite_functions_write_err"),
        Some(&vec![
            "PersistenceIntegrity".to_owned(),
            "Linearizable".to_owned(),
        ])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_aof_mkdir_missing_parent_fsync"),
        Some(&vec![
            "AckedDurable".to_owned(),
            "NoLostVisibility".to_owned(),
        ])
    );
    assert_eq!(
        loaded_regressions.get("stock_bug_forkless_unblock_inuse_duplicate_monitor"),
        Some(&vec!["NoLostVisibility".to_owned()])
    );

    // 3. Non-clustering negative controls.
    let negctl_files = json_files_in(&root.join("negative_controls"));
    assert!(
        negctl_files.len() >= 5,
        "expected >= 5 negative control bundles, found {}",
        negctl_files.len()
    );
    let mut loaded_negctls: BTreeMap<String, (Option<String>, Vec<String>)> = BTreeMap::new();
    for path in &negctl_files {
        let bundle = load_scenario_bundle(path).unwrap_or_else(|e| {
            panic!("failed to load negative control `{}`: {e}", path.display())
        });
        assert_ne!(
            bundle.schedule.topology.mode,
            dst_schema::TopologyMode::Cluster,
            "cluster negative control `{}` belongs under suites/cluster/negative_controls/",
            path.display()
        );
        assert!(!bundle.required_violations.is_empty());
        assert!(!bundle.schedule.expected_violations.is_empty());
        loaded_negctls.insert(bundle.id, (bundle.planted_bug, bundle.required_violations));
    }

    assert_eq!(
        loaded_negctls.get("negctl_fsync_always_drop_durable"),
        Some(&(None, vec!["AckedDurable".to_owned()]))
    );
    assert_eq!(
        loaded_negctls.get("negctl_permanent_stall"),
        Some(&(None, vec!["RecoveryLiveness".to_owned()]))
    );
    assert_eq!(
        loaded_negctls.get("negctl_planted_skip_aof_fdatasync"),
        Some(&(
            Some("skip_aof_fdatasync".to_owned()),
            vec!["AckedDurable".to_owned()]
        ))
    );
    assert_eq!(
        loaded_negctls.get("negctl_planted_skip_manifest_dir_fsync"),
        Some(&(
            Some("skip_manifest_dir_fsync".to_owned()),
            vec!["AckedDurable".to_owned()]
        ))
    );
    assert_eq!(
        loaded_negctls.get("negctl_unfsynced_always_claim"),
        Some(&(
            Some("skip_aof_fdatasync".to_owned()),
            vec!["AckedDurable".to_owned()]
        ))
    );

    // 4. Optional unified Cluster suite (`suites/cluster/{profiles,conformance,negative_controls}`).
    let cluster_root = root.join("cluster");
    let cluster_profile_files = json_files_in(&cluster_root.join("profiles"));
    assert_eq!(
        cluster_profile_files.len(),
        1,
        "expected unified cluster.json profile under suites/cluster/profiles/, found {}",
        cluster_profile_files.len()
    );
    let mut loaded_cluster_profiles: BTreeSet<String> = BTreeSet::new();
    for path in &cluster_profile_files {
        let prof = load_profile_from_file(path)
            .unwrap_or_else(|e| panic!("failed to load cluster profile `{}`: {e}", path.display()));
        assert_eq!(
            prof.primary_topology_mode(),
            dst_schema::TopologyMode::Cluster
        );
        let builtin = builtin_profile(&prof.profile_id).expect("builtin cluster profile");
        assert_eq!(
            prof,
            builtin,
            "cluster profile JSON `{}` diverged from builtin_profile(\"{}\")",
            path.display(),
            prof.profile_id
        );
        for seed in [1u64, 7] {
            let run = generate_run(&GenOptions {
                seed,
                profile: prof.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap_or_else(|e| {
                panic!(
                    "cluster profile `{}` seed {seed} failed: {e}",
                    prof.profile_id
                )
            });
            validate_pair(&run.workload, &run.schedule).expect("validate_pair cluster profile");
        }
        loaded_cluster_profiles.insert(prof.profile_id);
    }
    assert!(
        loaded_cluster_profiles.contains("cluster"),
        "missing unified cluster profile JSON `cluster.json`"
    );

    let cluster_conformance_files = json_files_in(&cluster_root.join("conformance"));
    assert!(
        cluster_conformance_files.len() >= 6,
        "expected >= 6 safe-cluster conformance bundles, found {}",
        cluster_conformance_files.len()
    );
    for path in &cluster_conformance_files {
        let bundle = load_scenario_bundle(path).unwrap_or_else(|e| {
            panic!(
                "failed to load safe-cluster conformance bundle `{}`: {e}",
                path.display()
            )
        });
        assert_eq!(
            bundle.schedule.topology.mode,
            dst_schema::TopologyMode::Cluster
        );
        assert!(
            bundle.plugins.is_empty(),
            "safe-cluster invariants are built-in for Cluster runs; `{}` does not need plugins",
            bundle.id
        );
        assert!(
            bundle.required_violations.is_empty() && bundle.schedule.expected_violations.is_empty(),
            "conformance bundle `{}` represents safe-cluster PASS criteria and must have empty required/expected violations",
            bundle.id
        );
    }

    let cluster_negctl_files = json_files_in(&cluster_root.join("negative_controls"));
    let mut loaded_cluster_negctls: BTreeMap<String, (Option<String>, Vec<String>)> =
        BTreeMap::new();
    for path in &cluster_negctl_files {
        let bundle = load_scenario_bundle(path).unwrap_or_else(|e| {
            panic!(
                "failed to load cluster negative control `{}`: {e}",
                path.display()
            )
        });
        assert!(!bundle.required_violations.is_empty());
        assert!(!bundle.schedule.expected_violations.is_empty());
        loaded_cluster_negctls.insert(bundle.id, (bundle.planted_bug, bundle.required_violations));
    }
    assert_eq!(
        loaded_cluster_negctls.get("negctl_cluster_skip_nodes_conf_fsync"),
        Some(&(
            Some("skip_nodes_conf_fsync".to_owned()),
            vec!["ClusterConfigDurability".to_owned()]
        ))
    );
    assert_eq!(
        loaded_cluster_negctls.get("negctl_cluster_majority_partition_stall"),
        Some(&(None, vec!["RecoveryLiveness".to_owned()]))
    );

    // Ensure FaultClass Ord covers all 14 variants deterministically.
    let p_single = builtin_profile("persistence_single").unwrap();
    assert_eq!(p_single.faults.classes.len(), 14);
    assert!(p_single.faults.classes.contains(&FaultClass::ClientChurn));
    assert!(p_single
        .faults
        .classes
        .contains(&FaultClass::RecoveryIoError));
}

#[test]
fn s1_8_gap_closure_recovery_io_short_write_discard_dirty_and_bug_gates() {
    let profile = builtin_profile("persistence_single").expect("persistence_single");
    let mut saw_recovery_io = false;
    let mut saw_discard_dirty = false;
    let mut saw_short_write = false;
    let mut saw_unlink_errno = false;
    let mut saw_rename_errno = false;
    let mut saw_open_errno = false;
    let mut saw_appendonly_off = false;
    let mut saw_auto_gc_toggle = false;
    let mut saw_aof_inc_fsync_no = false;
    let mut saw_rdb_inc_fsync_no = false;

    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: profile.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate_run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        if cfg.get("aof-rewrite-incremental-fsync") == Some(&vec!["no".to_owned()]) {
            saw_aof_inc_fsync_no = true;
        }
        if cfg.get("rdb-save-incremental-fsync") == Some(&vec!["no".to_owned()]) {
            saw_rdb_inc_fsync_no = true;
        }

        let mut has_bgrewrite = false;
        let mut has_appendonly_off = false;
        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::DiskErrno {
                    ops,
                    path_glob,
                    error_dirty_behavior,
                    short_write_bytes,
                    ..
                } => {
                    if matches!(atom.trigger, AtomTrigger::AtomChain { .. })
                        && (ops.contains(&DiskOpKind::Open)
                            || ops.contains(&DiskOpKind::Read)
                            || ops.contains(&DiskOpKind::Stat))
                        && (path_glob.contains("manifest")
                            || path_glob.contains(".incr.aof")
                            || path_glob.contains(".base.")
                            || path_glob == "appendonlydir"
                            || path_glob == "dump.rdb")
                    {
                        saw_recovery_io = true;
                    }
                    if *error_dirty_behavior == ErrorDirtyBehavior::DiscardDirtyPages {
                        saw_discard_dirty = true;
                    }
                    if short_write_bytes.is_some() {
                        saw_short_write = true;
                    }
                    if ops.contains(&DiskOpKind::Unlink) {
                        saw_unlink_errno = true;
                    }
                    if ops.contains(&DiskOpKind::Rename) {
                        saw_rename_errno = true;
                    }
                    if ops.contains(&DiskOpKind::Open) {
                        saw_open_errno = true;
                    }
                }
                FaultAction::ValkeyAdmin { pipeline, .. } => {
                    for cmd in pipeline {
                        if cmd.first().is_some_and(|s| s == "BGREWRITEAOF") {
                            has_bgrewrite = true;
                        }
                        if cmd.len() >= 4
                            && cmd[0] == "CONFIG"
                            && cmd[1] == "SET"
                            && cmd[2] == "appendonly"
                            && cmd[3] == "no"
                        {
                            has_appendonly_off = true;
                            saw_appendonly_off = true;
                        }
                        if cmd.len() >= 4
                            && cmd[0] == "CONFIG"
                            && cmd[1] == "SET"
                            && cmd[2] == "aof-disable-auto-gc"
                        {
                            saw_auto_gc_toggle = true;
                        }
                    }
                }
                _ => {}
            }
        }
        let _ = (has_bgrewrite, has_appendonly_off);
    }

    assert!(saw_recovery_io, "expected RecoveryIoError atoms");
    assert!(saw_discard_dirty, "expected DiscardDirtyPages DiskErrno");
    assert!(saw_short_write, "expected short_write_bytes DiskErrno");
    assert!(saw_unlink_errno, "expected Unlink DiskErrno");
    assert!(saw_rename_errno, "expected Rename DiskErrno");
    assert!(saw_open_errno, "expected Open DiskErrno");
    assert!(saw_appendonly_off, "expected CONFIG SET appendonly no");
    assert!(
        saw_auto_gc_toggle,
        "expected CONFIG SET aof-disable-auto-gc"
    );
    assert!(
        saw_aof_inc_fsync_no,
        "expected aof-rewrite-incremental-fsync no"
    );
    assert!(
        saw_rdb_inc_fsync_no,
        "expected rdb-save-incremental-fsync no"
    );

    // U1 (#5810) is fixed upstream: clean profiles now naturally emit Stat EIO on
    // manifest/appendonlydir without any `allow_known_bugs` opt-in.
    let mut u1_prof = builtin_profile("aof_crash").unwrap();
    u1_prof.faults.classes = vec![FaultClass::CrashDrop, FaultClass::RecoveryIoError];
    let mut saw_u1_stat = false;
    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: u1_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("u1 generate_run");
        validate_pair(&run.workload, &run.schedule).expect("u1 validate_pair");
        if run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::DiskErrno { ops, path_glob, .. }
                    if ops.contains(&DiskOpKind::Stat)
                        && (path_glob == "appendonlydir/appendonly.aof.manifest"
                            || path_glob == "appendonlydir")
            )
        }) {
            saw_u1_stat = true;
            break;
        }
    }
    assert!(
        saw_u1_stat,
        "expected clean profile to emit Stat EIO on manifest/appendonlydir post-#5810"
    );

    // U3 (#5811) is fixed upstream: clean profiles now naturally emit `appendonly no` + `BGREWRITEAOF`
    // without any `allow_known_bugs` opt-in.
    let mut u3_prof = builtin_profile("aof_crash").unwrap();
    u3_prof.persistence.modes = vec![PersistenceMode::DynamicToggle];
    u3_prof.faults.classes = vec![
        FaultClass::AdminReconfig,
        FaultClass::BackgroundRewrite,
        FaultClass::CrashDrop,
    ];
    let mut saw_u3_combo = false;
    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: u3_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("u3 generate_run");
        validate_pair(&run.workload, &run.schedule).expect("u3 validate_pair");
        let has_bgr = run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::ValkeyAdmin { pipeline, .. }
                    if pipeline.iter().any(|c| c.first().is_some_and(|s| s == "BGREWRITEAOF"))
            )
        });
        let has_aof_off = run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::ValkeyAdmin { pipeline, .. }
                    if pipeline.iter().any(|c| c.len() >= 4 && c[2] == "appendonly" && c[3] == "no")
            )
        });
        if has_bgr && has_aof_off {
            saw_u3_combo = true;
            break;
        }
    }
    assert!(
        saw_u3_combo,
        "expected clean profile to emit appendonly no + BGREWRITEAOF post-#5811"
    );
}

#[test]
fn allow_fsync_dir_eio_during_bgrewrite_flag_and_error_paths() {
    let mut prof = builtin_profile("aof_crash").unwrap();
    prof.persistence.modes = vec![PersistenceMode::AofAlways];
    prof.faults.classes = vec![FaultClass::BackgroundRewrite, FaultClass::DiskErrno];
    prof.allow_known_bugs
        .insert(known_bugs::BUG2_FSYNC_DIR_EIO_BGREWRITE.to_owned());

    let mut saw_fsync_dir_eio = false;
    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate_run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        if run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::DiskErrno { ops, path_glob, .. }
                    if ops.contains(&DiskOpKind::FsyncDir) && path_glob == "appendonlydir"
            )
        }) {
            saw_fsync_dir_eio = true;
            break;
        }
    }
    assert!(
        saw_fsync_dir_eio,
        "expected allow_fsync_dir_eio_during_bgrewrite=true to emit FsyncDir EIO on appendonlydir"
    );

    // Nonexistent files fail cleanly with descriptive errors.
    assert!(load_profile_from_file(Path::new("/nonexistent_dst_profile.json")).is_err());
    assert!(load_scenario_bundle(Path::new("/nonexistent_dst_bundle.json")).is_err());
}

#[test]
fn s1_9_bugs4_and_5_clean_sweep_gates_and_opt_in_flags() {
    let profile = builtin_profile("persistence_single").expect("persistence_single");
    let mut saw_stream_trimmed_resp_rewrite = false;
    let mut saw_stream_trimmed_rdb_preamble = false;
    let mut saw_always_fsync_discard_dirty = false;

    for seed in 1u64..=1000 {
        let run = generate_run(&GenOptions {
            seed,
            profile: profile.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate_run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        let aof_on = cfg
            .get("appendonly")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "yes");
        let fsync_mode = cfg
            .get("appendfsync")
            .and_then(|v| v.last())
            .map(|s| s.as_str())
            .unwrap_or("everysec");
        let preamble_no = cfg
            .get("aof-use-rdb-preamble")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "no");

        let mut has_bgrewrite_or_aof_toggle = false;
        let mut has_preamble_no_reconfig = false;
        let has_admin_reconfig = run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::AdminReconfig);

        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::ValkeyAdmin { pipeline, .. } => {
                    for cmd in pipeline {
                        if cmd.first().is_some_and(|s| s == "BGREWRITEAOF")
                            || (cmd.len() >= 4 && cmd[2] == "appendonly")
                        {
                            has_bgrewrite_or_aof_toggle = true;
                        }
                        if cmd.len() >= 4 && cmd[2] == "aof-use-rdb-preamble" && cmd[3] == "no" {
                            has_preamble_no_reconfig = true;
                        }
                    }
                }
                FaultAction::DiskErrno {
                    ops,
                    path_glob,
                    error_dirty_behavior,
                    ..
                } => {
                    let is_aof_fsync = aof_on
                        && path_glob.contains(".incr.aof")
                        && ops
                            .iter()
                            .any(|o| matches!(o, DiskOpKind::Fdatasync | DiskOpKind::Fsync));
                    if is_aof_fsync
                        && *error_dirty_behavior == ErrorDirtyBehavior::DiscardDirtyPages
                    {
                        assert!(
                            fsync_mode == "always" && !has_admin_reconfig,
                            "clean sweep must not emit DiscardDirtyPages on non-always/reconfigurable AOF fdatasync (seed={seed})"
                        );
                        saw_always_fsync_discard_dirty = true;
                    }
                }
                _ => {}
            }
        }

        let has_stream_xadd = run
            .workload
            .command_templates
            .iter()
            .find(|t| t.id == "stream_xadd");
        let has_stream_xtrim = run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "stream_xtrim");
        if let Some(xadd) = has_stream_xadd {
            let xadd_has_maxlen = xadd
                .argv
                .iter()
                .any(|arg| matches!(arg, dst_schema::ArgExpr::Lit { val } if val == "MAXLEN"));
            assert!(
                xadd_has_maxlen && has_stream_xtrim,
                "Bug #4 is fixed upstream (PR #4973): clean sweeps must always emit trimmed Streams (seed={seed})"
            );
            if aof_on && (preamble_no || has_preamble_no_reconfig) && has_bgrewrite_or_aof_toggle {
                saw_stream_trimmed_resp_rewrite = true;
            } else {
                saw_stream_trimmed_rdb_preamble = true;
            }
        }
    }

    assert!(
        saw_stream_trimmed_resp_rewrite,
        "expected clean sweeps to exercise trimmed Streams under RESP AOF rewrite (Bug #4 fixed)"
    );
    assert!(
        saw_stream_trimmed_rdb_preamble,
        "expected clean sweeps to exercise trimmed Streams outside RESP AOF rewrite"
    );
    assert!(
        saw_always_fsync_discard_dirty,
        "expected clean sweeps to still exercise DiscardDirtyPages on strict appendfsync=always"
    );

    // Opt-in Bug #5 gate: allow_everysec_fsync_discard_dirty_bug = true emits DiscardDirtyPages on everysec .incr.aof fdatasync.
    let mut b5_prof = builtin_profile("aof_crash").unwrap();
    b5_prof.persistence.modes = vec![PersistenceMode::AofEverysec];
    b5_prof.faults.classes = vec![FaultClass::DiskErrno, FaultClass::CrashDrop];
    b5_prof
        .allow_known_bugs
        .insert(known_bugs::BUG5_EVERYSEC_FSYNC_DISCARD_DIRTY.to_owned());
    let mut saw_b5_combo = false;
    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: b5_prof.clone(),
            io_threads_override: Some(1),
            duration_ms_override: None,
        })
        .expect("b5 generate_run");
        validate_pair(&run.workload, &run.schedule).expect("b5 validate_pair");
        if run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::DiskErrno {
                    ops,
                    path_glob,
                    error_dirty_behavior: ErrorDirtyBehavior::DiscardDirtyPages,
                    ..
                } if ops.contains(&DiskOpKind::Fdatasync) && path_glob.contains(".incr.aof")
            )
        }) {
            saw_b5_combo = true;
            break;
        }
    }
    assert!(
        saw_b5_combo,
        "expected allow_everysec_fsync_discard_dirty_bug=true to emit DiscardDirtyPages on everysec .incr.aof fdatasync"
    );
}

#[test]
fn s1_10_bugs6_and_7_clean_sweep_gates_and_opt_in_flags() {
    let profile = builtin_profile("persistence_single").expect("persistence_single");
    let mut saw_ordered_unsynced_before_bgrewrite = false;
    let mut saw_always_fsync_errno = false;

    for seed in 1u64..=1000 {
        let run = generate_run(&GenOptions {
            seed,
            profile: profile.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate_run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        let aof_on = cfg
            .get("appendonly")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "yes");
        let fsync_mode = cfg
            .get("appendfsync")
            .and_then(|v| v.last())
            .map(|s| s.as_str())
            .unwrap_or("everysec");
        let has_admin_reconfig = run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::AdminReconfig);
        let may_be_non_always = fsync_mode != "always" || has_admin_reconfig;

        let mut unsynced_crash_id: Option<u32> = None;
        let mut bgrewrite_atom: Option<&dst_schema::FaultAtom> = None;

        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::Crash {
                    crash_policy: dst_schema::CrashPolicy::UnsyncedPrefix,
                    ..
                } => {
                    unsynced_crash_id = Some(atom.id);
                }
                FaultAction::ValkeyAdmin { pipeline, .. }
                    if pipeline
                        .iter()
                        .any(|c| c.first().is_some_and(|s| s == "BGREWRITEAOF")) =>
                {
                    bgrewrite_atom = Some(atom);
                }
                FaultAction::DiskErrno { ops, path_glob, .. } => {
                    let is_aof_fsync = aof_on
                        && path_glob.contains(".incr.aof")
                        && ops
                            .iter()
                            .any(|o| matches!(o, DiskOpKind::Fdatasync | DiskOpKind::Fsync));
                    if is_aof_fsync {
                        assert!(
                            !may_be_non_always,
                            "clean sweep must not emit Fdatasync/Fsync DiskErrno on non-always/reconfigurable .incr.aof (Bug #7, seed={seed})"
                        );
                        saw_always_fsync_errno = true;
                    }
                }
                _ => {}
            }
        }

        if aof_on && may_be_non_always {
            if let (Some(cid), Some(bgr)) = (unsynced_crash_id, bgrewrite_atom) {
                assert!(
                    cid < bgr.id
                        && matches!(
                            bgr.trigger,
                            AtomTrigger::AtomChain {
                                ref_id,
                                on: dst_schema::ChainPoint::End
                            } if ref_id == cid
                        ),
                    "clean sweep must schedule UnsyncedPrefix crash strictly before BGREWRITEAOF (Bug #6, seed={seed})"
                );
                saw_ordered_unsynced_before_bgrewrite = true;
            }
        }
    }

    assert!(
        saw_ordered_unsynced_before_bgrewrite,
        "expected clean sweeps to preserve both UnsyncedPrefix and BGREWRITEAOF ordered safely"
    );
    assert!(
        saw_always_fsync_errno,
        "expected clean sweeps to still exercise Fdatasync DiskErrno under strict appendfsync=always"
    );

    // Opt-in Bug #6 gate: allow_everysec_bgrewrite_torn_incr_bug = true schedules UnsyncedPrefix after BGREWRITEAOF.
    let mut b6_prof = builtin_profile("aof_crash").unwrap();
    b6_prof.persistence.modes = vec![PersistenceMode::AofEverysec];
    b6_prof.faults.classes = vec![
        FaultClass::BackgroundRewrite,
        FaultClass::CrashUnsyncedPrefix,
    ];
    b6_prof
        .allow_known_bugs
        .insert(known_bugs::BUG6_EVERYSEC_BGREWRITE_TORN_INCR.to_owned());
    let mut saw_b6_combo = false;
    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: b6_prof.clone(),
            io_threads_override: Some(1),
            duration_ms_override: None,
        })
        .expect("b6 generate_run");
        validate_pair(&run.workload, &run.schedule).expect("b6 validate_pair");
        let bgr_id = run.schedule.atoms.iter().find_map(|a| {
            matches!(
                &a.action,
                FaultAction::ValkeyAdmin { pipeline, .. }
                    if pipeline.iter().any(|c| c.first().is_some_and(|s| s == "BGREWRITEAOF"))
            )
            .then_some(a.id)
        });
        let crash_after_bgr = run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::Crash {
                    crash_policy: dst_schema::CrashPolicy::UnsyncedPrefix,
                    ..
                }
            ) && bgr_id.is_some_and(|bid| a.id > bid)
        });
        if crash_after_bgr {
            saw_b6_combo = true;
            break;
        }
    }
    assert!(
        saw_b6_combo,
        "expected allow_everysec_bgrewrite_torn_incr_bug=true to schedule UnsyncedPrefix after BGREWRITEAOF"
    );

    // Opt-in Bug #7 gate: allow_everysec_fsync_misconf_deadlock_bug = true emits RetainDirty Fdatasync on everysec .incr.aof.
    let mut b7_prof = builtin_profile("aof_crash").unwrap();
    b7_prof.persistence.modes = vec![PersistenceMode::AofEverysec];
    b7_prof.faults.classes = vec![FaultClass::DiskErrno, FaultClass::CrashDrop];
    b7_prof
        .allow_known_bugs
        .insert(known_bugs::BUG7_EVERYSEC_FSYNC_MISCONF_DEADLOCK.to_owned());
    let mut saw_b7_combo = false;
    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: b7_prof.clone(),
            io_threads_override: Some(1),
            duration_ms_override: None,
        })
        .expect("b7 generate_run");
        validate_pair(&run.workload, &run.schedule).expect("b7 validate_pair");
        if run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::DiskErrno {
                    ops,
                    path_glob,
                    error_dirty_behavior: ErrorDirtyBehavior::RetainDirty,
                    ..
                } if ops.contains(&DiskOpKind::Fdatasync) && path_glob.contains(".incr.aof")
            )
        }) {
            saw_b7_combo = true;
            break;
        }
    }
    assert!(
        saw_b7_combo,
        "expected allow_everysec_fsync_misconf_deadlock_bug=true to emit RetainDirty Fdatasync on everysec .incr.aof"
    );
}

#[test]
fn s2_2_replication_profiles_generate_valid_2_and_3_node_topologies_and_waitaof() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let profiles_dir = manifest_dir.join("../../suites/profiles");

    for name in ["replication_async", "replication_waitaof"] {
        let from_file = load_profile_from_file(&profiles_dir.join(format!("{name}.json")))
            .expect("load replication profile json");
        let builtin = builtin_profile(name).expect("builtin replication profile");
        assert_eq!(from_file, builtin, "profile `{name}` JSON != builtin");
    }

    let prof = builtin_profile("replication_waitaof").unwrap();
    let mut saw_2_node = false;
    let mut saw_3_node = false;
    let mut saw_sym_part = false;
    let mut saw_asym_part = false;
    let mut saw_fullresync = false;
    let mut saw_failover = false;
    let mut saw_replica_crash = false;
    let mut saw_diskless = false;
    let mut saw_forkless_disk = false;
    let mut saw_forkless_diskless = false;

    let mut saw_waitaof_both_1 = false;
    let mut saw_waitaof_both_2 = false;

    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate replication_waitaof run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        assert_eq!(
            run.schedule.topology.mode,
            dst_schema::TopologyMode::Replication
        );
        assert!(run.workload.bootstrap.wait_repl_connected);
        let n = run.schedule.topology.nodes.len();
        assert!(n == 2 || n == 3, "unexpected node count {n}");
        if n == 2 {
            saw_2_node = true;
        } else {
            saw_3_node = true;
        }
        assert!(run
            .schedule
            .topology
            .nodes
            .iter()
            .all(|node| node.simdisk_enabled));
        assert!(run.schedule.topology.nodes[1..]
            .iter()
            .all(|r| r.initial_role == dst_schema::InitialRole::Replica
                && r.initial_primary_node.as_deref() == Some("n1")));

        // Verify WAIT present on all replication_waitaof seeds, and WAITAOF quorum templates
        // emitted on appendfsync=always seeds.
        assert!(run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "wait_1"));
        if run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "waitaof_both_1")
        {
            saw_waitaof_both_1 = true;
        }
        if run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "waitaof_both_2")
        {
            saw_waitaof_both_2 = true;
        }
        assert!(run
            .workload
            .worker_pools
            .iter()
            .any(|p| p.pool_id == "pool_replica_readers"));

        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        let is_forkless = cfg
            .get("forkless-policy")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "prefer-forkless");
        let is_diskless = cfg
            .get("repl-diskless-sync")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "yes");
        if is_diskless {
            saw_diskless = true;
        }
        if is_forkless {
            if is_diskless {
                saw_forkless_diskless = true;
            } else {
                saw_forkless_disk = true;
            }
            assert_eq!(
                cfg.get("forkless-infrastructure-enabled")
                    .and_then(|v| v.last())
                    .map(String::as_str),
                Some("yes")
            );
        }

        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::NetworkPartition { links, .. } => {
                    if links
                        .iter()
                        .any(|l| l.direction == dst_schema::LinkDirection::Symmetric)
                    {
                        saw_sym_part = true;
                    }
                    if links
                        .iter()
                        .any(|l| l.direction == dst_schema::LinkDirection::OutboundOnly)
                    {
                        saw_asym_part = true;
                    }
                }
                FaultAction::ValkeyAdmin { pipeline, .. } => {
                    if pipeline.len() == 2
                        && pipeline[0].first().map(String::as_str) == Some("REPLICAOF")
                    {
                        saw_fullresync = true;
                    }
                    if pipeline
                        .iter()
                        .any(|c| c.first().map(String::as_str) == Some("FAILOVER"))
                    {
                        saw_failover = true;
                    }
                }
                FaultAction::Crash { target, .. } => {
                    if matches!(
                        target,
                        dst_schema::FaultNodeRef::Node { node_id } if node_id != "n1"
                    ) {
                        saw_replica_crash = true;
                    }
                }
                _ => {}
            }
        }
    }

    assert!(
        saw_2_node && saw_3_node,
        "expected both 2-node and 3-node seeds"
    );
    assert!(saw_sym_part, "expected symmetric partition seeds");
    assert!(saw_asym_part, "expected asymmetric partition seeds");
    assert!(saw_fullresync, "expected force_fullresync seeds");
    assert!(saw_failover, "expected role_promotion failover seeds");
    assert!(saw_replica_crash, "expected replica crash seeds");
    assert!(saw_diskless, "expected diskless sync seeds");
    assert!(saw_forkless_disk, "expected forkless disk sync seeds");
    assert!(
        saw_forkless_diskless,
        "expected forkless diskless sync seeds (Bug #8 fixed upstream in PR #5617)"
    );
    assert!(
        saw_waitaof_both_1 && saw_waitaof_both_2,
        "expected WAITAOF replica quorum templates on appendfsync=always seeds"
    );

    // Verify deterministic byte-identical generation.
    let a = generate_run(&GenOptions {
        seed: 2026,
        profile: prof.clone(),
        io_threads_override: Some(2),
        duration_ms_override: None,
    })
    .unwrap();
    let b = generate_run(&GenOptions {
        seed: 2026,
        profile: prof,
        io_threads_override: Some(2),
        duration_ms_override: None,
    })
    .unwrap();
    assert_eq!(
        serde_json::to_string(&a.workload).unwrap(),
        serde_json::to_string(&b.workload).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&a.schedule).unwrap(),
        serde_json::to_string(&b.schedule).unwrap()
    );

    // Verify replication_async omits replication WAIT/WAITAOF quorum templates.
    let async_run = generate_run(&GenOptions {
        seed: 10,
        profile: builtin_profile("replication_async").unwrap(),
        io_threads_override: None,
        duration_ms_override: None,
    })
    .unwrap();
    assert!(!async_run
        .workload
        .command_templates
        .iter()
        .any(|t| t.id.starts_with("wait_") || t.id.starts_with("waitaof_both")));

    // Verify S2.4 replication clean-sweep guards across 100 seeds:
    //  1) DiskErrno always targets CurrentRole::Primary (avoiding intentional replica serverPanic at server.c:4967).
    //  2) Multi-node RESP AOF (`aof-use-rdb-preamble no`) exercises Stream MAXLEN trimming (Bug #4 fixed in PR #4973).
    //  3) crash-memcheck-enabled is set to `no`.
    let waitaof_prof = builtin_profile("replication_waitaof").unwrap();
    for seed in 1..=100u64 {
        let run = generate_run(&GenOptions {
            seed,
            profile: waitaof_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        for node in &run.schedule.topology.nodes {
            assert_eq!(
                node.valkey_config.get("crash-memcheck-enabled"),
                Some(&vec!["no".to_owned()]),
                "seed {seed} node {} missing crash-memcheck-enabled no",
                node.node_id
            );
        }
        for atom in &run.schedule.atoms {
            if let FaultAction::DiskErrno { target, .. } = &atom.action {
                assert_eq!(
                    *target,
                    dst_schema::FaultNodeRef::CurrentRole {
                        role: dst_schema::InitialRole::Primary,
                    },
                    "seed {seed} atom {} DiskErrno must target CurrentRole::Primary",
                    atom.id
                );
            }
        }
        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        let aof_on = cfg
            .get("appendonly")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "yes");
        let preamble_no = cfg
            .get("aof-use-rdb-preamble")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "no");
        if aof_on && preamble_no {
            if let Some(xadd) = run
                .workload
                .command_templates
                .iter()
                .find(|t| t.id == "stream_xadd")
            {
                assert!(
                    xadd.argv
                        .iter()
                        .any(|e| matches!(e, dst_schema::ArgExpr::Lit { val } if val == "MAXLEN"),),
                    "seed {seed} multi-node RESP AOF should include XADD MAXLEN (Bug #4 fixed)"
                );
                assert!(
                    run.workload
                        .command_templates
                        .iter()
                        .any(|t| t.id == "stream_xtrim"),
                    "seed {seed} multi-node RESP AOF should include stream_xtrim (Bug #4 fixed)"
                );
            }
        }
    }
}

#[test]
fn s3_4_cluster_profile_generates_valid_3_and_6_node_topologies_failover_and_migrations() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let profiles_dir = manifest_dir.join("../../suites/cluster/profiles");

    let from_file = load_profile_from_file(&profiles_dir.join("cluster.json"))
        .expect("load unified cluster profile json");
    let cluster_prof = builtin_profile("cluster").expect("builtin cluster profile");
    assert_eq!(from_file, cluster_prof, "profile `cluster` JSON != builtin");

    let mut saw_3_node = false;
    let mut saw_6_node = false;
    let mut saw_cluster_failover = false;
    let mut saw_migrateslots = false;
    let mut saw_mid_migration_crash = false;
    let mut saw_bus_partition = false;
    let mut saw_nodes_conf_fault = false;
    let mut saw_best_effort_save = false;
    let mut saw_bgsave = false;
    let mut saw_unsynced_prefix = false;

    for seed in 1u64..=100 {
        let run = generate_run(&GenOptions {
            seed,
            profile: cluster_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate cluster run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair cluster");

        assert_eq!(
            run.schedule.topology.mode,
            dst_schema::TopologyMode::Cluster
        );
        assert!(run.workload.bootstrap.wait_cluster_ok);
        assert_eq!(
            run.workload.redirect_policy.mode,
            dst_schema::RedirectMode::FollowMovedAsk
        );
        match run.schedule.topology.nodes.len() {
            3 => {
                saw_3_node = true;
                assert!(!run.workload.bootstrap.wait_repl_connected);
            }
            6 | 9 => {
                saw_6_node = true;
                assert!(run.workload.bootstrap.wait_repl_connected);
            }
            other => panic!("unexpected cluster node count {other}"),
        }
        for (i, n) in run.schedule.topology.nodes.iter().enumerate() {
            assert_eq!(n.cluster_bus_port, Some(16379));
            if i < 3 {
                assert_eq!(n.initial_role, dst_schema::InitialRole::Primary);
                assert!(n.initial_slots.is_some());
            } else {
                assert_eq!(n.initial_role, dst_schema::InitialRole::Replica);
                assert_eq!(
                    n.initial_primary_node.as_deref(),
                    Some(format!("n{}", (i % 3) + 1).as_str())
                );
            }
        }
        if run.schedule.topology.nodes[0]
            .valkey_config
            .get("cluster-config-save-behavior")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "best-effort")
        {
            saw_best_effort_save = true;
        }
        for pool in &run.workload.worker_pools {
            assert_eq!(pool.dbs, vec![0]);
            assert_eq!(pool.db_switch_prob_pct, 0);
            assert!(matches!(
                pool.target,
                dst_schema::WorkerTargetPolicy::ClusterSlotMap { .. }
            ));
        }
        assert!(run
            .workload
            .command_templates
            .iter()
            .all(|t| t.id != "str_copy_other_db"));

        let mut mig_atom_id: Option<u32> = None;
        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::ValkeyAdmin { pipeline, .. } => {
                    if pipeline
                        .iter()
                        .any(|c| c.len() == 2 && c[0] == "CLUSTER" && c[1] == "FAILOVER")
                    {
                        saw_cluster_failover = true;
                    }
                    if pipeline.iter().any(|c| {
                        c.len() >= 7
                            && c[0] == "CLUSTER"
                            && c[1] == "MIGRATESLOTS"
                            && c[2] == "SLOTSRANGE"
                            && c[5] == "NODE"
                            && c[6].starts_with("@cluster_id:")
                    }) {
                        saw_migrateslots = true;
                        mig_atom_id = Some(atom.id);
                    }
                    if pipeline
                        .iter()
                        .any(|c| c.first().is_some_and(|s| s == "BGSAVE"))
                    {
                        saw_bgsave = true;
                    }
                }
                FaultAction::Crash {
                    crash_policy: dst_schema::CrashPolicy::UnsyncedPrefix,
                    ..
                } => {
                    saw_unsynced_prefix = true;
                }
                FaultAction::NetworkPartition { links, .. } => {
                    if links
                        .iter()
                        .any(|l| l.port_filter == dst_schema::PortFilter::ClusterBusPort)
                    {
                        saw_bus_partition = true;
                    }
                }
                FaultAction::DiskErrno {
                    target, path_glob, ..
                } => {
                    assert_eq!(
                        *target,
                        dst_schema::FaultNodeRef::CurrentRole {
                            role: dst_schema::InitialRole::Primary,
                        }
                    );
                    if path_glob.contains("nodes.conf") {
                        saw_nodes_conf_fault = true;
                    }
                }
                FaultAction::DiskStall { path_glob, .. }
                | FaultAction::DiskDelay { path_glob, .. } => {
                    if path_glob.contains("nodes.conf") {
                        saw_nodes_conf_fault = true;
                    }
                }
                _ => {}
            }
        }
        if let Some(mid) = mig_atom_id {
            if run.schedule.atoms.iter().any(|a| {
                matches!(a.action, FaultAction::Crash { .. })
                    && matches!(
                        a.trigger,
                        AtomTrigger::AtomChain {
                            ref_id,
                            on: dst_schema::ChainPoint::Fire
                        } if ref_id == mid
                    )
            }) {
                saw_mid_migration_crash = true;
            }
        }
    }

    assert!(
        saw_3_node && saw_6_node,
        "expected both 3-node and 6-node cluster seeds"
    );
    assert!(saw_cluster_failover, "expected CLUSTER FAILOVER seeds");
    assert!(saw_migrateslots, "expected CLUSTER MIGRATESLOTS seeds");
    assert!(
        saw_mid_migration_crash,
        "expected mid-migration crash chaining onto SlotMigration"
    );
    assert!(saw_bus_partition, "expected ClusterBusPort partition seeds");
    assert!(saw_nodes_conf_fault, "expected nodes.conf disk fault seeds");
    assert!(
        saw_best_effort_save,
        "expected cluster-config-save-behavior=best-effort seeds"
    );
    assert!(
        saw_bgsave,
        "expected BGSAVE seeds in unified strict cluster profile"
    );
    assert!(
        saw_unsynced_prefix,
        "expected CrashUnsyncedPrefix seeds in unified strict cluster profile"
    );

    // Deterministic byte-identical generation for the unified cluster profile.
    let a = generate_run(&GenOptions {
        seed: 3030,
        profile: cluster_prof.clone(),
        io_threads_override: Some(2),
        duration_ms_override: None,
    })
    .unwrap();
    let b = generate_run(&GenOptions {
        seed: 3030,
        profile: cluster_prof,
        io_threads_override: Some(2),
        duration_ms_override: None,
    })
    .unwrap();
    assert_eq!(
        serde_json::to_string(&a.workload).unwrap(),
        serde_json::to_string(&b.workload).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&a.schedule).unwrap(),
        serde_json::to_string(&b.schedule).unwrap()
    );
}

#[test]
fn m1_engine_stress_encoding_churn_activedefrag_lazyfree_and_eviction() {
    let profiles_dir = suites_root().join("profiles");
    let from_file =
        load_profile_from_file(&profiles_dir.join("engine_stress.json")).expect("engine_stress");
    let prof = builtin_profile("engine_stress").expect("builtin engine_stress");
    assert_eq!(from_file, prof, "engine_stress.json != builtin_profile");
    assert!(prof.resolved_packs.contains("packs/encoding_churn"));
    assert!(prof.resolved_packs.contains("packs/activedefrag"));

    let expected_evictions: BTreeSet<&str> = [
        "none",
        "allkeys-lru",
        "volatile-lru",
        "allkeys-lfu",
        "volatile-lfu",
        "volatile-ttl",
        "allkeys-random",
        "volatile-random",
        "noeviction",
    ]
    .into_iter()
    .collect();
    let lazyfree_keys = [
        "lazyfree-lazy-eviction",
        "lazyfree-lazy-expire",
        "lazyfree-lazy-server-del",
        "replica-lazy-flush",
        "lazyfree-lazy-user-del",
        "lazyfree-lazy-user-flush",
    ];
    let required_encoding_cfg = [
        ("hash-max-listpack-entries", "4"),
        ("hash-max-listpack-value", "16"),
        ("list-max-listpack-size", "2"),
        ("list-compress-depth", "1"),
        ("set-max-intset-entries", "4"),
        ("set-max-listpack-entries", "4"),
        ("set-max-listpack-value", "16"),
        ("zset-max-listpack-entries", "4"),
        ("zset-max-listpack-value", "16"),
    ];
    let required_defrag_cfg = [
        ("activedefrag", "yes"),
        ("active-defrag-ignore-bytes", "1mb"),
        ("active-defrag-threshold-lower", "5"),
        ("active-defrag-cycle-min", "25"),
        ("active-defrag-cycle-max", "75"),
    ];
    let required_templates = [
        "str_unlink",
        "str_set_large",
        "hash_hset_tiny",
        "hash_hdel_multi",
        "hash_unlink",
        "list_rpush_compress",
        "list_rpop",
        "list_ltrim_shrink",
        "list_unlink",
        "set_sadd_int",
        "set_sadd_bigval",
        "set_srem_int",
        "set_spop",
        "set_unlink",
        "zset_zadd_multi",
        "zset_zadd_bigval",
        "zset_zpopmax",
        "zset_zremrange",
        "zset_unlink",
    ];

    let mut seen_evictions: BTreeSet<String> = BTreeSet::new();
    let mut seen_lazyfree_modes: BTreeSet<String> = BTreeSet::new();
    let mut seen_lazyfree_yes: BTreeSet<&str> = BTreeSet::new();
    let mut seen_lazyfree_no: BTreeSet<&str> = BTreeSet::new();
    let mut saw_aof_ts_yes = false;
    let mut saw_aof_ts_no = false;
    let mut saw_bgsave = false;
    let mut saw_bgrewrite = false;
    let mut saw_forkless = false;
    let mut saw_preload_volatile = false;
    let mut saw_flushdb = false;

    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("engine_stress seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        assert!(run
            .coverage
            .axis_values
            .get("encoding_churn")
            .is_some_and(|v| v == "yes"));
        assert!(run
            .coverage
            .axis_values
            .get("activedefrag")
            .is_some_and(|v| v == "yes"));

        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        for (k, v) in required_encoding_cfg {
            assert_eq!(
                cfg.get(k),
                Some(&vec![v.to_owned()]),
                "seed {seed} missing encoding threshold {k}={v}"
            );
        }
        for (k, v) in required_defrag_cfg {
            assert_eq!(
                cfg.get(k),
                Some(&vec![v.to_owned()]),
                "seed {seed} missing activedefrag directive {k}={v}"
            );
        }
        for k in lazyfree_keys {
            let val = cfg
                .get(k)
                .and_then(|v| v.last())
                .map(String::as_str)
                .unwrap_or_else(|| panic!("seed {seed} missing lazyfree directive {k}"));
            assert!(val == "yes" || val == "no", "unexpected {k}={val}");
            if val == "yes" {
                seen_lazyfree_yes.insert(k);
            } else {
                seen_lazyfree_no.insert(k);
            }
        }
        seen_lazyfree_modes.insert(
            run.coverage
                .axis_values
                .get("lazyfree_mode")
                .map(|s| {
                    if s == "all_off" {
                        "off".to_owned()
                    } else {
                        s.clone()
                    }
                })
                .unwrap_or_else(|| "off".to_owned()),
        );

        let ev = run.coverage.eviction_mode.as_str();
        seen_evictions.insert(ev.to_owned());
        if ev == "none" {
            assert_eq!(cfg.get("maxmemory"), Some(&vec!["0".to_owned()]));
        } else {
            assert_eq!(cfg.get("maxmemory"), Some(&vec!["4mb".to_owned()]));
            assert_eq!(cfg.get("maxmemory-policy"), Some(&vec![ev.to_owned()]));
        }
        if ev.starts_with("allkeys-") || ev == "noeviction" {
            assert!(
                !run.workload.preload.enabled,
                "preload must be disabled under eviction_mode={ev} (seed={seed})"
            );
        } else if ev.starts_with("volatile-") && run.workload.preload.enabled {
            saw_preload_volatile = true;
        }

        let aof_on = cfg
            .get("appendonly")
            .and_then(|v| v.last())
            .is_some_and(|s| s == "yes");
        if aof_on {
            let ts = cfg
                .get("aof-timestamp-enabled")
                .and_then(|v| v.last())
                .map(String::as_str)
                .unwrap_or_else(|| panic!("seed {seed} missing aof-timestamp-enabled"));
            if ts == "yes" {
                assert!(run
                    .coverage
                    .axis_values
                    .get("aof_timestamp")
                    .is_some_and(|v| v == "yes"));
                saw_aof_ts_yes = true;
            } else {
                assert_eq!(ts, "no");
                assert!(run
                    .coverage
                    .axis_values
                    .get("aof_timestamp")
                    .is_none_or(|v| v != "yes"));
                saw_aof_ts_no = true;
            }
        } else {
            assert!(run
                .coverage
                .axis_values
                .get("aof_timestamp")
                .is_none_or(|v| v != "yes"));
            assert!(
                !cfg.contains_key("aof-timestamp-enabled"),
                "RdbOnly seed {seed} should not set aof-timestamp-enabled"
            );
        }

        if run.coverage.bg_op == "bgsave" {
            saw_bgsave = true;
        }
        if run.coverage.bg_op == "bgrewriteaof" {
            saw_bgrewrite = true;
        }
        if cfg.get("forkless-policy") == Some(&vec!["prefer-forkless".to_owned()]) {
            saw_forkless = true;
        }

        // All four encoding-transition collection types and templates must be active.
        let ks_ids: BTreeSet<&str> = run
            .workload
            .keyspaces
            .iter()
            .map(|k| k.id.as_str())
            .collect();
        for ks in ["ks_str", "ks_list", "ks_hash", "ks_set", "ks_zset"] {
            assert!(
                ks_ids.contains(ks),
                "engine_stress seed {seed} missing keyspace {ks}"
            );
        }
        let tpl_ids: BTreeSet<&str> = run
            .workload
            .command_templates
            .iter()
            .map(|t| t.id.as_str())
            .collect();
        for tpl in required_templates {
            assert!(
                tpl_ids.contains(tpl),
                "engine_stress seed {seed} missing template {tpl}"
            );
        }
        if tpl_ids.contains("db_flushdb") {
            assert!(
                ev.starts_with("allkeys-") || ev == "noeviction",
                "db_flushdb should only be emitted when preload is disallowed (seed={seed})"
            );
            saw_flushdb = true;
        }

        // InfoSampler includes `memory` section from extra_info_sections.
        let has_mem_info = run.workload.observer_pools.iter().any(|o| {
            matches!(
                o,
                ObserverPoolSpec::InfoSampler { sections, .. }
                    if sections.iter().any(|s| s == "memory")
            )
        });
        assert!(has_mem_info, "engine_stress must sample INFO memory");
    }

    let seen_ev_refs: BTreeSet<&str> = seen_evictions.iter().map(String::as_str).collect();
    assert_eq!(seen_ev_refs, expected_evictions);
    assert_eq!(
        seen_lazyfree_modes,
        BTreeSet::from(["off".to_owned(), "all".to_owned(), "mixed".to_owned()])
    );
    assert_eq!(seen_lazyfree_yes.len(), lazyfree_keys.len());
    assert_eq!(seen_lazyfree_no.len(), lazyfree_keys.len());
    assert!(saw_aof_ts_yes && saw_aof_ts_no);
    assert!(saw_bgsave && saw_bgrewrite && saw_forkless);
    assert!(saw_preload_volatile);
    assert!(saw_flushdb);

    // Verify server_conf_overrides can cleanly disable/tune activedefrag and maxmemory-policy.
    let mut overridden = prof.clone();
    overridden
        .server_conf_overrides
        .insert("activedefrag".to_owned(), vec!["no".to_owned()]);
    overridden.server_conf_overrides.insert(
        "active-defrag-ignore-bytes".to_owned(),
        vec!["2mb".to_owned()],
    );
    overridden
        .server_conf_overrides
        .insert("maxmemory-policy".to_owned(), vec!["noeviction".to_owned()]);
    let ov_run = generate_run(&GenOptions {
        seed: 9, // seed % 9 == 0 ("none"), overridden via maxmemory-policy
        profile: overridden,
        io_threads_override: None,
        duration_ms_override: None,
    })
    .expect("overridden engine_stress");
    validate_pair(&ov_run.workload, &ov_run.schedule).expect("validate_pair override");
    let ov_cfg = &ov_run.schedule.topology.nodes[0].valkey_config;
    assert_eq!(ov_cfg.get("activedefrag"), Some(&vec!["no".to_owned()]));
    assert_eq!(
        ov_cfg.get("active-defrag-ignore-bytes"),
        Some(&vec!["2mb".to_owned()])
    );
    assert!(ov_run
        .coverage
        .axis_values
        .get("activedefrag")
        .is_none_or(|v| v != "yes"));

    // Pairwise matrix coverage on engine_stress reaches 100% across 250 seeds.
    let seeds: Vec<u64> = (1..=250).collect();
    let report = compute_pairwise_matrix(&prof, &seeds).expect("engine_stress matrix");
    assert_eq!(
        report.uncovered_pairs,
        Vec::<String>::new(),
        "engine_stress uncovered pairs: {:?}",
        report.uncovered_pairs
    );
    assert_eq!(report.covered_pairs, report.total_pairs);
}

#[test]
fn m1_replication_chained_min_replicas_and_engine_stress() {
    let profiles_dir = suites_root().join("profiles");
    let from_file = load_profile_from_file(&profiles_dir.join("replication_engine_stress.json"))
        .expect("replication_engine_stress.json");
    let prof =
        builtin_profile("replication_engine_stress").expect("builtin replication_engine_stress");
    assert_eq!(
        from_file, prof,
        "replication_engine_stress.json != builtin_profile"
    );

    let mut saw_chained = false;
    let mut saw_star_3node = false;
    let mut saw_chained_failover = false;
    let mut saw_chained_fullresync_n3 = false;
    let mut saw_chained_partition_n2_n3 = false;
    let mut saw_min_replicas = false;
    let mut saw_min_replicas_2node = false;
    let mut saw_min_replicas_chained = false;
    let mut saw_aof_ts_yes = false;
    let mut seen_evictions: BTreeSet<String> = BTreeSet::new();

    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_engine_stress seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        assert_eq!(
            run.schedule.topology.mode,
            dst_schema::TopologyMode::Replication
        );
        assert!(run
            .coverage
            .axis_values
            .get("encoding_churn")
            .is_some_and(|v| v == "yes"));
        assert!(run
            .coverage
            .axis_values
            .get("activedefrag")
            .is_some_and(|v| v == "yes"));
        seen_evictions.insert(run.coverage.eviction_mode.clone());

        let nodes = &run.schedule.topology.nodes;
        let has_role_promotion = run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::RolePromotion);

        if run
            .coverage
            .topology_layout
            .starts_with("replication_chained")
        {
            assert_eq!(
                nodes.len(),
                3,
                "chained replication only valid on 3-node topology (seed={seed})"
            );
            assert!(!nodes[0].valkey_config.contains_key("replicaof"));
            assert!(!nodes[1].valkey_config.contains_key("replicaof"));
            assert_eq!(
                nodes[2].valkey_config.get("replicaof"),
                Some(&vec!["11.0.0.2 6379".to_owned()]),
                "chained n3 must set replicaof 11.0.0.2 6379 (seed={seed})"
            );
            assert_eq!(nodes[2].initial_primary_node.as_deref(), Some("n1"));
            assert_eq!(run.workload.bootstrap.ready_timeout_ms, 6500);
            saw_chained = true;

            for atom in &run.schedule.atoms {
                match &atom.action {
                    FaultAction::ValkeyAdmin {
                        target, pipeline, ..
                    } => {
                        for cmd in pipeline {
                            if cmd.first().map(String::as_str) == Some("FAILOVER") {
                                assert_eq!(
                                    cmd.get(2).map(String::as_str),
                                    Some("11.0.0.2"),
                                    "chained FAILOVER must target direct replica n2 (11.0.0.2), got {cmd:?} (seed={seed})"
                                );
                                saw_chained_failover = true;
                            }
                        }
                        if pipeline.len() == 2
                            && pipeline[0].first().map(String::as_str) == Some("REPLICAOF")
                            && matches!(
                                target,
                                dst_schema::FaultNodeRef::Node { node_id } if node_id == "n3"
                            )
                        {
                            assert_eq!(
                                pipeline[1].get(1).map(String::as_str),
                                Some("11.0.0.2"),
                                "chained ForceFullresync on n3 must re-attach to n2 (seed={seed})"
                            );
                            saw_chained_fullresync_n3 = true;
                        }
                    }
                    FaultAction::NetworkPartition { links, .. } => {
                        for link in links {
                            let is_n2_n3 = matches!(
                                (&link.src, &link.dst),
                                (
                                    dst_schema::PartitionEndpoint::Node { node_id: a },
                                    dst_schema::PartitionEndpoint::Node { node_id: b }
                                ) if (a == "n2" && b == "n3") || (a == "n3" && b == "n2")
                            );
                            if is_n2_n3 {
                                saw_chained_partition_n2_n3 = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else if nodes.len() == 3 {
            assert!(!nodes[2].valkey_config.contains_key("replicaof"));
            saw_star_3node = true;
        } else {
            assert_eq!(nodes.len(), 2);
            assert!(!run
                .coverage
                .topology_layout
                .starts_with("replication_chained"));
        }

        if run
            .coverage
            .axis_values
            .get("min_replicas_to_write")
            .is_some_and(|v| v == "yes")
        {
            assert!(
                !has_role_promotion,
                "min-replicas-to-write must not combine with RolePromotion (seed={seed})"
            );
            for node in nodes {
                assert_eq!(
                    node.valkey_config.get("min-replicas-to-write"),
                    Some(&vec!["1".to_owned()])
                );
                assert_eq!(
                    node.valkey_config.get("min-replicas-max-lag"),
                    Some(&vec!["2".to_owned()])
                );
            }
            saw_min_replicas = true;
            if nodes.len() == 2 {
                saw_min_replicas_2node = true;
            }
            if run
                .coverage
                .topology_layout
                .starts_with("replication_chained")
            {
                saw_min_replicas_chained = true;
            }
        } else {
            assert!(!nodes[0].valkey_config.contains_key("min-replicas-to-write"));
        }

        if run
            .coverage
            .axis_values
            .get("aof_timestamp")
            .is_some_and(|v| v == "yes")
        {
            saw_aof_ts_yes = true;
        }
    }

    assert!(saw_chained, "expected chained P -> R1 -> R2 seeds");
    assert!(saw_star_3node, "expected non-chained 3-node seeds");
    assert!(
        saw_chained_failover,
        "expected chained FAILOVER targeting n2"
    );
    assert!(
        saw_chained_fullresync_n3,
        "expected chained ForceFullresync on n3 targeting n2"
    );
    assert!(
        saw_chained_partition_n2_n3,
        "expected chained partition breaking n2 <-> n3"
    );
    assert!(saw_min_replicas, "expected min-replicas-to-write seeds");
    assert!(
        saw_min_replicas_2node,
        "expected 2-node min-replicas-to-write seeds"
    );
    assert!(
        saw_min_replicas_chained,
        "expected chained min-replicas-to-write seeds"
    );
    assert!(saw_aof_ts_yes, "expected aof-timestamp-enabled=yes seeds");
    assert_eq!(seen_evictions.len(), 9, "expected all 9 eviction modes");

    // Verify Cluster uses 8mb maxmemory for all 8 active eviction policies and disables preload
    // under allkeys-* and noeviction.
    let cluster_prof = builtin_profile("cluster").unwrap();
    let mut cluster_evictions: BTreeSet<String> = BTreeSet::new();
    for seed in 1u64..=36 {
        let run = generate_run(&GenOptions {
            seed,
            profile: cluster_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("cluster generate_run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair cluster");
        let ev = run.coverage.eviction_mode.as_str();
        cluster_evictions.insert(ev.to_owned());
        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        if ev == "none" {
            assert_eq!(cfg.get("maxmemory"), Some(&vec!["0".to_owned()]));
        } else {
            assert_eq!(cfg.get("maxmemory"), Some(&vec!["8mb".to_owned()]));
            assert_eq!(cfg.get("maxmemory-policy"), Some(&vec![ev.to_owned()]));
        }
        if ev.starts_with("allkeys-") || ev == "noeviction" {
            assert!(!run.workload.preload.enabled);
        }
    }
    assert_eq!(cluster_evictions.len(), 9);

    // Pairwise matrix coverage on replication_engine_stress reaches 100% across 300 seeds.
    let seeds: Vec<u64> = (1..=400).collect();
    let report = compute_pairwise_matrix(&prof, &seeds).expect("replication_engine_stress matrix");
    assert_eq!(
        report.uncovered_pairs,
        Vec::<String>::new(),
        "replication_engine_stress uncovered pairs: {:?}",
        report.uncovered_pairs
    );
    assert_eq!(report.covered_pairs, report.total_pairs);
}

#[test]
fn m2_hash_expiry_and_replication_hash_expiry_all_12_commands() {
    let profiles_dir = suites_root().join("profiles");
    let standalone_prof =
        load_profile_from_file(&profiles_dir.join("hash_expiry.json")).expect("hash_expiry.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("hash_expiry").expect("builtin hash_expiry")
    );
    assert!(standalone_prof.resolved_packs.contains("packs/hash_expiry"));
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/encoding_churn"));

    let repl_prof = load_profile_from_file(&profiles_dir.join("replication_hash_expiry.json"))
        .expect("replication_hash_expiry.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_hash_expiry").expect("builtin replication_hash_expiry")
    );
    assert!(repl_prof.resolved_packs.contains("packs/hash_expiry"));
    assert!(repl_prof.resolved_packs.contains("packs/encoding_churn"));
    assert!(repl_prof.resolved_packs.contains("packs/wait_commands"));

    let all_12_cmds: BTreeSet<&str> = [
        "HEXPIRE",
        "HPEXPIRE",
        "HEXPIREAT",
        "HPEXPIREAT",
        "HPERSIST",
        "HTTL",
        "HPTTL",
        "HEXPIRETIME",
        "HPEXPIRETIME",
        "HSETEX",
        "HGETEX",
        "HGETDEL",
    ]
    .into_iter()
    .collect();
    let ro_4_cmds: BTreeSet<&str> = ["HTTL", "HPTTL", "HEXPIRETIME", "HPEXPIRETIME"]
        .into_iter()
        .collect();

    // Verify every single hash-field-expiry template's Valkey 9.2 FIELDS <numfields> syntax
    // across standalone hash_expiry, replication_hash_expiry, and engine_stress.
    for prof_name in ["hash_expiry", "replication_hash_expiry", "engine_stress"] {
        let prof = builtin_profile(prof_name).unwrap();
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: prof,
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        assert!(run.coverage.active_packs.contains("packs/hash_expiry"));

        let mut seen_cmds: BTreeSet<String> = BTreeSet::new();
        let mut hsetex_flags: BTreeSet<String> = BTreeSet::new();
        let mut hgetex_flags: BTreeSet<String> = BTreeSet::new();
        let mut tpl_cmd_by_id: BTreeMap<String, String> = BTreeMap::new();

        for tpl in &run.workload.command_templates {
            let Some(ArgExpr::Lit { val: cmd }) = tpl.argv.first() else {
                continue;
            };
            tpl_cmd_by_id.insert(tpl.id.clone(), cmd.clone());
            if !all_12_cmds.contains(cmd.as_str()) {
                continue;
            }
            seen_cmds.insert(cmd.clone());

            // Validate exact `FIELDS <numfields>` count against trailing arguments.
            let fields_pos = tpl
                .argv
                .iter()
                .position(|a| matches!(a, ArgExpr::Lit { val } if val == "FIELDS"))
                .unwrap_or_else(|| panic!("{prof_name} template `{}` missing FIELDS", tpl.id));
            let num_fields: usize = match tpl.argv.get(fields_pos + 1) {
                Some(ArgExpr::Lit { val }) => val.parse().expect("numeric numfields"),
                other => panic!(
                    "{prof_name} template `{}` expected numeric numfields, got {other:?}",
                    tpl.id
                ),
            };
            let trailing = tpl.argv.len() - (fields_pos + 2);
            let expected_trailing = if cmd == "HSETEX" {
                num_fields * 2
            } else {
                num_fields
            };
            assert_eq!(
                trailing, expected_trailing,
                "{prof_name} template `{}` ({cmd}) has trailing={trailing} != expected={expected_trailing}",
                tpl.id
            );

            for arg in &tpl.argv[2..fields_pos] {
                if let ArgExpr::Lit { val } = arg {
                    if cmd == "HSETEX" {
                        hsetex_flags.insert(val.clone());
                    } else if cmd == "HGETEX" {
                        hgetex_flags.insert(val.clone());
                    }
                }
            }
        }

        let seen_refs: BTreeSet<&str> = seen_cmds.iter().map(String::as_str).collect();
        assert_eq!(
            seen_refs, all_12_cmds,
            "{prof_name} must emit all 12 hash field expiration commands"
        );
        for flag in ["EX", "PX", "EXAT", "PXAT", "KEEPTTL"] {
            assert!(
                hsetex_flags.contains(flag),
                "{prof_name} missing HSETEX {flag} template"
            );
        }
        for flag in ["EX", "PX", "EXAT", "PXAT", "PERSIST"] {
            assert!(
                hgetex_flags.contains(flag),
                "{prof_name} missing HGETEX {flag} template"
            );
        }

        // Check condition & timestamp value generators.
        let conds = match run.workload.value_generators.get("v_hexpire_cond") {
            Some(dst_schema::ValueGenSpec::EnumSet { values }) => values,
            other => panic!("{prof_name} missing v_hexpire_cond: {other:?}"),
        };
        for c in ["NX", "XX", "GT", "LT"] {
            assert!(conds.iter().any(|v| v == c));
        }
        let hsetex_conds = match run.workload.value_generators.get("v_hsetex_cond") {
            Some(dst_schema::ValueGenSpec::EnumSet { values }) => values,
            other => panic!("{prof_name} missing v_hsetex_cond: {other:?}"),
        };
        for c in ["FNX", "FXX"] {
            assert!(hsetex_conds.iter().any(|v| v == c));
        }
        for (gen_name, epoch) in [
            ("v_hexpire_at_sec", 946_684_800i64),
            ("v_hexpire_at_ms", 946_684_800_000i64),
        ] {
            let vals = match run.workload.value_generators.get(gen_name) {
                Some(dst_schema::ValueGenSpec::EnumSet { values }) => values,
                other => panic!("{prof_name} missing {gen_name}: {other:?}"),
            };
            let parsed: Vec<i64> = vals.iter().map(|s| s.parse().unwrap()).collect();
            assert!(
                parsed.iter().any(|&v| v < epoch),
                "{gen_name} must include a past timestamp for immediate expiry"
            );
            assert!(
                parsed.iter().any(|&v| v > epoch && v < epoch + 20_000),
                "{gen_name} must include near-future timestamps"
            );
            assert!(
                parsed
                    .iter()
                    .any(|&v| v >= epoch + if epoch > 10_000_000_000 { 60_000 } else { 60 }),
                "{gen_name} must include far-future timestamps surviving to snapshot"
            );
        }

        // Reader & replica-reader pools must include all 4 read-only TTL commands and NEVER HGETEX.
        for pool in &run.workload.worker_pools {
            if pool.pool_id == "pool_readers" || pool.pool_id == "pool_replica_readers" {
                let pool_cmds: BTreeSet<&str> = pool
                    .weights
                    .iter()
                    .filter_map(|tw| tpl_cmd_by_id.get(&tw.template_id).map(String::as_str))
                    .collect();
                for ro in &ro_4_cmds {
                    assert!(
                        pool_cmds.contains(ro),
                        "{prof_name} pool `{}` missing read-only command {ro}",
                        pool.pool_id
                    );
                }
                assert!(
                    !pool_cmds.contains("HGETEX"),
                    "{prof_name} pool `{}` must not issue WRITE-flagged HGETEX",
                    pool.pool_id
                );
            }
        }
    }

    // Smoke and persistence_single must remain free of hash-field-expiry templates.
    for untouched in ["smoke", "persistence_single"] {
        let run = generate_run(&GenOptions {
            seed: 7,
            profile: builtin_profile(untouched).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run.coverage.active_packs.contains("packs/hash_expiry"));
        for tpl in &run.workload.command_templates {
            if let Some(ArgExpr::Lit { val }) = tpl.argv.first() {
                assert!(
                    !all_12_cmds.contains(val.as_str()),
                    "{untouched} should not emit {val}"
                );
            }
        }
    }

    // Sweep standalone hash_expiry across 250 seeds: encoding churn, clock faults, bg ops, matrix.
    let mut saw_clock_jump = false;
    let mut saw_clock_skew = false;
    let mut saw_bgsave = false;
    let mut saw_bgrewrite = false;
    let mut saw_forkless = false;
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("hash_expiry seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair hash_expiry");
        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        assert_eq!(
            cfg.get("hash-max-listpack-entries"),
            Some(&vec!["4".to_owned()])
        );
        assert_eq!(
            cfg.get("hash-max-listpack-value"),
            Some(&vec!["16".to_owned()])
        );
        assert!(run.workload.keyspaces.iter().any(|k| k.id == "ks_hash"));
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::ClockJump)
        {
            saw_clock_jump = true;
        }
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::ClockSkew)
        {
            saw_clock_skew = true;
        }
        if run.coverage.bg_op == "bgsave" {
            saw_bgsave = true;
        }
        if run.coverage.bg_op == "bgrewriteaof" {
            saw_bgrewrite = true;
        }
        if cfg.get("forkless-policy") == Some(&vec!["prefer-forkless".to_owned()]) {
            saw_forkless = true;
        }
    }
    assert!(saw_clock_jump && saw_clock_skew);
    assert!(saw_bgsave && saw_bgrewrite && saw_forkless);

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("hash_expiry pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "hash_expiry uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // Sweep replication_hash_expiry across 300 seeds: 2-node, 3-node star, 3-node chained, matrix.
    let mut saw_2node = false;
    let mut saw_3node_star = false;
    let mut saw_3node_chained = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_hash_expiry seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair replication_hash_expiry");
        match run.schedule.topology.nodes.len() {
            2 => saw_2node = true,
            3 if run
                .coverage
                .topology_layout
                .starts_with("replication_chained") =>
            {
                saw_3node_chained = true
            }
            3 => saw_3node_star = true,
            other => panic!("unexpected node count {other}"),
        }
    }
    assert!(saw_2node && saw_3node_star && saw_3node_chained);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_hash_expiry pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_hash_expiry uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );
}

fn sha1_hex(input: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}",
        h[0], h[1], h[2], h[3], h[4]
    )
}

#[test]
fn m3_scripting_functions_and_replication_profiles_catalog_and_matrix() {
    let read_script = |name: &str| -> String {
        std::fs::read_to_string(suites_root().join("scripts").join(name))
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    };
    let dstlib_code = read_script("dstlib.lua");
    let dsttmp_v1_code = read_script("dsttmp_v1.lua");
    let dsttmp_v2_code = read_script("dsttmp_v2.lua");
    let eval_cas_script = read_script("eval_cas.lua");
    let eval_encode_loop_script = read_script("eval_encode_loop.lua");
    let eval_ro_read_script = read_script("eval_ro_read.lua");
    let eval_partial_err_script = read_script("eval_partial_err.lua");
    #[allow(non_snake_case)]
    let (DSTLIB_CODE, DSTTMP_V1_CODE, DSTTMP_V2_CODE) = (
        dstlib_code.as_str(),
        dsttmp_v1_code.as_str(),
        dsttmp_v2_code.as_str(),
    );
    #[allow(non_snake_case)]
    let (EVAL_CAS_SCRIPT, EVAL_ENCODE_LOOP_SCRIPT, EVAL_RO_READ_SCRIPT, EVAL_PARTIAL_ERR_SCRIPT) = (
        eval_cas_script.as_str(),
        eval_encode_loop_script.as_str(),
        eval_ro_read_script.as_str(),
        eval_partial_err_script.as_str(),
    );
    const EVAL_CAS_SHA1: &str = "912cd46104d75637129fec2999e59375c3243f66";
    const EVAL_ENCODE_LOOP_SHA1: &str = "6323bc3c680a9185b3cb475cd0d7ef1fa1c3e2a5";
    const EVAL_RO_READ_SHA1: &str = "e7734d67e2c36722ea2f59b9e0a7880a7cad3cb4";
    const EVAL_PARTIAL_ERR_SHA1: &str = "4c3b6869248b4e653cd103ba22e920c903c41f47";
    use dst_schema::EndpointSelector;

    // 1. Independently verify RFC 3174 SHA-1 helper and all 4 script SHA-1 constants.
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    let expected_shas: BTreeMap<&str, &str> = BTreeMap::from([
        (EVAL_CAS_SHA1, EVAL_CAS_SCRIPT),
        (EVAL_ENCODE_LOOP_SHA1, EVAL_ENCODE_LOOP_SCRIPT),
        (EVAL_RO_READ_SHA1, EVAL_RO_READ_SCRIPT),
        (EVAL_PARTIAL_ERR_SHA1, EVAL_PARTIAL_ERR_SCRIPT),
    ]);
    for (&sha, &script) in &expected_shas {
        assert_eq!(sha.len(), 40);
        assert!(sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(
            sha1_hex(script.as_bytes()),
            sha,
            "SHA-1 mismatch for script `{script}`"
        );
    }

    // 2. Profile JSON parity with builtin_profile().
    let standalone_prof =
        load_profile_from_file(&suites_root().join("profiles/scripting_functions.json"))
            .expect("load scripting_functions.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("scripting_functions").unwrap()
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/scripting_functions"));
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/encoding_churn"));

    let repl_prof = load_profile_from_file(
        &suites_root().join("profiles/replication_scripting_functions.json"),
    )
    .expect("load replication_scripting_functions.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_scripting_functions").unwrap()
    );
    assert!(repl_prof
        .resolved_packs
        .contains("packs/scripting_functions"));
    assert!(repl_prof.resolved_packs.contains("packs/encoding_churn"));
    assert!(repl_prof.resolved_packs.contains("packs/wait_commands"));

    let core_cmds: BTreeSet<&str> = [
        "EVAL",
        "EVALSHA",
        "EVAL_RO",
        "EVALSHA_RO",
        "SCRIPT",
        "FUNCTION",
        "FCALL",
        "FCALL_RO",
    ]
    .into_iter()
    .collect();
    let ro_script_cmds: BTreeSet<&str> =
        ["EVAL_RO", "EVALSHA_RO", "FCALL_RO"].into_iter().collect();
    let forbidden_reader_cmds: BTreeSet<&str> = ["EVAL", "EVALSHA", "FCALL", "FUNCTION", "SCRIPT"]
        .into_iter()
        .collect();

    // 3. Structural & catalog verification on both standalone and replication profiles.
    for prof_name in ["scripting_functions", "replication_scripting_functions"] {
        let prof = builtin_profile(prof_name).unwrap();
        let is_repl = prof_name == "replication_scripting_functions";
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: prof,
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        assert!(run
            .coverage
            .active_packs
            .contains("packs/scripting_functions"));

        // Bootstrap init_commands: dstlib loaded ONCE on n1 with reapply_on_run_id_change=false
        // BEFORE SAVE; all 4 scripts pre-loaded with reapply_on_run_id_change=false.
        let init = &run.workload.bootstrap.init_commands;
        let dstlib_pos = init
            .iter()
            .position(|ic| {
                ic.argv == ["FUNCTION", "LOAD", "REPLACE", DSTLIB_CODE]
                    && ic.target
                        == EndpointSelector::Node {
                            node_id: "n1".to_owned(),
                        }
                    && !ic.reapply_on_run_id_change
            })
            .unwrap_or_else(|| {
                panic!("{prof_name} missing bootstrap FUNCTION LOAD REPLACE dstlib on n1")
            });
        let save_pos = init
            .iter()
            .position(|ic| ic.argv == ["SAVE"] && !ic.reapply_on_run_id_change)
            .unwrap_or_else(|| panic!("{prof_name} missing bootstrap SAVE"));
        assert!(
            dstlib_pos < save_pos,
            "{prof_name} bootstrap dstlib load must precede SAVE so dump.rdb contains RDB_OPCODE_FUNCTION2"
        );
        if is_repl {
            let wait_pos = init
                .iter()
                .position(|ic| {
                    ic.argv.first().is_some_and(|s| s == "WAIT")
                        && ic.target
                            == EndpointSelector::Node {
                                node_id: "n1".to_owned(),
                            }
                        && !ic.reapply_on_run_id_change
                })
                .expect("replication bootstrap must WAIT after FUNCTION LOAD dstlib");
            assert!(dstlib_pos < wait_pos && wait_pos < save_pos);
        }
        let expected_script_target = if is_repl {
            EndpointSelector::AllNodes
        } else {
            EndpointSelector::Node {
                node_id: "n1".to_owned(),
            }
        };
        for &script in expected_shas.values() {
            assert!(
                init.iter().any(|ic| {
                    ic.argv == ["SCRIPT", "LOAD", script]
                        && ic.target == expected_script_target
                        && !ic.reapply_on_run_id_change
                }),
                "{prof_name} missing bootstrap SCRIPT LOAD for `{script}`"
            );
        }

        // Templates: all core commands, valid SHA-1s, valid dsttmp v1/v2, reader-pool isolation.
        let mut seen_cmds: BTreeSet<String> = BTreeSet::new();
        let mut seen_evalsha_digests: BTreeSet<String> = BTreeSet::new();
        let mut seen_fn_subcmds: BTreeSet<String> = BTreeSet::new();
        let mut seen_script_subcmds: BTreeSet<String> = BTreeSet::new();
        let mut saw_dsttmp_v1 = false;
        let mut saw_dsttmp_v2 = false;
        let mut saw_fn_load_noreplace = false;
        let mut tpl_cmd_by_id: BTreeMap<String, String> = BTreeMap::new();

        for tpl in &run.workload.command_templates {
            let Some(ArgExpr::Lit { val: cmd }) = tpl.argv.first() else {
                continue;
            };
            tpl_cmd_by_id.insert(tpl.id.clone(), cmd.clone());
            if !core_cmds.contains(cmd.as_str()) {
                continue;
            }
            seen_cmds.insert(cmd.clone());
            match cmd.as_str() {
                "EVALSHA" | "EVALSHA_RO" => {
                    let Some(ArgExpr::Lit { val: sha }) = tpl.argv.get(1) else {
                        panic!("{prof_name} template `{}` missing literal SHA", tpl.id);
                    };
                    assert!(
                        expected_shas.contains_key(sha.as_str()),
                        "{prof_name} template `{}` uses unrecognized SHA `{sha}`",
                        tpl.id
                    );
                    seen_evalsha_digests.insert(sha.clone());
                }
                "FUNCTION" => {
                    if let Some(ArgExpr::Lit { val: sub }) = tpl.argv.get(1) {
                        seen_fn_subcmds.insert(sub.clone());
                        if sub == "LOAD" {
                            if tpl.argv.len() == 3 {
                                saw_fn_load_noreplace = true;
                            }
                            if let Some(ArgExpr::Lit { val: code }) = tpl.argv.last() {
                                if code == DSTTMP_V1_CODE {
                                    saw_dsttmp_v1 = true;
                                } else if code == DSTTMP_V2_CODE {
                                    saw_dsttmp_v2 = true;
                                }
                            }
                        }
                    }
                }
                "SCRIPT" => {
                    if let Some(ArgExpr::Lit { val: sub }) = tpl.argv.get(1) {
                        seen_script_subcmds.insert(sub.clone());
                    }
                }
                _ => {}
            }
        }

        let seen_refs: BTreeSet<&str> = seen_cmds.iter().map(String::as_str).collect();
        assert_eq!(
            seen_refs, core_cmds,
            "{prof_name} missing script/function commands"
        );
        assert_eq!(
            seen_evalsha_digests.len(),
            4,
            "{prof_name} must exercise EVALSHA/EVALSHA_RO across all 4 catalog scripts"
        );
        assert!(seen_fn_subcmds.contains("LOAD") && seen_fn_subcmds.contains("DELETE"));
        assert!(seen_script_subcmds.contains("LOAD") && seen_script_subcmds.contains("FLUSH"));
        assert!(saw_dsttmp_v1 && saw_dsttmp_v2 && saw_fn_load_noreplace);

        for pool in &run.workload.worker_pools {
            if pool.pool_id == "pool_readers" || pool.pool_id == "pool_replica_readers" {
                let pool_cmds: BTreeSet<&str> = pool
                    .weights
                    .iter()
                    .filter_map(|tw| tpl_cmd_by_id.get(&tw.template_id).map(String::as_str))
                    .collect();
                for ro in &ro_script_cmds {
                    assert!(
                        pool_cmds.contains(ro),
                        "{prof_name} pool `{}` missing read-only command {ro}",
                        pool.pool_id
                    );
                }
                for bad in &forbidden_reader_cmds {
                    assert!(
                        !pool_cmds.contains(bad),
                        "{prof_name} pool `{}` must not emit write/admin command {bad}",
                        pool.pool_id
                    );
                }
            }
        }
    }

    // 4. Untouched baseline profiles must remain free of scripting_functions templates.
    for untouched in ["smoke", "persistence_single"] {
        let run = generate_run(&GenOptions {
            seed: 7,
            profile: builtin_profile(untouched).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run
            .coverage
            .active_packs
            .contains("packs/scripting_functions"));
        for tpl in &run.workload.command_templates {
            if let Some(ArgExpr::Lit { val }) = tpl.argv.first() {
                assert!(
                    !core_cmds.contains(val.as_str()),
                    "{untouched} should not emit {val}"
                );
            }
        }
    }

    // 5. Sweep standalone scripting_functions across 250 seeds + pairwise matrix.
    let mut saw_fn_flush_seed = false;
    let mut saw_pure_bootstrap_seed = false;
    let mut saw_bgsave = false;
    let mut saw_bgrewrite = false;
    let mut saw_forkless = false;
    let mut saw_clock_jump = false;
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("scripting_functions seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair scripting_functions");
        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        assert_eq!(
            cfg.get("hash-max-listpack-entries"),
            Some(&vec!["4".to_owned()])
        );
        assert_eq!(
            cfg.get("list-max-listpack-size"),
            Some(&vec!["2".to_owned()])
        );
        for ks_id in ["ks_str", "ks_hash", "ks_list"] {
            assert!(run.workload.keyspaces.iter().any(|k| k.id == ks_id));
        }
        let has_fn_flush = run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "fn_flush");
        let has_dstlib_reload = run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "fn_load_dstlib_replace");
        assert_eq!(
            has_fn_flush, has_dstlib_reload,
            "FUNCTION FLUSH and dstlib reload must be paired (seed={seed})"
        );
        if has_fn_flush {
            saw_fn_flush_seed = true;
        } else {
            saw_pure_bootstrap_seed = true;
        }
        if run.coverage.bg_op == "bgsave" {
            saw_bgsave = true;
        }
        if run.coverage.bg_op == "bgrewriteaof" {
            saw_bgrewrite = true;
        }
        if cfg.get("forkless-policy") == Some(&vec!["prefer-forkless".to_owned()]) {
            saw_forkless = true;
        }
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::ClockJump)
        {
            saw_clock_jump = true;
        }
    }
    assert!(saw_fn_flush_seed && saw_pure_bootstrap_seed);
    assert!(saw_bgsave && saw_bgrewrite && saw_forkless && saw_clock_jump);

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("scripting_functions pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "scripting_functions uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 6. Sweep replication_scripting_functions across 300 seeds + pairwise matrix.
    let mut saw_2node = false;
    let mut saw_3node_star = false;
    let mut saw_3node_chained = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_scripting_functions seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_scripting_functions");
        // Replication seeds keep dstlib strictly single-shot bootstrap (no FUNCTION FLUSH).
        assert!(!run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "fn_flush" || t.id == "fn_load_dstlib_replace"));
        let expected_wait = if run
            .coverage
            .topology_layout
            .starts_with("replication_chained")
        {
            "1"
        } else if run.schedule.topology.nodes.len() == 3 {
            "2"
        } else {
            "1"
        };
        assert!(run
            .workload
            .bootstrap
            .init_commands
            .iter()
            .any(|ic| ic.argv == ["WAIT", expected_wait, "2000"]));
        match run.schedule.topology.nodes.len() {
            2 => saw_2node = true,
            3 if run
                .coverage
                .topology_layout
                .starts_with("replication_chained") =>
            {
                saw_3node_chained = true
            }
            3 => saw_3node_star = true,
            other => panic!("unexpected node count {other}"),
        }
    }
    assert!(saw_2node && saw_3node_star && saw_3node_chained);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_scripting_functions pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_scripting_functions uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );
}

#[test]
fn m4_blocking_and_pause_and_replication_profiles_and_matrix() {
    use dst_schema::{EndpointSelector, FaultNodeRef, InitialRole};

    // 1. Profile JSON parity with builtin_profile().
    let standalone_prof =
        load_profile_from_file(&suites_root().join("profiles/blocking_and_pause.json"))
            .expect("load blocking_and_pause.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("blocking_and_pause").unwrap()
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/blocking_and_pause"));

    let repl_prof =
        load_profile_from_file(&suites_root().join("profiles/replication_blocking_and_pause.json"))
            .expect("load replication_blocking_and_pause.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_blocking_and_pause").unwrap()
    );
    assert!(repl_prof
        .resolved_packs
        .contains("packs/blocking_and_pause"));
    assert!(repl_prof.resolved_packs.contains("packs/wait_commands"));

    let all_8_blocking_cmds: BTreeSet<&str> = [
        "BLPOP",
        "BRPOP",
        "BLMOVE",
        "BZPOPMIN",
        "BZPOPMAX",
        "BZMPOP",
        "XREAD",
        "XREADGROUP",
    ]
    .into_iter()
    .collect();

    // 2. Structural checks across standalone and replication profiles.
    for prof_name in ["blocking_and_pause", "replication_blocking_and_pause"] {
        let prof = builtin_profile(prof_name).unwrap();
        let is_repl = prof_name == "replication_blocking_and_pause";
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        assert!(run
            .coverage
            .active_packs
            .contains("packs/blocking_and_pause"));

        // Keyspaces: String, List, ZSet, Stream must all be active.
        for ks_id in ["ks_str", "ks_list", "ks_zset", "ks_stream"] {
            assert!(
                run.workload.keyspaces.iter().any(|k| k.id == ks_id),
                "{prof_name} missing keyspace `{ks_id}`"
            );
        }
        let stream_ks = run
            .workload
            .keyspaces
            .iter()
            .find(|k| k.id == "ks_stream")
            .unwrap();

        // Bootstrap init_commands: XGROUP CREATE st:{i} g1 0 MKSTREAM for all stream keys BEFORE SAVE.
        let init = &run.workload.bootstrap.init_commands;
        let save_pos = init
            .iter()
            .position(|ic| ic.argv == ["SAVE"] && !ic.reapply_on_run_id_change)
            .expect("bootstrap SAVE");
        for idx in 0..stream_ks.count {
            let expected = [
                "XGROUP".to_owned(),
                "CREATE".to_owned(),
                format!("st:{idx}"),
                "g1".to_owned(),
                "0".to_owned(),
                "MKSTREAM".to_owned(),
            ];
            let pos = init
                .iter()
                .position(|ic| {
                    ic.argv == expected
                        && ic.target
                            == EndpointSelector::Node {
                                node_id: "n1".to_owned(),
                            }
                        && !ic.reapply_on_run_id_change
                })
                .unwrap_or_else(|| {
                    panic!("{prof_name} missing bootstrap XGROUP CREATE for st:{idx}")
                });
            assert!(pos < save_pos);
        }
        if is_repl {
            let wait_pos = init
                .iter()
                .position(|ic| ic.argv.first().is_some_and(|s| s == "WAIT"))
                .expect("replication bootstrap WAIT");
            assert!(wait_pos < save_pos);
        }

        // Templates: all 8 blocking commands present, all pipeline_eligible == false, valid BZMPOP.
        let mut seen_blocking: BTreeSet<String> = BTreeSet::new();
        let mut blocking_tpl_ids: BTreeSet<String> = BTreeSet::new();
        let mut tpl_cmd_by_id: BTreeMap<String, String> = BTreeMap::new();
        for tpl in &run.workload.command_templates {
            let Some(ArgExpr::Lit { val: cmd }) = tpl.argv.first() else {
                continue;
            };
            tpl_cmd_by_id.insert(tpl.id.clone(), cmd.clone());
            if !all_8_blocking_cmds.contains(cmd.as_str()) {
                continue;
            }
            let is_blocking_tpl = (cmd != "XREADGROUP" && cmd != "XREAD")
                || tpl
                    .argv
                    .iter()
                    .any(|a| matches!(a, ArgExpr::Lit { val } if val == "BLOCK"));
            if !is_blocking_tpl {
                continue;
            }
            seen_blocking.insert(cmd.clone());
            blocking_tpl_ids.insert(tpl.id.clone());
            assert!(
                !tpl.pipeline_eligible,
                "{prof_name} blocking template `{}` must have pipeline_eligible=false",
                tpl.id
            );
            if cmd == "BZMPOP" {
                let numkeys: usize = match tpl.argv.get(2) {
                    Some(ArgExpr::Lit { val }) => val.parse().expect("BZMPOP numkeys"),
                    other => panic!("unexpected BZMPOP numkeys: {other:?}"),
                };
                assert_eq!(tpl.argv.len(), 3 + numkeys + 3);
                assert!(matches!(
                    tpl.argv.get(3 + numkeys + 1),
                    Some(ArgExpr::Lit { val }) if val == "COUNT"
                ));
            }
        }
        let seen_refs: BTreeSet<&str> = seen_blocking.iter().map(String::as_str).collect();
        assert_eq!(
            seen_refs, all_8_blocking_cmds,
            "{prof_name} must emit all 8 blocking commands"
        );

        // Dedicated `pool_blockers` pool checks + reader-pool isolation.
        let blockers = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_blockers")
            .expect("pool_blockers must exist");
        assert!((2..=4).contains(&blockers.count));
        assert_eq!(blockers.pipeline.prob_pct, 0);
        assert_eq!(blockers.op_timeout_ms, Some(4000));
        assert!(blockers.abrupt_disconnect.prob_pct >= 10);
        assert_eq!(blockers.abrupt_disconnect.delay_after_send_us.min, 20_000);
        assert_eq!(blockers.abrupt_disconnect.delay_after_send_us.max, 150_000);
        let blocker_cmds: BTreeSet<&str> = blockers
            .weights
            .iter()
            .filter_map(|tw| tpl_cmd_by_id.get(&tw.template_id).map(String::as_str))
            .collect();
        assert_eq!(blocker_cmds, all_8_blocking_cmds);

        for pool in &run.workload.worker_pools {
            if pool.pool_id == "pool_readers" || pool.pool_id == "pool_replica_readers" {
                for tw in &pool.weights {
                    assert!(
                        !blocking_tpl_ids.contains(&tw.template_id),
                        "{prof_name} reader pool `{}` must not issue blocking template `{}`",
                        pool.pool_id,
                        tw.template_id
                    );
                }
            }
        }

        // Tight duration_ms_override must still generate a schema-valid schedule.
        let tight = generate_run(&GenOptions {
            seed: 42,
            profile: prof,
            io_threads_override: None,
            duration_ms_override: Some(6000),
        })
        .expect("tight 6000ms duration_ms_override");
        validate_pair(&tight.workload, &tight.schedule).expect("validate tight 6000ms pair");
    }

    // 3. Untouched baseline profiles must remain free of blocking_and_pause features.
    for untouched in ["smoke", "persistence_single"] {
        let run = generate_run(&GenOptions {
            seed: 7,
            profile: builtin_profile(untouched).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run
            .coverage
            .active_packs
            .contains("packs/blocking_and_pause"));
        assert!(!run
            .workload
            .worker_pools
            .iter()
            .any(|p| p.pool_id == "pool_blockers"));
        for tpl in &run.workload.command_templates {
            if let Some(ArgExpr::Lit { val }) = tpl.argv.first() {
                let is_blocking_tpl = all_8_blocking_cmds.contains(val.as_str())
                    && ((val != "XREADGROUP" && val != "XREAD")
                        || tpl
                            .argv
                            .iter()
                            .any(|a| matches!(a, ArgExpr::Lit { val: a } if a == "BLOCK")));
                assert!(
                    !is_blocking_tpl,
                    "{untouched} should not emit blocking template `{}` ({val})",
                    tpl.id
                );
            }
        }
    }

    // 4. Sweep standalone blocking_and_pause across 250 seeds + pairwise matrix.
    let mut saw_pause_write = false;
    let mut saw_pause_all = false;
    let mut saw_explicit_unpause = false;
    let mut saw_natural_expiry = false;
    let mut saw_two_pauses = false;
    let mut saw_clock_jump = false;
    let mut saw_clock_skew = false;
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("blocking_and_pause seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair blocking_and_pause");

        let mut pause_windows: Vec<(u64, u64)> = Vec::new();
        for atom in &run.schedule.atoms {
            if let FaultAction::ValkeyAdmin {
                pipeline,
                undo_after_ms,
                quiesce_undo,
                ..
            } = &atom.action
            {
                if pipeline
                    .first()
                    .is_some_and(|c| c.len() == 4 && c[0] == "CLIENT" && c[1] == "PAUSE")
                {
                    let pause_ms: u64 = pipeline[0][2].parse().expect("pause ms");
                    assert!((300..=800).contains(&pause_ms));
                    assert_eq!(
                        quiesce_undo.as_deref(),
                        Some(&[vec!["CLIENT".to_owned(), "UNPAUSE".to_owned()]][..])
                    );
                    assert!(
                        atom.window.until_ms + pause_ms < run.schedule.quiesce.fault_stop_ms,
                        "CLIENT PAUSE must end strictly before fault_stop_ms (seed={seed})"
                    );
                    if pipeline[0][3] == "WRITE" {
                        saw_pause_write = true;
                    } else if pipeline[0][3] == "ALL" {
                        saw_pause_all = true;
                    } else {
                        panic!("unexpected CLIENT PAUSE mode {}", pipeline[0][3]);
                    }
                    if undo_after_ms.is_some() {
                        saw_explicit_unpause = true;
                    } else {
                        saw_natural_expiry = true;
                    }
                    pause_windows.push((atom.window.after_ms, atom.window.until_ms + pause_ms));
                }
            }
        }
        assert!(
            !pause_windows.is_empty(),
            "blocking_and_pause seed={seed} missing CLIENT PAUSE atom"
        );
        if pause_windows.len() >= 2 {
            saw_two_pauses = true;
            assert!(
                pause_windows[0].1 < pause_windows[1].0,
                "overlapping CLIENT PAUSE windows on seed={seed}: {pause_windows:?}"
            );
        }
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::ClockJump)
        {
            saw_clock_jump = true;
        }
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::ClockSkew)
        {
            saw_clock_skew = true;
        }
    }
    assert!(saw_pause_write && saw_pause_all);
    assert!(saw_explicit_unpause && saw_natural_expiry && saw_two_pauses);
    assert!(saw_clock_jump && saw_clock_skew);

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("blocking_and_pause pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "blocking_and_pause uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 5. Sweep replication_blocking_and_pause across 300 seeds + pairwise matrix.
    let mut saw_2node = false;
    let mut saw_3node_star = false;
    let mut saw_3node_chained = false;
    let mut saw_role_promotion = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_blocking_and_pause seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_blocking_and_pause");
        assert!(run.schedule.atoms.iter().any(|a| {
            matches!(
                &a.action,
                FaultAction::ValkeyAdmin {
                    target: FaultNodeRef::CurrentRole {
                        role: InitialRole::Primary
                    },
                    pipeline,
                    ..
                } if pipeline
                    .first()
                    .is_some_and(|c| c.len() == 4 && c[0] == "CLIENT" && c[1] == "PAUSE")
            )
        }));
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::RolePromotion)
        {
            saw_role_promotion = true;
        }
        match run.schedule.topology.nodes.len() {
            2 => saw_2node = true,
            3 if run
                .coverage
                .topology_layout
                .starts_with("replication_chained") =>
            {
                saw_3node_chained = true
            }
            3 => saw_3node_star = true,
            other => panic!("unexpected node count {other}"),
        }
    }
    assert!(saw_2node && saw_3node_star && saw_3node_chained && saw_role_promotion);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_blocking_and_pause pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_blocking_and_pause uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );
}

#[test]
fn m5_extended_types_and_replication_profiles_and_matrix() {
    // 1. JSON files match builtin_profile() field-for-field.
    let standalone_prof =
        load_profile_from_file(&suites_root().join("profiles/extended_types.json"))
            .expect("load extended_types.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("extended_types").expect("builtin extended_types")
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/extended_types"));
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/encoding_churn"));

    let repl_prof =
        load_profile_from_file(&suites_root().join("profiles/replication_extended_types.json"))
            .expect("load replication_extended_types.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_extended_types").expect("builtin replication_extended_types")
    );
    assert!(repl_prof.resolved_packs.contains("packs/extended_types"));
    assert!(repl_prof.resolved_packs.contains("packs/encoding_churn"));
    assert!(repl_prof.resolved_packs.contains("packs/wait_commands"));

    let required_cmds: BTreeSet<&str> = BTreeSet::from([
        "SETBIT",
        "GETBIT",
        "BITCOUNT",
        "BITPOS",
        "BITOP",
        "BITFIELD",
        "BITFIELD_RO",
        "GEOADD",
        "GEODIST",
        "GEOPOS",
        "GEOHASH",
        "GEOSEARCH",
        "GEOSEARCHSTORE",
        "PFADD",
        "PFCOUNT",
        "PFMERGE",
        "DUMP",
        "RESTORE",
        "SORT",
        "SORT_RO",
        "COPY",
        "HSETEX",
        "HPEXPIRE",
    ]);
    let required_reader_cmds: BTreeSet<&str> = BTreeSet::from([
        "GETBIT",
        "BITCOUNT",
        "BITPOS",
        "BITFIELD_RO",
        "PFCOUNT",
        "GEODIST",
        "GEOPOS",
        "GEOHASH",
        "GEOSEARCH",
        "SORT_RO",
    ]);
    let required_dump_sources: BTreeSet<&str> = BTreeSet::from([
        "ks_str",
        "ks_hash",
        "ks_list",
        "ks_set",
        "ks_zset",
        "ks_stream",
        "ks_hll",
        "ks_geo",
    ]);

    // 2. Inspect generated workloads for both Standalone and Replication profiles.
    for prof_name in ["extended_types", "replication_extended_types"] {
        let prof = builtin_profile(prof_name).unwrap();
        let is_repl = prof_name == "replication_extended_types";
        let run = generate_run(&GenOptions {
            seed: 55,
            profile: prof,
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate M5 run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair M5");
        assert!(run.coverage.active_packs.contains("packs/extended_types"));
        assert!(run
            .coverage
            .axis_values
            .get("encoding_churn")
            .is_some_and(|v| v == "yes"));

        let ks_ids: BTreeSet<&str> = run
            .workload
            .keyspaces
            .iter()
            .map(|k| k.id.as_str())
            .collect();
        for ks in [
            "ks_str",
            "ks_hash",
            "ks_list",
            "ks_set",
            "ks_zset",
            "ks_stream",
            "ks_bitmap",
            "ks_hll",
            "ks_geo",
            "ks_restore",
            "ks_num",
        ] {
            assert!(ks_ids.contains(ks), "{prof_name} missing keyspace {ks}");
        }

        let mut seen_cmds: BTreeSet<String> = BTreeSet::new();
        let mut dump_sources: BTreeSet<String> = BTreeSet::new();
        let mut saw_absttl = false;
        let mut saw_relttl_5000 = false;
        let mut saw_replace = false;
        let mut saw_noreplace = false;

        for tpl in &run.workload.command_templates {
            match tpl.mode {
                TemplateMode::Single => {
                    if let Some(ArgExpr::Lit { val }) = tpl.argv.first() {
                        seen_cmds.insert(val.to_ascii_uppercase());
                    }
                }
                TemplateMode::DumpRestore => {
                    assert!(!tpl.pipeline_eligible, "{} must not be pipelined", tpl.id);
                    assert_eq!(tpl.sub_commands.len(), 2);
                    if let Some(ArgExpr::Lit { val }) = tpl.sub_commands[0].first() {
                        seen_cmds.insert(val.to_ascii_uppercase());
                    }
                    if let Some(ArgExpr::Key { keyspace, .. }) = tpl.sub_commands[0].get(1) {
                        dump_sources.insert(keyspace.clone());
                    }
                    let rest = &tpl.sub_commands[1];
                    if let Some(ArgExpr::Lit { val }) = rest.first() {
                        seen_cmds.insert(val.to_ascii_uppercase());
                    }
                    assert!(matches!(
                        rest.get(1),
                        Some(ArgExpr::Key { keyspace, .. }) if keyspace == "ks_restore"
                    ));
                    assert!(matches!(
                        rest.get(3),
                        Some(ArgExpr::Lit { val }) if val == dst_schema::DUMP_PAYLOAD_PLACEHOLDER
                    ));
                    let lits: Vec<&str> = rest
                        .iter()
                        .filter_map(|e| match e {
                            ArgExpr::Lit { val } => Some(val.as_str()),
                            _ => None,
                        })
                        .collect();
                    if lits.contains(&"ABSTTL") && lits.contains(&"946684920000") {
                        saw_absttl = true;
                    }
                    if lits.contains(&"5000") {
                        saw_relttl_5000 = true;
                    }
                    if lits.contains(&"REPLACE") {
                        saw_replace = true;
                    } else {
                        saw_noreplace = true;
                    }
                }
                TemplateMode::MultiExec => {}
            }
        }

        for req in &required_cmds {
            assert!(
                seen_cmds.contains(*req),
                "{prof_name} missing command {req}; seen={seen_cmds:?}"
            );
        }
        for src in &required_dump_sources {
            assert!(
                dump_sources.contains(*src),
                "{prof_name} missing DumpRestore source keyspace {src}; seen={dump_sources:?}"
            );
        }
        assert!(
            saw_absttl && saw_relttl_5000 && saw_replace && saw_noreplace,
            "{prof_name} missing DumpRestore TTL/REPLACE variants"
        );

        // Verify all 10 read-only M5 commands are wired into pool_readers (and pool_replica_readers).
        let tpl_cmd_by_id: std::collections::BTreeMap<&str, String> = run
            .workload
            .command_templates
            .iter()
            .filter_map(|t| match t.argv.first() {
                Some(ArgExpr::Lit { val }) => Some((t.id.as_str(), val.to_ascii_uppercase())),
                _ => None,
            })
            .collect();
        let check_reader_pool = |pool_id: &str| {
            let pool = run
                .workload
                .worker_pools
                .iter()
                .find(|p| p.pool_id == pool_id)
                .unwrap_or_else(|| panic!("{prof_name} missing pool {pool_id}"));
            let pool_cmds: BTreeSet<String> = pool
                .weights
                .iter()
                .filter(|w| w.weight > 0)
                .filter_map(|w| tpl_cmd_by_id.get(w.template_id.as_str()).cloned())
                .collect();
            for rc in &required_reader_cmds {
                assert!(
                    pool_cmds.contains(*rc),
                    "{prof_name} pool `{pool_id}` missing read command {rc}; cmds={pool_cmds:?}"
                );
            }
        };
        check_reader_pool("pool_readers");
        if is_repl {
            check_reader_pool("pool_replica_readers");
        }

        // Verify Bug #16 guard: default extended_types profiles emit safe
        // `bm_bitfield_overflow_fail` (with guaranteed-mutating `OVERFLOW WRAP INCRBY u4 0 1`)
        // and omit `bm_bitfield_overflow_fail_all`.
        let bf_fail = run
            .workload
            .command_templates
            .iter()
            .find(|t| t.id == "bm_bitfield_overflow_fail")
            .expect("missing bm_bitfield_overflow_fail");
        let bf_lits: Vec<&str> = bf_fail
            .argv
            .iter()
            .filter_map(|e| match e {
                ArgExpr::Lit { val } => Some(val.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            bf_lits.starts_with(&[
                "BITFIELD", "OVERFLOW", "WRAP", "INCRBY", "u4", "0", "1", "OVERFLOW", "FAIL"
            ]),
            "bm_bitfield_overflow_fail must lead with guaranteed-mutating WRAP INCRBY: {bf_lits:?}"
        );
        assert!(
            run.workload
                .command_templates
                .iter()
                .any(|t| t.id == "bm_bitfield_overflow_fail_all"),
            "{prof_name} must emit all-FAIL template by default (Bug #16 fixed upstream in PR #5611)"
        );
    }

    // 3. Untouched baseline profiles must remain free of extended_types features.
    for base_name in ["smoke", "persistence_single"] {
        let run = generate_run(&GenOptions {
            seed: 17,
            profile: builtin_profile(base_name).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate baseline run");
        assert!(!run.coverage.active_packs.contains("packs/extended_types"));
        assert!(run
            .workload
            .command_templates
            .iter()
            .all(|t| t.mode != TemplateMode::DumpRestore));
        assert!(run.workload.keyspaces.iter().all(|k| !matches!(
            k.id.as_str(),
            "ks_bitmap" | "ks_hll" | "ks_geo" | "ks_restore" | "ks_num"
        )));
    }

    // 4. Sweep standalone extended_types across 250 seeds + pairwise matrix.
    let mut saw_hll_128 = false;
    let mut saw_hll_default = false;
    let mut saw_forkless = false;
    let mut saw_bgsave = false;
    let mut saw_bgrewrite = false;
    let mut saw_clock = false;
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("extended_types seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair extended_types");
        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        if cfg.get("hll-sparse-max-bytes") == Some(&vec!["128".to_owned()]) {
            saw_hll_128 = true;
        } else {
            saw_hll_default = true;
        }
        if cfg.get("forkless-policy") == Some(&vec!["prefer-forkless".to_owned()]) {
            saw_forkless = true;
        }
        if run.coverage.bg_op == "bgsave" {
            saw_bgsave = true;
        }
        if run.coverage.bg_op == "bgrewriteaof" {
            saw_bgrewrite = true;
        }
        if run
            .coverage
            .active_fault_classes
            .iter()
            .any(|fc| matches!(fc, FaultClass::ClockJump | FaultClass::ClockSkew))
        {
            saw_clock = true;
        }
    }
    assert!(
        saw_hll_128 && saw_hll_default,
        "expected mixed hll-sparse-max-bytes"
    );
    assert!(saw_forkless && saw_bgsave && saw_bgrewrite && saw_clock);

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("extended_types pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "extended_types uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 5. Sweep replication_extended_types across 300 seeds + pairwise matrix.
    let mut saw_2node = false;
    let mut saw_3node_star = false;
    let mut saw_3node_chained = false;
    let mut saw_role_promotion = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_extended_types seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_extended_types");
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::RolePromotion)
        {
            saw_role_promotion = true;
        }
        match run.schedule.topology.nodes.len() {
            2 => saw_2node = true,
            3 if run
                .coverage
                .topology_layout
                .starts_with("replication_chained") =>
            {
                saw_3node_chained = true
            }
            3 => saw_3node_star = true,
            other => panic!("unexpected node count {other}"),
        }
    }
    assert!(saw_2node && saw_3node_star && saw_3node_chained && saw_role_promotion);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_extended_types pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_extended_types uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );
}

#[test]
fn m6_side_effects_completeness_and_replication_profiles_and_matrix() {
    use dst_schema::{ClientTrackingMode, EndpointSelector, RespProtocolVersion};

    // 1. JSON files match builtin_profile() field-for-field.
    let standalone_prof =
        load_profile_from_file(&suites_root().join("profiles/side_effects_completeness.json"))
            .expect("load side_effects_completeness.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("side_effects_completeness").expect("builtin side_effects_completeness")
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/side_effects"));

    let repl_prof = load_profile_from_file(
        &suites_root().join("profiles/replication_side_effects_completeness.json"),
    )
    .expect("load replication_side_effects_completeness.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_side_effects_completeness")
            .expect("builtin replication_side_effects_completeness")
    );
    assert!(repl_prof.resolved_packs.contains("packs/side_effects"));
    assert!(repl_prof.resolved_packs.contains("packs/wait_commands"));

    let required_cmds: BTreeSet<&str> = BTreeSet::from([
        "PUBLISH", "SPUBLISH", "SET", "DEL", "PEXPIRE", "RENAME", "COPY", "HSET", "HDEL", "HSETEX",
        "HEXPIRE",
    ]);

    // 2. Inspect generated workloads & observers for both Standalone and Replication profiles.
    for prof_name in [
        "side_effects_completeness",
        "replication_side_effects_completeness",
    ] {
        let prof = builtin_profile(prof_name).unwrap();
        let is_repl = prof_name == "replication_side_effects_completeness";
        let expected_target = if is_repl {
            EndpointSelector::AllNodes
        } else {
            EndpointSelector::Node {
                node_id: "n1".to_owned(),
            }
        };

        let run = generate_run(&GenOptions {
            seed: 66,
            profile: prof,
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate M6 run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair M6");
        assert!(run.coverage.active_packs.contains("packs/side_effects"));

        let ks_ids: BTreeSet<&str> = run
            .workload
            .keyspaces
            .iter()
            .map(|k| k.id.as_str())
            .collect();
        assert!(ks_ids.contains("ks_str"));
        assert!(ks_ids.contains("ks_hash"));

        let mut seen_cmds: BTreeSet<String> = BTreeSet::new();
        let mut saw_publish_seq = false;
        let mut saw_spublish_seq = false;
        let mut saw_swapdb = false;
        for tpl in &run.workload.command_templates {
            if tpl.mode == TemplateMode::Single {
                if let Some(ArgExpr::Lit { val }) = tpl.argv.first() {
                    seen_cmds.insert(val.to_ascii_uppercase());
                }
            }
            if tpl.id == "ps_publish" {
                assert!(tpl.pipeline_eligible);
                assert!(matches!(
                    tpl.argv.get(2),
                    Some(ArgExpr::Seq { prefix }) if prefix == "ps"
                ));
                saw_publish_seq = true;
            }
            if tpl.id == "ps_spublish" {
                assert!(tpl.pipeline_eligible);
                assert!(matches!(
                    tpl.argv.get(2),
                    Some(ArgExpr::Seq { prefix }) if prefix == "sps"
                ));
                saw_spublish_seq = true;
            }
            if tpl.id == "se_swapdb" {
                saw_swapdb = true;
            }
        }
        assert!(saw_publish_seq && saw_spublish_seq);
        assert!(
            saw_swapdb,
            "{prof_name} must emit se_swapdb by default (Bug #17 fixed upstream in PR #5690)"
        );
        for req in &required_cmds {
            assert!(
                seen_cmds.contains(*req),
                "{prof_name} missing command {req}; seen={seen_cmds:?}"
            );
        }

        // Verify all 4 M6 observers exist with expected modes, prefixes, and targets.
        let mut saw_pubsub = false;
        let mut saw_std = false;
        let mut saw_bcast = false;
        let mut saw_optin = false;
        for obs in &run.workload.observer_pools {
            match obs {
                ObserverPoolSpec::PubSub {
                    observer_id,
                    target,
                    patterns,
                    channels,
                    sharded_channels,
                    ..
                } if observer_id == "obs_pubsub_m6" => {
                    assert_eq!(*target, expected_target);
                    assert!(patterns.iter().any(|p| p == "ch:*"));
                    assert_eq!(channels, &["ch:0".to_owned(), "ch:1".to_owned()]);
                    assert_eq!(sharded_channels, &["sch:0".to_owned(), "sch:1".to_owned()]);
                    saw_pubsub = true;
                }
                ObserverPoolSpec::TrackingProbe {
                    observer_id,
                    target,
                    mode,
                    arm_interval_ms,
                    probe_keyspaces,
                    prefixes,
                    noloop,
                    optin,
                } if observer_id == "obs_trk_std" => {
                    assert_eq!(*target, expected_target);
                    assert_eq!(*mode, ClientTrackingMode::Standard);
                    assert!(*arm_interval_ms > 0);
                    assert_eq!(
                        probe_keyspaces,
                        &["ks_str".to_owned(), "ks_hash".to_owned()]
                    );
                    assert!(prefixes.is_empty());
                    assert!(!*noloop);
                    assert!(!*optin);
                    saw_std = true;
                }
                ObserverPoolSpec::TrackingProbe {
                    observer_id,
                    target,
                    mode,
                    arm_interval_ms,
                    probe_keyspaces,
                    prefixes,
                    optin,
                    ..
                } if observer_id == "obs_trk_bcast" => {
                    assert_eq!(*target, expected_target);
                    assert_eq!(*mode, ClientTrackingMode::Bcast);
                    assert_eq!(*arm_interval_ms, 0);
                    assert!(probe_keyspaces.is_empty());
                    assert_eq!(prefixes, &["s:".to_owned(), "h:".to_owned()]);
                    assert!(!*optin);
                    saw_bcast = true;
                }
                ObserverPoolSpec::TrackingProbe {
                    observer_id,
                    target,
                    mode,
                    arm_interval_ms,
                    probe_keyspaces,
                    prefixes,
                    optin,
                    ..
                } if observer_id == "obs_trk_optin" => {
                    assert_eq!(*target, expected_target);
                    assert_eq!(*mode, ClientTrackingMode::Standard);
                    assert!(*arm_interval_ms > 0);
                    assert_eq!(
                        probe_keyspaces,
                        &["ks_str".to_owned(), "ks_hash".to_owned()]
                    );
                    assert!(prefixes.is_empty());
                    assert!(*optin);
                    saw_optin = true;
                }
                _ => {}
            }
        }
        assert!(
            saw_pubsub && saw_std && saw_bcast && saw_optin,
            "{prof_name} missing M6 observer(s): pubsub={saw_pubsub} std={saw_std} bcast={saw_bcast} optin={saw_optin}"
        );
    }

    // 3. Untouched baseline profiles must remain free of side_effects_completeness features.
    for base_name in ["smoke", "persistence_single"] {
        let run = generate_run(&GenOptions {
            seed: 19,
            profile: builtin_profile(base_name).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate baseline run");
        assert!(!run.coverage.active_packs.contains("packs/side_effects"));
        assert!(run.workload.command_templates.iter().all(|t| !matches!(
            t.id.as_str(),
            "ps_publish" | "ps_spublish" | "se_swapdb" | "se_hash_hsetex_px" | "se_hash_hexpire"
        )));
        assert!(run.workload.observer_pools.iter().all(|o| !matches!(
            o.observer_id(),
            "obs_pubsub_m6" | "obs_trk_std" | "obs_trk_bcast" | "obs_trk_optin"
        )));
    }

    // 4. Sweep standalone side_effects_completeness across 250 seeds + pairwise matrix.
    let mut saw_bcast_noloop_true = false;
    let mut saw_bcast_noloop_false = false;
    let mut saw_optin_noloop_true = false;
    let mut saw_optin_noloop_false = false;
    let mut saw_pubsub_resp2 = false;
    let mut saw_pubsub_resp3 = false;
    let mut saw_flushdb = false;
    let mut saw_clock = false;
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("side_effects_completeness seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair side_effects_completeness");
        for obs in &run.workload.observer_pools {
            match obs {
                ObserverPoolSpec::PubSub {
                    observer_id,
                    protocol,
                    ..
                } if observer_id == "obs_pubsub_m6" => match protocol {
                    RespProtocolVersion::Resp2 => saw_pubsub_resp2 = true,
                    RespProtocolVersion::Resp3 => saw_pubsub_resp3 = true,
                },
                ObserverPoolSpec::TrackingProbe {
                    observer_id,
                    noloop,
                    ..
                } if observer_id == "obs_trk_bcast" => {
                    if *noloop {
                        saw_bcast_noloop_true = true;
                    } else {
                        saw_bcast_noloop_false = true;
                    }
                }
                ObserverPoolSpec::TrackingProbe {
                    observer_id,
                    noloop,
                    ..
                } if observer_id == "obs_trk_optin" => {
                    if *noloop {
                        saw_optin_noloop_true = true;
                    } else {
                        saw_optin_noloop_false = true;
                    }
                }
                _ => {}
            }
        }
        if run
            .workload
            .command_templates
            .iter()
            .any(|t| t.id == "db_flushdb")
        {
            saw_flushdb = true;
        }
        if run
            .coverage
            .active_fault_classes
            .iter()
            .any(|fc| matches!(fc, FaultClass::ClockJump | FaultClass::ClockSkew))
        {
            saw_clock = true;
        }
    }
    assert!(saw_bcast_noloop_true && saw_bcast_noloop_false);
    assert!(saw_optin_noloop_true && saw_optin_noloop_false);
    assert!(saw_pubsub_resp2 && saw_pubsub_resp3);
    assert!(saw_flushdb && saw_clock);

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("side_effects_completeness pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "side_effects_completeness uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 5. Sweep replication_side_effects_completeness across 300 seeds + pairwise matrix.
    let mut saw_2node = false;
    let mut saw_3node_star = false;
    let mut saw_3node_chained = false;
    let mut saw_role_promotion = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| {
            panic!("replication_side_effects_completeness seed={seed} failed: {e}")
        });
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_side_effects_completeness");
        for obs in &run.workload.observer_pools {
            if matches!(
                obs.observer_id(),
                "obs_pubsub_m6" | "obs_trk_std" | "obs_trk_bcast" | "obs_trk_optin"
            ) {
                assert_eq!(*obs.target(), EndpointSelector::AllNodes);
            }
        }
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::RolePromotion)
        {
            saw_role_promotion = true;
        }
        match run.schedule.topology.nodes.len() {
            2 => saw_2node = true,
            3 if run
                .coverage
                .topology_layout
                .starts_with("replication_chained") =>
            {
                saw_3node_chained = true
            }
            3 => saw_3node_star = true,
            other => panic!("unexpected node count {other}"),
        }
    }
    assert!(saw_2node && saw_3node_star && saw_3node_chained && saw_role_promotion);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_side_effects_completeness pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_side_effects_completeness uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );
}

#[test]
fn m7_acl_durability_and_replication_profiles_and_matrix() {
    // 1. Standalone & replication JSON profiles match builtin_profile() verbatim.
    let standalone_prof =
        load_profile_from_file(&suites_root().join("profiles/acl_durability.json"))
            .expect("load acl_durability.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("acl_durability").expect("builtin acl_durability")
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/acl_durability"));

    let repl_prof =
        load_profile_from_file(&suites_root().join("profiles/replication_acl_durability.json"))
            .expect("load replication_acl_durability.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_acl_durability").expect("builtin replication_acl_durability")
    );
    assert!(repl_prof.resolved_packs.contains("packs/acl_durability"));

    // 2. Inspect generated standalone & replication ACL runs for users.acl config, bootstrap
    //    users + ACL SAVE (reapply_on_run_id_change == false), mixed authenticated worker pools,
    //    ACL/permission templates, and MONITOR observer.
    for prof_name in ["acl_durability", "replication_acl_durability"] {
        let prof = builtin_profile(prof_name).unwrap();
        let is_repl = prof_name == "replication_acl_durability";
        let run = generate_run(&GenOptions {
            seed: 707,
            profile: prof,
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("{prof_name} seed=707 failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");
        assert!(run.coverage.active_packs.contains("packs/acl_durability"));

        // Every node configures `aclfile users.acl`.
        for node in &run.schedule.topology.nodes {
            assert_eq!(
                node.valkey_config.get("aclfile").map(Vec::as_slice),
                Some(&["users.acl".to_owned()][..]),
                "{prof_name} node {} missing aclfile users.acl",
                node.node_id
            );
        }

        // Bootstrap creates rw_user, ro_user, key_user and runs ACL SAVE with reapply=false.
        let init_cmds = &run.workload.bootstrap.init_commands;
        for user in ["rw_user", "ro_user", "key_user"] {
            assert!(
                init_cmds.iter().any(|ic| {
                    ic.argv.len() >= 3
                        && ic.argv[0] == "ACL"
                        && ic.argv[1] == "SETUSER"
                        && ic.argv[2] == user
                        && !ic.reapply_on_run_id_change
                }),
                "{prof_name} bootstrap missing ACL SETUSER {user}"
            );
        }
        assert!(
            init_cmds
                .iter()
                .any(|ic| { ic.argv == ["ACL", "SAVE"] && !ic.reapply_on_run_id_change }),
            "{prof_name} bootstrap missing ACL SAVE"
        );
        assert!(
            init_cmds.iter().any(|ic| {
                ic.argv.len() >= 3
                    && ic.argv[0] == "FUNCTION"
                    && ic.argv[1] == "LOAD"
                    && !ic.reapply_on_run_id_change
            }),
            "{prof_name} bootstrap missing FUNCTION LOAD"
        );

        // Mixed authenticated worker pools present.
        let pool_ids: BTreeSet<&str> = run
            .workload
            .worker_pools
            .iter()
            .map(|p| p.pool_id.as_str())
            .collect();
        for expected in ["pool_admin_rw", "pool_rw_r3", "pool_ro", "pool_key_scoped"] {
            assert!(
                pool_ids.contains(expected),
                "{prof_name} missing worker pool `{expected}`"
            );
        }
        if is_repl {
            assert!(pool_ids.contains("pool_replica_readers"));
        }

        let ro_pool = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_ro")
            .unwrap();
        assert_eq!(
            ro_pool.auth.as_ref().map(|a| a.username.as_str()),
            Some("ro_user")
        );
        let key_pool = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_key_scoped")
            .unwrap();
        assert_eq!(
            key_pool.auth.as_ref().map(|a| a.username.as_str()),
            Some("key_user")
        );

        // Required ACL & cross-subsystem templates present.
        let tpl_ids: BTreeSet<&str> = run
            .workload
            .command_templates
            .iter()
            .map(|t| t.id.as_str())
            .collect();
        for expected_tpl in [
            "acl_setuser_dyn1_ro",
            "acl_setuser_dyn1_rw",
            "acl_deluser_dyn1",
            "acl_save",
            "acl_load",
            "acl_list",
            "acl_multi_set_s",
            "acl_multi_hset_h",
            "acl_eval_set_s",
            "acl_eval_hset_h",
            "acl_fcall_set_s",
            "acl_fcall_set_h",
            "acl_pub_ch",
            "acl_pub_denied",
        ] {
            assert!(
                tpl_ids.contains(expected_tpl),
                "{prof_name} missing template `{expected_tpl}`"
            );
        }

        // MONITOR observer always attached on n1.
        assert!(run
            .workload
            .observer_pools
            .iter()
            .any(|o| matches!(o, ObserverPoolSpec::Monitor { .. })));
    }

    // 3. Untouched baseline profiles remain free of acl_durability and aclfile.
    for base_name in ["smoke", "persistence_single", "replication_async"] {
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: builtin_profile(base_name).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run.coverage.active_packs.contains("packs/acl_durability"));
        assert!(run
            .schedule
            .topology
            .nodes
            .iter()
            .all(|n| !n.valkey_config.contains_key("aclfile")));
        assert!(run.workload.worker_pools.iter().all(|p| p.auth.is_none()));
    }

    // 4. Sweep standalone acl_durability across 250 seeds: validate all seeds, verify ACL DiskErrno
    //    globs (Write/Fsync/Rename/Open/FsyncDir), and assert zero uncovered pairwise matrix pairs.
    let mut saw_acl_write_errno = false;
    let mut saw_acl_fsync_errno = false;
    let mut saw_acl_rename_errno = false;
    let mut saw_acl_fsyncdir_errno = false;
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("acl_durability seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair acl_durability");
        for atom in &run.schedule.atoms {
            if let FaultAction::DiskErrno { ops, path_glob, .. } = &atom.action {
                if path_glob == "users.acl.tmp-*" && ops.contains(&DiskOpKind::Write) {
                    saw_acl_write_errno = true;
                }
                if path_glob == "users.acl.tmp-*"
                    && (ops.contains(&DiskOpKind::Fsync) || ops.contains(&DiskOpKind::Fdatasync))
                {
                    saw_acl_fsync_errno = true;
                }
                if path_glob == "users.acl" && ops.contains(&DiskOpKind::Rename) {
                    saw_acl_rename_errno = true;
                }
                if ops.contains(&DiskOpKind::FsyncDir) {
                    saw_acl_fsyncdir_errno = true;
                }
            }
        }
    }
    assert!(
        saw_acl_write_errno
            && saw_acl_fsync_errno
            && saw_acl_rename_errno
            && saw_acl_fsyncdir_errno,
        "expected ACL DiskErrno coverage across write={saw_acl_write_errno} fsync={saw_acl_fsync_errno} rename={saw_acl_rename_errno} fsyncdir={saw_acl_fsyncdir_errno}"
    );

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("acl_durability pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "acl_durability uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 5. Sweep replication_acl_durability across 300 seeds + pairwise matrix.
    let mut saw_2node = false;
    let mut saw_3node_star = false;
    let mut saw_3node_chained = false;
    let mut saw_role_promotion = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_acl_durability seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_acl_durability");
        if run
            .coverage
            .active_fault_classes
            .contains(&FaultClass::RolePromotion)
        {
            saw_role_promotion = true;
        }
        match run.schedule.topology.nodes.len() {
            2 => saw_2node = true,
            3 if run
                .coverage
                .topology_layout
                .starts_with("replication_chained") =>
            {
                saw_3node_chained = true
            }
            3 => saw_3node_star = true,
            other => panic!("unexpected node count {other}"),
        }
    }
    assert!(saw_2node && saw_3node_star && saw_3node_chained && saw_role_promotion);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_acl_durability pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_acl_durability uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );
}

#[test]
fn m8_tls_state_machine_and_replication_profiles_and_matrix() {
    let standalone_prof =
        load_profile_from_file(&suites_root().join("profiles/tls_state_machine.json"))
            .expect("load tls_state_machine.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("tls_state_machine").expect("builtin tls_state_machine")
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/tls_state_machine"));

    let repl_prof =
        load_profile_from_file(&suites_root().join("profiles/replication_tls_state_machine.json"))
            .expect("load replication_tls_state_machine.json");
    assert_eq!(
        repl_prof,
        builtin_profile("replication_tls_state_machine")
            .expect("builtin replication_tls_state_machine")
    );
    assert!(repl_prof.resolved_packs.contains("packs/tls_state_machine"));

    // 1. Verify static cert files referenced by generated TLS profiles exist.
    let certs_dir = suites_root().join("certs");
    for name in [
        "ca.crt",
        "server.crt",
        "server.key",
        "server2.crt",
        "server2.key",
        "client.crt",
        "client.key",
    ] {
        assert!(
            certs_dir.join(name).is_file(),
            "missing static test cert {}",
            certs_dir.join(name).display()
        );
    }

    // 2. Sweep standalone tls_state_machine across 250 seeds: validate pairs, TLS config,
    //    rustls mTLS pools, all 6 adversarial TlsFaultKind modes, all 4 SocketIoFault modes,
    //    hot cert rotation, and pairwise matrix coverage.
    let mut saw_auth_yes = false;
    let mut saw_auth_opt = false;
    let mut saw_cert_rotate = false;
    let mut saw_sock_modes = std::collections::BTreeSet::new();
    let mut saw_mid_writev_every_n = false;
    let mut saw_copy_avoid_variants = std::collections::BTreeSet::new();
    for seed in 1u64..=250 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("tls_state_machine seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair tls_state_machine");
        assert!(run
            .coverage
            .active_packs
            .contains("packs/tls_state_machine"));
        assert!(
            run.workload
                .keyspaces
                .iter()
                .any(|ks| ks.id == "ks_tls_big"),
            "expected ks_tls_big keyspace for large copy-avoided TLS replies"
        );
        assert!(
            run.workload
                .command_templates
                .iter()
                .any(|t| t.id == "tls_big_mget"),
            "expected tls_big_mget command template"
        );
        if let Some(v) = run.coverage.axis_values.get("reply_copy_avoidance") {
            saw_copy_avoid_variants.insert(v.clone());
        }

        let n1 = &run.schedule.topology.nodes[0];
        assert_eq!(n1.valkey_config.get("tls-port"), Some(&vec!["6380".into()]));
        assert_eq!(
            n1.valkey_config.get("tls-cert-file"),
            Some(&vec!["suites/certs/server.crt".into()])
        );
        match n1
            .valkey_config
            .get("tls-auth-clients")
            .and_then(|v| v.last())
            .map(String::as_str)
        {
            Some("yes") => saw_auth_yes = true,
            Some("optional") => saw_auth_opt = true,
            other => panic!("unexpected tls-auth-clients: {other:?}"),
        }
        assert!(run.workload.tls.is_some());
        assert!(run.workload.nodes.iter().all(|n| n.tls_port == Some(6380)));
        assert!(run.workload.worker_pools.iter().all(|p| p.use_tls));
        assert_eq!(run.workload.tls_fault_pools.len(), 1);
        assert_eq!(run.workload.tls_fault_pools[0].modes.len(), 6);

        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::SocketIoFault { mode, every_n, .. } => {
                    saw_sock_modes.insert(mode.as_wire_str());
                    if matches!(
                        mode,
                        dst_schema::SocketIoFaultMode::Epipe
                            | dst_schema::SocketIoFaultMode::Econnreset
                    ) && *every_n >= 14
                    {
                        saw_mid_writev_every_n = true;
                    }
                }
                FaultAction::ValkeyAdmin { pipeline, .. } => {
                    if pipeline
                        .iter()
                        .any(|cmd| cmd.iter().any(|tok| tok == "suites/certs/server2.crt"))
                    {
                        saw_cert_rotate = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_auth_yes && saw_auth_opt,
        "expected both mTLS yes and optional"
    );
    assert!(saw_cert_rotate, "expected hot cert rotation atoms");
    assert_eq!(
        saw_sock_modes.len(),
        4,
        "expected all 4 SocketIoFaultMode variants, saw {saw_sock_modes:?}"
    );
    assert!(
        saw_mid_writev_every_n,
        "expected Epipe/Econnreset SocketIoFault with every_n >= 14 for mid-writev coverage"
    );
    assert_eq!(
        saw_copy_avoid_variants.len(),
        3,
        "expected all 3 reply_copy_avoidance variants (default/low_threshold/io_threads_always), saw {saw_copy_avoid_variants:?}"
    );

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("tls_state_machine pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "tls_state_machine uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 3. Sweep replication_tls_state_machine across 300 seeds: verify tls-replication yes,
    //    REPLICAOF/FAILOVER/chained replicaof all target port 6380, partitions target 6380 or All,
    //    and 100% pairwise matrix coverage.
    let mut saw_2node = false;
    let mut saw_3node_chained = false;
    let mut saw_fullresync = false;
    let mut saw_failover = false;
    for seed in 1u64..=300 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_tls_state_machine seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_tls_state_machine");

        for n in &run.schedule.topology.nodes {
            assert_eq!(
                n.valkey_config.get("tls-replication"),
                Some(&vec!["yes".into()])
            );
            assert_eq!(n.valkey_config.get("tls-port"), Some(&vec!["6380".into()]));
        }
        if run.schedule.topology.nodes.len() == 2 {
            saw_2node = true;
        }
        if run
            .coverage
            .topology_layout
            .starts_with("replication_chained")
        {
            saw_3node_chained = true;
            assert_eq!(
                run.schedule.topology.nodes[2]
                    .valkey_config
                    .get("replicaof"),
                Some(&vec!["11.0.0.2 6380".into()]),
                "chained TLS replicaof must target 6380"
            );
        }
        for atom in &run.schedule.atoms {
            match &atom.action {
                FaultAction::ValkeyAdmin { pipeline, .. } => {
                    for cmd in pipeline {
                        if cmd.first().map(String::as_str) == Some("REPLICAOF")
                            && cmd.get(1).map(String::as_str) != Some("NO")
                        {
                            assert_eq!(cmd.get(2).map(String::as_str), Some("6380"));
                            saw_fullresync = true;
                        }
                        if cmd.first().map(String::as_str) == Some("FAILOVER") {
                            assert_eq!(cmd.get(3).map(String::as_str), Some("6380"));
                            saw_failover = true;
                        }
                    }
                }
                FaultAction::NetworkPartition { links, .. } => {
                    for link in links {
                        assert!(
                            matches!(
                                link.port_filter,
                                dst_schema::PortFilter::All
                                    | dst_schema::PortFilter::ExactPort { port: 6380 }
                            ),
                            "TLS replication partition must filter port 6380 or All, got {:?}",
                            link.port_filter
                        );
                    }
                }
                _ => {}
            }
        }
    }
    assert!(saw_2node && saw_3node_chained && saw_fullresync && saw_failover);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_tls_state_machine pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_tls_state_machine uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );

    // 4. Existing baseline profiles stay free of TLS config.
    for baseline in ["smoke", "persistence_single", "acl_durability"] {
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: builtin_profile(baseline).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run
            .coverage
            .active_packs
            .contains("packs/tls_state_machine"));
        assert!(run.workload.tls.is_none());
        assert!(run.workload.tls_fault_pools.is_empty());
        assert!(run.workload.nodes.iter().all(|n| n.tls_port.is_none()));
        assert!(run.workload.worker_pools.iter().all(|p| !p.use_tls));
    }
}

#[test]
fn l1_dynamic_tx_lua_profiles_and_pairwise_matrix() {
    let root = suites_root();
    let standalone_prof = load_profile_from_file(&root.join("profiles/dynamic_tx_lua.json"))
        .expect("load dynamic_tx_lua.json");
    let repl_prof = load_profile_from_file(&root.join("profiles/replication_dynamic_tx_lua.json"))
        .expect("load replication_dynamic_tx_lua.json");

    assert_eq!(
        standalone_prof,
        builtin_profile("dynamic_tx_lua").expect("builtin dynamic_tx_lua")
    );
    assert_eq!(
        repl_prof,
        builtin_profile("replication_dynamic_tx_lua").expect("builtin replication_dynamic_tx_lua")
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/dynamic_tx_lua"));
    assert!(repl_prof.resolved_packs.contains("packs/dynamic_tx_lua"));

    // 1. Standalone dynamic_tx_lua across 64 seeds: all command families, dynamic_multi +
    //    dynamic_eval specs on primary pools, PubSub observer, and zero validation failures.
    let required_cmds = [
        "SET",
        "INCR",
        "LPUSH",
        "HSET",
        "HSETEX",
        "SADD",
        "ZADD",
        "XADD",
        "SETBIT",
        "BITFIELD",
        "GEOADD",
        "GEOSEARCHSTORE",
        "PFADD",
        "PFCOUNT",
        "SORT",
        "SORT_RO",
        "COPY",
        "PUBLISH",
        "SPUBLISH",
        "BLPOP",
        "BZPOPMIN",
        "BZMPOP",
        "XREAD",
        "XREADGROUP",
        "EVAL",
        "FCALL",
    ];
    for seed in 1u64..=64 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("dynamic_tx_lua seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair dynamic_tx_lua");
        assert!(run.coverage.active_packs.contains("packs/dynamic_tx_lua"));
        assert!(run
            .coverage
            .axis_values
            .get("encoding_churn")
            .is_some_and(|v| v == "yes"));
        assert!(run.coverage.active_packs.contains("packs/hash_expiry"));
        assert!(run
            .coverage
            .active_packs
            .contains("packs/scripting_functions"));
        assert!(run
            .coverage
            .active_packs
            .contains("packs/blocking_and_pause"));
        assert!(run.coverage.active_packs.contains("packs/extended_types"));

        let cmds: BTreeSet<String> = run
            .workload
            .command_templates
            .iter()
            .filter_map(|t| match t.argv.first() {
                Some(ArgExpr::Lit { val }) => Some(val.to_ascii_uppercase()),
                _ => None,
            })
            .collect();
        for req in required_cmds {
            assert!(
                cmds.contains(req),
                "dynamic_tx_lua seed={seed} missing required command `{req}`"
            );
        }

        let writers = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_writers_r2")
            .expect("pool_writers_r2");
        let dm = writers
            .dynamic_multi
            .expect("pool_writers_r2 must configure dynamic_multi");
        assert!(dm.prob_pct > 0 && dm.allow_blocking_cmds);
        let de = writers
            .dynamic_eval
            .expect("pool_writers_r2 must configure dynamic_eval");
        assert!(de.prob_pct > 0 && de.allow_blocking_cmds && de.ro_prob_pct > 0);
        assert!(
            writers
                .weights
                .iter()
                .any(|w| w.template_id == "ps_publish")
                && writers
                    .weights
                    .iter()
                    .any(|w| w.template_id == "blk_blpop_1"),
            "pool_writers_r2 must include PUBLISH and blocking templates for dynamic composition"
        );

        let mixed = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_mixed_r3")
            .expect("pool_mixed_r3");
        assert!(mixed.dynamic_multi.is_some() && mixed.dynamic_eval.is_some());

        assert!(
            run.workload
                .observer_pools
                .iter()
                .any(|o| matches!(o, ObserverPoolSpec::PubSub { observer_id, .. } if observer_id == "obs_pubsub_l1")),
            "expected obs_pubsub_l1 observer on dynamic_tx_lua"
        );
    }

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("dynamic_tx_lua pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "dynamic_tx_lua uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 2. Replication dynamic_tx_lua across 64 seeds: 2- and 3-node + chained repl, WAIT/WAITAOF,
    //    replica EVAL_RO dynamic batches (`ro_prob_pct == 100`), and 100% pairwise matrix.
    let mut saw_2node = false;
    let mut saw_3node_chained = false;
    for seed in 1u64..=64 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_dynamic_tx_lua seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_dynamic_tx_lua");
        assert!(run.coverage.active_packs.contains("packs/dynamic_tx_lua"));
        if run.schedule.topology.nodes.len() == 2 {
            saw_2node = true;
        }
        if run
            .coverage
            .topology_layout
            .starts_with("replication_chained")
        {
            saw_3node_chained = true;
        }
        let repl_readers = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_replica_readers")
            .expect("pool_replica_readers");
        assert_eq!(repl_readers.dynamic_multi, None);
        let repl_de = repl_readers
            .dynamic_eval
            .expect("pool_replica_readers must enable dynamic EVAL_RO");
        assert!(repl_de.prob_pct > 0);
        assert_eq!(repl_de.ro_prob_pct, 100);
        assert!(!repl_de.allow_blocking_cmds);
    }
    assert!(saw_2node && saw_3node_chained);

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_dynamic_tx_lua pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_dynamic_tx_lua uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );

    // 3. Existing baseline profiles stay free of dynamic_multi / dynamic_eval.
    for baseline in [
        "smoke",
        "persistence_single",
        "extended_types",
        "replication_async",
        "replication_extended_types",
    ] {
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: builtin_profile(baseline).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run.coverage.active_packs.contains("packs/dynamic_tx_lua"));
        assert!(run
            .workload
            .worker_pools
            .iter()
            .all(|p| p.dynamic_multi.is_none() && p.dynamic_eval.is_none()));
    }
}

#[test]
fn l2_adversarial_load_profiles_and_pairwise_matrix() {
    let root = suites_root();
    let standalone_prof = load_profile_from_file(&root.join("profiles/adversarial_load.json"))
        .expect("load adversarial_load.json");
    let repl_prof =
        load_profile_from_file(&root.join("profiles/replication_adversarial_load.json"))
            .expect("load replication_adversarial_load.json");
    assert_eq!(
        standalone_prof,
        builtin_profile("adversarial_load").expect("builtin adversarial_load")
    );
    assert_eq!(
        repl_prof,
        builtin_profile("replication_adversarial_load")
            .expect("builtin replication_adversarial_load")
    );
    assert!(standalone_prof
        .resolved_packs
        .contains("packs/adversarial_load"));
    assert!(repl_prof.resolved_packs.contains("packs/adversarial_load"));

    // 1. Standalone adversarial_load across 64 seeds: binary & LargeBulk generators,
    //    256..=384 ks_rehash keys, activedefrag, maxmemory >= 16mb or 0, ~50%
    //    client-output-buffer-limit, ~35% TLS, 16..=24 worker burst fan-in with deep
    //    12..=24 traffic_phases, wire_framing, dynamic_multi + dynamic_eval, slow_reader,
    //    stateful_workflow, and 100% pairwise matrix coverage.
    let mut standalone_tls_hits = 0usize;
    let mut standalone_obuf_hits = 0usize;
    let mut fanin_counts: BTreeSet<u32> = BTreeSet::new();
    for seed in 1u64..=64 {
        let run = generate_run(&GenOptions {
            seed,
            profile: standalone_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("adversarial_load seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair adversarial_load");
        assert!(run.coverage.active_packs.contains("packs/adversarial_load"));
        assert!(run.coverage.active_packs.contains("packs/dynamic_tx_lua"));
        assert!(run
            .coverage
            .axis_values
            .get("activedefrag")
            .is_some_and(|v| v == "yes"));
        assert!(run
            .coverage
            .axis_values
            .get("encoding_churn")
            .is_some_and(|v| v == "yes"));

        // Value generators v_bin (0..=64) and v_huge (65_536..=131_072).
        assert_eq!(
            run.workload.value_generators.get("v_bin"),
            Some(&dst_schema::ValueGenSpec::Binary {
                min_bytes: 0,
                max_bytes: 64
            })
        );
        assert_eq!(
            run.workload.value_generators.get("v_huge"),
            Some(&dst_schema::ValueGenSpec::LargeBulk {
                min_bytes: 65_536,
                max_bytes: 131_072
            })
        );

        // Rehash keyspace 256..=384 keys.
        let ks_rehash = run
            .workload
            .keyspaces
            .iter()
            .find(|k| k.id == "ks_rehash")
            .expect("ks_rehash keyspace");
        assert!(
            (256..=384).contains(&ks_rehash.count),
            "ks_rehash count {} out of 256..=384",
            ks_rehash.count
        );

        // maxmemory must be "0" or >= 16mb so 128KB values never OOM-starve startup.
        let n1 = &run.schedule.topology.nodes[0];
        let mm = n1
            .valkey_config
            .get("maxmemory")
            .and_then(|v| v.last())
            .map(String::as_str)
            .expect("maxmemory configured");
        assert!(
            mm == "0" || mm == "16mb",
            "adversarial_load seed={seed} unexpected maxmemory={mm}"
        );

        if n1
            .valkey_config
            .get("client-output-buffer-limit")
            .is_some_and(|v| v.iter().any(|s| s == "normal 256kb 128kb 1"))
        {
            standalone_obuf_hits += 1;
        }
        if run.workload.tls.is_some() {
            standalone_tls_hits += 1;
            assert!(n1.valkey_config.contains_key("tls-port"));
            assert!(run.workload.nodes[0].tls_port.is_some());
            assert!(run.workload.worker_pools.iter().all(|p| p.use_tls));
        } else {
            assert!(!n1.valkey_config.contains_key("tls-port"));
            assert!(run.workload.nodes[0].tls_port.is_none());
            assert!(run.workload.worker_pools.iter().all(|p| !p.use_tls));
        }

        // Burst fan-in pool: 16..=24 workers, deep 12..=24 traffic_phases, wire_framing,
        // dynamic_multi + dynamic_eval.
        let burst = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_burst_fanin")
            .expect("pool_burst_fanin");
        assert!((16..=24).contains(&burst.count));
        fanin_counts.insert(burst.count);
        assert!(burst.wire_framing.is_some());
        assert!(burst.dynamic_multi.is_some() && burst.dynamic_eval.is_some());
        assert!(burst.traffic_phases.len() >= 4);
        assert!(burst
            .traffic_phases
            .iter()
            .any(|tp| tp.pipeline.prob_pct > 0 && tp.pipeline.max_depth >= 20));

        // Slow-reader pool + stateful workflow pool.
        let slow = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_slow_reader")
            .expect("pool_slow_reader");
        assert!(slow.slow_reader.is_some());
        assert!(slow
            .weights
            .iter()
            .any(|w| w.template_id == "adv_huge_mget"));

        let stateful = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_stateful")
            .expect("pool_stateful");
        let sw = stateful
            .stateful_workflow
            .expect("pool_stateful must configure stateful_workflow");
        assert!(sw.scan_prob_pct > 0 && sw.stream_claim_prob_pct > 0);
    }
    assert!(
        (10..=36).contains(&standalone_tls_hits),
        "expected ~35% TLS across 64 adversarial_load seeds, got {standalone_tls_hits}"
    );
    assert!(
        (18..=46).contains(&standalone_obuf_hits),
        "expected ~50% client-output-buffer-limit across 64 seeds, got {standalone_obuf_hits}"
    );
    assert!(
        fanin_counts.len() >= 4,
        "expected varied 16..=24 fan-in worker counts, got {fanin_counts:?}"
    );

    let report_standalone =
        compute_pairwise_matrix(&standalone_prof, &(1..=250).collect::<Vec<_>>())
            .expect("adversarial_load pairwise matrix");
    assert_eq!(
        report_standalone.uncovered_pairs,
        Vec::<String>::new(),
        "adversarial_load uncovered pairs: {:?}",
        report_standalone.uncovered_pairs
    );

    // 2. Replication adversarial_load across 64 seeds: 2- and 3-node + chained repl,
    //    ~35% TLS with tls-replication yes, replica readers with wire_framing + slow_reader +
    //    dynamic EVAL_RO, and 100% pairwise matrix coverage.
    let mut repl_tls_hits = 0usize;
    let mut saw_2node = false;
    let mut saw_3node_chained = false;
    for seed in 1u64..=64 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_adversarial_load seed={seed} failed: {e}"));
        validate_pair(&run.workload, &run.schedule)
            .expect("validate_pair replication_adversarial_load");
        assert!(run.coverage.active_packs.contains("packs/adversarial_load"));
        if run.schedule.topology.nodes.len() == 2 {
            saw_2node = true;
        }
        if run
            .coverage
            .topology_layout
            .starts_with("replication_chained")
        {
            saw_3node_chained = true;
        }
        if run.workload.tls.is_some() {
            repl_tls_hits += 1;
            for node in &run.schedule.topology.nodes {
                assert_eq!(
                    node.valkey_config
                        .get("tls-replication")
                        .and_then(|v| v.last())
                        .map(String::as_str),
                    Some("yes")
                );
            }
        }
        let repl_readers = run
            .workload
            .worker_pools
            .iter()
            .find(|p| p.pool_id == "pool_replica_readers")
            .expect("pool_replica_readers");
        assert!(repl_readers.wire_framing.is_some());
        assert!(repl_readers.slow_reader.is_some());
        assert!(repl_readers
            .dynamic_eval
            .is_some_and(|d| d.ro_prob_pct == 100));
    }
    assert!(saw_2node && saw_3node_chained);
    assert!(
        (10..=36).contains(&repl_tls_hits),
        "expected ~35% TLS across 64 replication_adversarial_load seeds, got {repl_tls_hits}"
    );

    let report_repl = compute_pairwise_matrix(&repl_prof, &(1..=400).collect::<Vec<_>>())
        .expect("replication_adversarial_load pairwise matrix");
    assert_eq!(
        report_repl.uncovered_pairs,
        Vec::<String>::new(),
        "replication_adversarial_load uncovered pairs: {:?}",
        report_repl.uncovered_pairs
    );

    // 3. Existing baseline profiles stay free of all L2 adversarial fields.
    for baseline in [
        "smoke",
        "persistence_single",
        "dynamic_tx_lua",
        "replication_async",
        "replication_dynamic_tx_lua",
    ] {
        let run = generate_run(&GenOptions {
            seed: 42,
            profile: builtin_profile(baseline).unwrap(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        assert!(!run.coverage.active_packs.contains("packs/adversarial_load"));
        assert!(run.workload.worker_pools.iter().all(|p| {
            p.wire_framing.is_none()
                && p.slow_reader.is_none()
                && p.traffic_phases.is_empty()
                && p.stateful_workflow.is_none()
        }));
    }
}

#[test]
fn io_threads_always_active_respects_min_io_threads_overrides_and_matrix() {
    let base = builtin_profile("persistence_single").expect("persistence_single");
    let mut saw_io1_off = false;
    let mut saw_io2_no = false;
    let mut saw_io2_yes = false;
    let mut saw_io4_no = false;
    let mut saw_io4_yes = false;

    for seed in 1u64..=120 {
        let run = generate_run(&GenOptions {
            seed,
            profile: base.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("generate_run");
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        let axis_val = run
            .coverage
            .axis_values
            .get("io_threads_always_active")
            .map(String::as_str);
        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        let conf_val = cfg.get("io-threads-always-active");

        if run.coverage.io_threads == 1 {
            assert_eq!(
                axis_val,
                Some("off"),
                "io_threads=1 must leave io_threads_always_active off (seed={seed})"
            );
            assert_eq!(
                conf_val, None,
                "io_threads=1 must not emit io-threads-always-active (seed={seed})"
            );
            saw_io1_off = true;
        } else {
            match axis_val {
                Some("yes") => {
                    assert_eq!(
                        conf_val,
                        Some(&vec!["yes".to_owned()]),
                        "variant=yes must emit io-threads-always-active=yes (seed={seed})"
                    );
                    if run.coverage.io_threads == 2 {
                        saw_io2_yes = true;
                    } else if run.coverage.io_threads == 4 {
                        saw_io4_yes = true;
                    }
                }
                Some("no") => {
                    assert_eq!(
                        conf_val, None,
                        "variant=no must not emit io-threads-always-active (seed={seed})"
                    );
                    if run.coverage.io_threads == 2 {
                        saw_io2_no = true;
                    } else if run.coverage.io_threads == 4 {
                        saw_io4_no = true;
                    }
                }
                other => panic!(
                    "expected io_threads_always_active in {{no, yes}} when io_threads={}, got {other:?} (seed={seed})",
                    run.coverage.io_threads
                ),
            }
        }
    }
    assert!(saw_io1_off, "expected io_threads=1 -> off");
    assert!(
        saw_io2_no && saw_io2_yes,
        "expected io_threads=2 -> both no and yes"
    );
    assert!(
        saw_io4_no && saw_io4_yes,
        "expected io_threads=4 -> both no and yes"
    );

    // io_threads_override=1 forces min_io_threads=2 predicate false even on seeds that sampled >=2.
    for seed in 1u64..=20 {
        let forced_io1 = generate_run(&GenOptions {
            seed,
            profile: base.clone(),
            io_threads_override: Some(1),
            duration_ms_override: None,
        })
        .expect("forced io1");
        assert_eq!(
            forced_io1
                .coverage
                .axis_values
                .get("io_threads_always_active")
                .map(String::as_str),
            Some("off")
        );
        assert!(!forced_io1.schedule.topology.nodes[0]
            .valkey_config
            .contains_key("io-threads-always-active"));
    }

    // server_conf_overrides skip_if_conf_overridden suppresses the axis and preserves explicit config.
    let mut overridden = base.clone();
    overridden
        .server_conf_overrides
        .insert("io-threads-always-active".to_owned(), vec!["no".to_owned()]);
    for seed in 1u64..=20 {
        let run = generate_run(&GenOptions {
            seed,
            profile: overridden.clone(),
            io_threads_override: Some(2),
            duration_ms_override: None,
        })
        .expect("overridden");
        assert_eq!(
            run.coverage
                .axis_values
                .get("io_threads_always_active")
                .map(String::as_str),
            Some("off")
        );
        assert_eq!(
            run.schedule.topology.nodes[0]
                .valkey_config
                .get("io-threads-always-active"),
            Some(&vec!["no".to_owned()])
        );
    }

    // Matrix coverage edge cases: io_threads_choices=[1] (only "off") and [2, 4] (only "no"/"yes").
    let seeds: Vec<u64> = (1..=250).collect();
    let mut io1_only = base.clone();
    io1_only.persistence.io_threads_choices = vec![1];
    let rep_io1 = compute_pairwise_matrix(&io1_only, &seeds).expect("matrix io1");
    assert!(
        rep_io1.uncovered_pairs.is_empty(),
        "io1_only uncovered pairs: {:?}",
        rep_io1.uncovered_pairs
    );

    let mut io24_only = base;
    io24_only.persistence.io_threads_choices = vec![2, 4];
    let rep_io24 = compute_pairwise_matrix(&io24_only, &seeds).expect("matrix io24");
    assert!(
        rep_io24.uncovered_pairs.is_empty(),
        "io24_only uncovered pairs: {:?}",
        rep_io24.uncovered_pairs
    );
}

#[test]
fn forkless_diskless_samples_on_empty_db_and_standalone_forkless_broad() {
    // 1. Replication and cluster profiles sample both disabled and on-empty-db under forkless_diskless.
    for profile_name in ["replication_async", "cluster"] {
        let prof = builtin_profile(profile_name).expect(profile_name);
        let mut saw_disabled = false;
        let mut saw_on_empty_db = false;
        for seed in 1u64..=250 {
            let run = generate_run(&GenOptions {
                seed,
                profile: prof.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .expect("generate_run");
            if run
                .coverage
                .axis_values
                .get("repl_sync_mode")
                .map(String::as_str)
                != Some("forkless_diskless")
            {
                continue;
            }
            for node in &run.schedule.topology.nodes {
                assert_eq!(
                    node.valkey_config.get("forkless-infrastructure-enabled"),
                    Some(&vec!["yes".to_owned()])
                );
                assert_eq!(
                    node.valkey_config.get("forkless-policy"),
                    Some(&vec!["prefer-forkless".to_owned()])
                );
                assert_eq!(
                    node.valkey_config.get("repl-diskless-sync"),
                    Some(&vec!["yes".to_owned()])
                );
                match node
                    .valkey_config
                    .get("repl-diskless-load")
                    .and_then(|v| v.last())
                    .map(String::as_str)
                {
                    Some("disabled") => saw_disabled = true,
                    Some("on-empty-db") => saw_on_empty_db = true,
                    other => panic!(
                        "{profile_name} seed={seed}: unexpected repl-diskless-load={other:?} under forkless_diskless"
                    ),
                }
            }
        }
        assert!(
            saw_disabled,
            "{profile_name}: expected forkless_diskless with repl-diskless-load=disabled"
        );
        assert!(
            saw_on_empty_db,
            "{profile_name}: expected forkless_diskless with repl-diskless-load=on-empty-db"
        );
    }

    // 2. standalone_forkless fires broadly on standalone profiles even without encoding_churn=yes,
    //    and respects skip_if_conf_overridden.
    let single = builtin_profile("persistence_single").expect("persistence_single");
    let mut saw_forkless_without_encoding_churn = false;
    for seed in 1u64..=120 {
        let run = generate_run(&GenOptions {
            seed,
            profile: single.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("persistence_single");
        let forkless = run
            .coverage
            .axis_values
            .get("standalone_forkless")
            .map(String::as_str)
            == Some("prefer_forkless");
        let enc_churn = run
            .coverage
            .axis_values
            .get("encoding_churn")
            .map(String::as_str)
            == Some("yes");
        if forkless && !enc_churn {
            saw_forkless_without_encoding_churn = true;
            assert_eq!(
                run.schedule.topology.nodes[0]
                    .valkey_config
                    .get("forkless-policy"),
                Some(&vec!["prefer-forkless".to_owned()])
            );
        }
    }
    assert!(
        saw_forkless_without_encoding_churn,
        "expected standalone_forkless to activate independently of encoding_churn"
    );

    let mut overridden = single;
    overridden
        .server_conf_overrides
        .insert("forkless-policy".to_owned(), vec!["never".to_owned()]);
    for seed in 1u64..=40 {
        let run = generate_run(&GenOptions {
            seed,
            profile: overridden.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("overridden standalone_forkless");
        assert_eq!(
            run.coverage
                .axis_values
                .get("standalone_forkless")
                .map(String::as_str),
            Some("off")
        );
        assert_eq!(
            run.schedule.topology.nodes[0]
                .valkey_config
                .get("forkless-policy"),
            Some(&vec!["never".to_owned()])
        );
    }
}

#[test]
fn milestone2_dual_channel_swapdb_cluster_migration_takeover_and_forkless_flushdb() {
    // 1. Replication profiles emit dual_channel_replication ONLY on repl_sync_mode=diskless,
    //    sample repl-diskless-load=swapdb ONLY on repl_sync_mode=diskless (never forkless_diskless),
    //    emit MOVE / MOVE REPLACE, emit FLUSHDB (with boosted weight 3, even when preload is enabled)
    //    and SWAPDB under forkless_diskless.
    let repl_async = builtin_profile("replication_async").expect("replication_async");
    let mut saw_dual_channel = false;
    let mut saw_diskless_swapdb = false;
    let mut saw_diskless_disabled = false;
    let mut saw_diskless_on_empty = false;
    let mut saw_move = false;
    let mut saw_move_replace = false;
    let mut saw_forkless_flushdb_with_preload = false;
    let mut saw_forkless_swapdb = false;

    for seed in 1u64..=200 {
        let run = generate_run(&GenOptions {
            seed,
            profile: repl_async.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("replication_async seed={seed}: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair");

        let sync_mode = run
            .coverage
            .axis_values
            .get("repl_sync_mode")
            .map(String::as_str);
        let dual_ch = run
            .coverage
            .axis_values
            .get("dual_channel_replication")
            .map(String::as_str);
        let cfg = &run.schedule.topology.nodes[0].valkey_config;

        if dual_ch == Some("yes") {
            assert_eq!(
                sync_mode,
                Some("diskless"),
                "dual_channel_replication must only activate on repl_sync_mode=diskless (seed={seed})"
            );
            assert_eq!(
                cfg.get("dual-channel-replication-enabled"),
                Some(&vec!["yes".to_owned()])
            );
            saw_dual_channel = true;
        } else {
            assert!(
                !cfg.contains_key("dual-channel-replication-enabled"),
                "dual-channel-replication-enabled should be absent when axis is off (seed={seed})"
            );
        }

        let load_mode = cfg
            .get("repl-diskless-load")
            .and_then(|v| v.last())
            .map(String::as_str);
        match sync_mode {
            Some("diskless") => match load_mode {
                Some("disabled") => saw_diskless_disabled = true,
                Some("on-empty-db") => saw_diskless_on_empty = true,
                Some("swapdb") => saw_diskless_swapdb = true,
                other => panic!("unexpected diskless repl-diskless-load={other:?} (seed={seed})"),
            },
            Some("forkless_diskless") => {
                assert_ne!(
                    load_mode,
                    Some("swapdb"),
                    "forkless_diskless must not sample repl-diskless-load=swapdb (seed={seed})"
                );
            }
            _ => {}
        }

        let tpl_ids: BTreeSet<&str> = run
            .workload
            .command_templates
            .iter()
            .map(|t| t.id.as_str())
            .collect();
        if tpl_ids.contains("str_move_other_db") {
            saw_move = true;
        }
        if tpl_ids.contains("str_move_other_db_replace") {
            saw_move_replace = true;
        }
        if sync_mode == Some("forkless_diskless") {
            assert!(
                tpl_ids.contains("db_flushdb"),
                "forkless_diskless must emit db_flushdb (seed={seed})"
            );
            assert!(
                tpl_ids.contains("forkless_swapdb"),
                "forkless_diskless on replication_async must emit forkless_swapdb (seed={seed})"
            );
            saw_forkless_swapdb = true;
            if run.workload.preload.enabled {
                saw_forkless_flushdb_with_preload = true;
            }
            // Verify forkless_repl_boost_flushdb boosted db_flushdb writer weight to 3.
            let boosted = run.workload.worker_pools.iter().any(|p| {
                p.weights
                    .iter()
                    .any(|w| w.template_id == "db_flushdb" && w.weight == 3)
            });
            assert!(
                boosted,
                "expected db_flushdb writer weight 3 under forkless_diskless (seed={seed})"
            );
        }
    }
    assert!(saw_dual_channel, "expected dual_channel_replication=yes");
    assert!(
        saw_diskless_disabled && saw_diskless_on_empty && saw_diskless_swapdb,
        "expected all 3 diskless load modes (disabled={saw_diskless_disabled}, on_empty={saw_diskless_on_empty}, swapdb={saw_diskless_swapdb})"
    );
    assert!(
        saw_move && saw_move_replace,
        "expected MOVE and MOVE REPLACE templates"
    );
    assert!(
        saw_forkless_flushdb_with_preload,
        "expected db_flushdb on forkless_diskless even with preload enabled"
    );
    assert!(saw_forkless_swapdb, "expected forkless_swapdb");

    // 2. replication_dynamic_tx_lua emits dyn_swapdb (and never duplicates forkless_swapdb).
    let dyn_prof =
        builtin_profile("replication_dynamic_tx_lua").expect("replication_dynamic_tx_lua");
    for seed in 1u64..=30 {
        let run = generate_run(&GenOptions {
            seed,
            profile: dyn_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .expect("replication_dynamic_tx_lua");
        let tpl_ids: BTreeSet<&str> = run
            .workload
            .command_templates
            .iter()
            .map(|t| t.id.as_str())
            .collect();
        assert!(tpl_ids.contains("dyn_swapdb"));
        assert!(!tpl_ids.contains("forkless_swapdb"));
        assert!(tpl_ids.contains("str_move_other_db"));
        assert!(tpl_ids.contains("str_move_other_db_replace"));
    }

    // 3. Cluster emits dual_channel_replication, repl-diskless-load=swapdb,
    //    cluster_allow_replica_migration (yes/no), and CLUSTER FAILOVER TAKEOVER alongside
    //    CLUSTER FAILOVER.
    let cluster_prof = builtin_profile("cluster").expect("cluster");
    let mut saw_cluster_dual_ch = false;
    let mut saw_cluster_swapdb = false;
    let mut saw_mig_yes = false;
    let mut saw_mig_no = false;
    let mut saw_failover_plain = false;
    let mut saw_failover_takeover = false;

    for seed in 1u64..=200 {
        let run = generate_run(&GenOptions {
            seed,
            profile: cluster_prof.clone(),
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap_or_else(|e| panic!("cluster seed={seed}: {e}"));
        validate_pair(&run.workload, &run.schedule).expect("validate_pair cluster");

        let cfg = &run.schedule.topology.nodes[0].valkey_config;
        if run
            .coverage
            .axis_values
            .get("dual_channel_replication")
            .map(String::as_str)
            == Some("yes")
        {
            assert_eq!(
                run.coverage
                    .axis_values
                    .get("repl_sync_mode")
                    .map(String::as_str),
                Some("diskless")
            );
            saw_cluster_dual_ch = true;
        }
        if cfg
            .get("repl-diskless-load")
            .and_then(|v| v.last())
            .map(String::as_str)
            == Some("swapdb")
        {
            saw_cluster_swapdb = true;
        }
        match run
            .coverage
            .axis_values
            .get("cluster_allow_replica_migration")
            .map(String::as_str)
        {
            Some("yes") => {
                assert_eq!(
                    cfg.get("cluster-allow-replica-migration"),
                    Some(&vec!["yes".to_owned()])
                );
                saw_mig_yes = true;
            }
            Some("no") => {
                assert_eq!(
                    cfg.get("cluster-allow-replica-migration"),
                    Some(&vec!["no".to_owned()])
                );
                saw_mig_no = true;
            }
            other => panic!("unexpected cluster_allow_replica_migration={other:?}"),
        }

        for atom in &run.schedule.atoms {
            if let FaultAction::ValkeyAdmin { pipeline, .. } = &atom.action {
                for cmd in pipeline {
                    if cmd.len() == 2 && cmd[0] == "CLUSTER" && cmd[1] == "FAILOVER" {
                        saw_failover_plain = true;
                    }
                    if cmd.len() == 3
                        && cmd[0] == "CLUSTER"
                        && cmd[1] == "FAILOVER"
                        && cmd[2] == "TAKEOVER"
                    {
                        saw_failover_takeover = true;
                    }
                }
            }
        }
    }
    assert!(
        saw_cluster_dual_ch,
        "expected cluster dual_channel_replication=yes"
    );
    assert!(
        saw_cluster_swapdb,
        "expected cluster repl-diskless-load=swapdb"
    );
    assert!(
        saw_mig_yes && saw_mig_no,
        "expected both cluster_allow_replica_migration yes/no"
    );
    assert!(
        saw_failover_plain && saw_failover_takeover,
        "expected both CLUSTER FAILOVER ({saw_failover_plain}) and CLUSTER FAILOVER TAKEOVER ({saw_failover_takeover})"
    );

    // 4. matrix.rs handles require_axes accurately: restricting repl_sync_mode to disk-only
    //    must make dual_channel_replication reachable only as `off` (0 uncovered pairs).
    let mut disk_only = repl_async.clone();
    let sync_axis = disk_only
        .config_axes
        .iter_mut()
        .find(|a| a.id == "repl_sync_mode")
        .expect("repl_sync_mode axis");
    sync_axis.variants.retain(|v| v.id == "disk");
    let seeds_400: Vec<u64> = (1..=400).collect();
    let rep_disk = compute_pairwise_matrix(&disk_only, &seeds_400).expect("disk_only matrix");
    assert!(
        rep_disk.uncovered_pairs.is_empty(),
        "disk_only profile with unsatisfiable dual_channel_replication had uncovered pairs: {:?}",
        rep_disk.uncovered_pairs
    );

    // 5. skip_if_conf_overridden disables dual_channel_replication & cluster_allow_replica_migration.
    let mut dc_ov = repl_async.clone();
    dc_ov.server_conf_overrides.insert(
        "dual-channel-replication-enabled".to_owned(),
        vec!["no".to_owned()],
    );
    let rep_dc_ov = compute_pairwise_matrix(&dc_ov, &seeds_400).expect("dc_ov matrix");
    assert!(
        rep_dc_ov.uncovered_pairs.is_empty(),
        "overridden dual_channel_replication had uncovered pairs: {:?}",
        rep_dc_ov.uncovered_pairs
    );

    let mut mig_ov = cluster_prof.clone();
    mig_ov.server_conf_overrides.insert(
        "cluster-allow-replica-migration".to_owned(),
        vec!["no".to_owned()],
    );
    let seeds_450: Vec<u64> = (1..=450).collect();
    let rep_mig_ov = compute_pairwise_matrix(&mig_ov, &seeds_450).expect("mig_ov matrix");
    assert!(
        rep_mig_ov.uncovered_pairs.is_empty(),
        "overridden cluster_allow_replica_migration had uncovered pairs: {:?}",
        rep_mig_ov.uncovered_pairs
    );
}

#[test]
fn m3_disk_errno_skip_hits_and_tail_of_rewrite_coverage() {
    for prof_name in [
        "persistence_single",
        "aof_crash",
        "rdb_crash",
        "scripting_functions",
        "replication_scripting_functions",
    ] {
        let prof =
            builtin_profile(prof_name).unwrap_or_else(|e| panic!("missing {prof_name}: {e}"));
        let mut saw_skip_zero = false;
        let mut saw_skip_nonzero = false;
        let mut saw_temp_aof_write_skip_zero = false;
        let mut saw_temp_aof_write_skip_nonzero = false;
        let mut saw_temp_rdb_write_skip_zero = false;
        let mut saw_temp_rdb_write_skip_nonzero = false;
        let mut saw_resp_fn_bgrewrite_skip_zero = false;
        let mut saw_resp_fn_bgrewrite_skip_nonzero = false;

        for seed in 1u64..=300 {
            let run = generate_run(&GenOptions {
                seed,
                profile: prof.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap_or_else(|e| panic!("{prof_name} seed={seed} generate_run failed: {e}"));
            validate_pair(&run.workload, &run.schedule)
                .unwrap_or_else(|e| panic!("{prof_name} seed={seed} validate_pair failed: {e}"));

            let cfg = &run.schedule.topology.nodes[0].valkey_config;
            let resp_aof = cfg
                .get("appendonly")
                .and_then(|v| v.last())
                .is_some_and(|s| s == "yes")
                && cfg
                    .get("aof-use-rdb-preamble")
                    .and_then(|v| v.last())
                    .is_some_and(|s| s == "no");
            let has_fn_bootstrap = run.workload.bootstrap.init_commands.iter().any(|ic| {
                ic.argv
                    .first()
                    .is_some_and(|s| s.eq_ignore_ascii_case("FUNCTION"))
            });
            let has_bgrewrite = run.schedule.atoms.iter().any(|a| {
                matches!(
                    &a.action,
                    FaultAction::ValkeyAdmin { pipeline, .. }
                        if pipeline.iter().any(|c| c.first().is_some_and(|s| s == "BGREWRITEAOF"))
                )
            });

            for atom in &run.schedule.atoms {
                if let FaultAction::DiskErrno {
                    ops,
                    path_glob,
                    skip_hits,
                    ..
                } = &atom.action
                {
                    if *skip_hits == 0 {
                        saw_skip_zero = true;
                    } else {
                        assert!(
                            (1..=12).contains(skip_hits),
                            "{prof_name} seed={seed}: unexpected skip_hits={skip_hits}"
                        );
                        saw_skip_nonzero = true;
                    }
                    if path_glob == "temp-rewriteaof*" && ops.contains(&DiskOpKind::Write) {
                        if *skip_hits == 0 {
                            saw_temp_aof_write_skip_zero = true;
                        } else {
                            saw_temp_aof_write_skip_nonzero = true;
                        }
                        if resp_aof && has_fn_bootstrap && has_bgrewrite {
                            if *skip_hits == 0 {
                                saw_resp_fn_bgrewrite_skip_zero = true;
                            } else {
                                saw_resp_fn_bgrewrite_skip_nonzero = true;
                            }
                        }
                    }
                    if path_glob == "temp-*.rdb" && ops.contains(&DiskOpKind::Write) {
                        if *skip_hits == 0 {
                            saw_temp_rdb_write_skip_zero = true;
                        } else {
                            saw_temp_rdb_write_skip_nonzero = true;
                        }
                    }
                }
            }
        }

        assert!(
            saw_skip_zero && saw_skip_nonzero,
            "{prof_name}: expected both skip_hits==0 ({saw_skip_zero}) and skip_hits>0 ({saw_skip_nonzero})"
        );
        if prof_name != "rdb_crash" {
            assert!(
                saw_temp_aof_write_skip_zero && saw_temp_aof_write_skip_nonzero,
                "{prof_name}: expected temp-rewriteaof* Write with both skip_hits==0 ({saw_temp_aof_write_skip_zero}) and >0 ({saw_temp_aof_write_skip_nonzero})"
            );
        }
        if prof_name != "aof_crash" {
            assert!(
                saw_temp_rdb_write_skip_zero && saw_temp_rdb_write_skip_nonzero,
                "{prof_name}: expected temp-*.rdb Write with both skip_hits==0 ({saw_temp_rdb_write_skip_zero}) and >0 ({saw_temp_rdb_write_skip_nonzero})"
            );
        }
        if matches!(
            prof_name,
            "scripting_functions" | "replication_scripting_functions"
        ) {
            assert!(
                saw_resp_fn_bgrewrite_skip_zero && saw_resp_fn_bgrewrite_skip_nonzero,
                "{prof_name}: expected organic RESP BGREWRITEAOF + FUNCTION LOAD + temp-rewriteaof* Write DiskErrno for skip_hits==0 ({saw_resp_fn_bgrewrite_skip_zero}) and >0 ({saw_resp_fn_bgrewrite_skip_nonzero})"
            );
        }
    }
}

#[test]
fn milestone4_dynamic_config_keyword_keys_and_command_gaps() {
    // 1. Dynamic CONFIG SET surface & safety invariants across feature profiles.
    let mut saw_prefetch = false;
    let mut saw_io_threads = false;
    let mut saw_maxmemory_clients = false;
    let mut saw_dir_bgsave = false;

    for (prof_name, seeds) in [
        ("engine_stress", 1u64..=80),
        ("hash_expiry", 1u64..=60),
        ("scripting_functions", 1u64..=40),
        ("adversarial_load", 1u64..=60),
        ("blocking_and_pause", 1u64..=40),
    ] {
        let profile = builtin_profile(prof_name).expect("profile");
        for seed in seeds {
            let run = generate_run(&GenOptions {
                seed,
                profile: profile.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap();
            validate_pair(&run.workload, &run.schedule).expect("validate_pair");

            let initial_io_threads: u32 = run.schedule.topology.nodes[0]
                .valkey_config
                .get("io-threads")
                .and_then(|v| v.first())
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            let mut has_dir_atom = false;

            for atom in &run.schedule.atoms {
                let FaultAction::ValkeyAdmin {
                    pipeline,
                    quiesce_undo,
                    ..
                } = &atom.action
                else {
                    continue;
                };
                for cmd in pipeline {
                    if cmd.len() >= 4
                        && cmd[0].eq_ignore_ascii_case("CONFIG")
                        && cmd[1].eq_ignore_ascii_case("SET")
                    {
                        match cmd[2].as_str() {
                            "prefetch-batch-max-size" => {
                                saw_prefetch = true;
                                assert!(quiesce_undo.is_some());
                            }
                            "io-threads" => {
                                assert!(
                                    initial_io_threads >= 2,
                                    "{prof_name} seed={seed}: dynamic CONFIG SET io-threads must NEVER fire when initial io-threads={initial_io_threads} < 2"
                                );
                                saw_io_threads = true;
                                assert!(quiesce_undo.is_some());
                            }
                            "maxmemory-clients" => {
                                saw_maxmemory_clients = true;
                                assert!(quiesce_undo.is_some());
                            }
                            "dir" => {
                                has_dir_atom = true;
                                saw_dir_bgsave = true;
                                assert!(cmd[3].starts_with(dst_schema::NODE_DATA_DIR_PLACEHOLDER));
                                assert!(quiesce_undo.is_some());
                                assert_eq!(
                                    run.schedule.topology.nodes[0]
                                        .valkey_config
                                        .get("appendonly"),
                                    Some(&vec!["no".to_owned()]),
                                    "{prof_name} seed={seed}: CONFIG SET dir must only fire in rdb_only mode"
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            if has_dir_atom {
                assert_eq!(
                    run.schedule.topology.nodes[0]
                        .valkey_config
                        .get("enable-protected-configs"),
                    Some(&vec!["yes".to_owned()]),
                    "{prof_name} seed={seed}: CONFIG SET dir requires enable-protected-configs yes"
                );
            }
        }
    }
    assert!(
        saw_prefetch,
        "expected dynamic CONFIG SET prefetch-batch-max-size"
    );
    assert!(saw_io_threads, "expected dynamic CONFIG SET io-threads");
    assert!(
        saw_maxmemory_clients,
        "expected dynamic CONFIG SET maxmemory-clients on adversarial_load"
    );
    assert!(saw_dir_bgsave, "expected dynamic BGSAVE + CONFIG SET dir");

    // 2. Keyword-colliding hash keys in hash_expiry + replication_hash_expiry.
    for prof_name in ["hash_expiry", "replication_hash_expiry"] {
        let profile = builtin_profile(prof_name).expect("profile");
        let run = generate_run(&GenOptions {
            seed: 7,
            profile,
            io_threads_override: None,
            duration_ms_override: None,
        })
        .unwrap();
        let kw_gen = run
            .workload
            .value_generators
            .get("v_kw_hash_key")
            .expect("v_kw_hash_key generator");
        let dst_schema::ValueGenSpec::EnumSet { values } = kw_gen else {
            panic!("expected EnumSet for v_kw_hash_key");
        };
        for kw in ["nx", "xx", "fnx", "fxx", "fields"] {
            assert!(values.iter().any(|v| v == kw), "missing keyword key `{kw}`");
        }
        assert!(
            run.workload
                .command_templates
                .iter()
                .any(|t| t.id == "hash_kw_hsetex_px_cond"),
            "{prof_name} missing hash_kw_hsetex_px_cond template"
        );
    }

    // 3. New command templates (`LSET`, `MSETEX`, `XDEL`, `XREAD +`, `XAUTOCLAIM`) across
    //    standalone, replication, and cluster (verifying same-slot routing for MSETEX in cluster).
    for prof_name in [
        "engine_stress",
        "adversarial_load",
        "blocking_and_pause",
        "cluster",
    ] {
        let profile = builtin_profile(prof_name).expect("profile");
        let mut saw_lset = false;
        let mut saw_msetex = false;
        let mut saw_xdel = false;
        let mut saw_xread_plus = false;
        let mut saw_xautoclaim = false;
        for seed in 1u64..=30 {
            let run = generate_run(&GenOptions {
                seed,
                profile: profile.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap();
            validate_pair(&run.workload, &run.schedule).expect("validate_pair");
            for tpl in &run.workload.command_templates {
                let Some(ArgExpr::Lit { val: cmd }) = tpl.argv.first() else {
                    continue;
                };
                match cmd.as_str() {
                    "LSET" => saw_lset = true,
                    "MSETEX" => {
                        saw_msetex = true;
                        if prof_name == "cluster" {
                            // Every subsequent key in MSETEX must bind same_slot_as in cluster mode.
                            assert!(
                                tpl.argv.iter().any(|a| matches!(
                                    a,
                                    ArgExpr::Key {
                                        same_slot_as: Some(_),
                                        ..
                                    }
                                )),
                                "cluster MSETEX template `{}` must use same_slot_as",
                                tpl.id
                            );
                        }
                    }
                    "XDEL" => saw_xdel = true,
                    "XREAD"
                        if tpl
                            .argv
                            .last()
                            .is_some_and(|a| matches!(a, ArgExpr::Lit { val } if val == "+")) =>
                    {
                        saw_xread_plus = true;
                    }
                    "XAUTOCLAIM" => saw_xautoclaim = true,
                    _ => {}
                }
            }
        }
        assert!(saw_lset, "{prof_name} missing LSET");
        assert!(saw_msetex, "{prof_name} missing MSETEX");
        assert!(saw_xdel, "{prof_name} missing XDEL");
        assert!(
            !saw_xread_plus,
            "{prof_name} must gate XREAD + behind known_bugs::PR4810_XREAD_PLUS_AFTER_XDEL by default"
        );
        assert!(saw_xautoclaim, "{prof_name} missing XAUTOCLAIM");

        // Opting into PR4810_XREAD_PLUS_AFTER_XDEL enables `XREAD +` immediately.
        let mut opt_in = profile.clone();
        opt_in
            .allow_known_bugs
            .insert(dst_gen::known_bugs::PR4810_XREAD_PLUS_AFTER_XDEL.to_owned());
        let mut opt_in_saw_xread_plus = false;
        for seed in 1u64..=30 {
            let run = generate_run(&GenOptions {
                seed,
                profile: opt_in.clone(),
                io_threads_override: None,
                duration_ms_override: None,
            })
            .unwrap();
            if run.workload.command_templates.iter().any(|tpl| {
                matches!(tpl.argv.first(), Some(ArgExpr::Lit { val }) if val == "XREAD")
                    && matches!(tpl.argv.last(), Some(ArgExpr::Lit { val }) if val == "+")
            }) {
                opt_in_saw_xread_plus = true;
                break;
            }
        }
        assert!(
            opt_in_saw_xread_plus,
            "{prof_name} with PR4810_XREAD_PLUS_AFTER_XDEL opt-in must emit XREAD +"
        );
    }
}
