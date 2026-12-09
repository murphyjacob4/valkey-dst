<!--
Copyright (c) Valkey Contributors
All rights reserved.
SPDX-License-Identifier: BSD-3-Clause
-->

# Valkey Deterministic Simulation Testing (`valkey-dst`)

`valkey-dst` is a standalone, `BSD-3-Clause` deterministic simulation testing (DST)
framework for Valkey built around [Shadow v3.3.0](https://shadow.github.io/). Given a single
64-bit seed, every network packet, simulated disk write/`fsync`/crash cut, clock jump/skew,
process pause, `io-threads` wakeup, and client command executes deterministically inside Shadow,
producing byte-identical logs and durable disk snapshots across repeated runs.

`valkey-dst` talks to Valkey strictly across a read-only JSONL trace seam (`VALKEY_DST=yes` in
`valkey-io/valkey`, `src/dst_trace.{h,c}`), with zero fault-injection or behavior-altering hooks
inside Valkey itself. Any `VALKEY_DST=yes` Valkey checkout (release branch, `unstable`, feature
PR, or downstream fork) can be targeted via `--valkey-bin-dir` / `VALKEY_BIN_DIR`.

## Architecture Overview

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Server trace seam (in `valkey`) | `valkey/src/dst_trace.{h,c}` | Compiled out unless `VALKEY_DST=yes`. Purely read-only JSONL trace emitting exact `(conn_id, wire_seq)` mutation coordinates, AOF/replication offsets, and lifecycle cuts (`boot`, `snapshot_fork`, `rdb_save`, `forkless_*`, `repl_sync`, `role_change`). |
| Shared `v1` schemas | `crates/dst-schema/` | Serde structs and exhaustive envelope/DAG validators for `workload.json`, `fault_schedule.json`, and all JSONL trace streams. |
| Simulated POSIX disk | `crates/simdisk/` + `c/shims/libsimdisk_preload.c` | Inode/OFD/directory POSIX durability model (`staged` vs `durable`), TCP RPC server (`:19001`/`:19002`), crash policies (`drop`, `land`, `unsynced_prefix`, negative-control sabotage), preload negative-control fsync mutators, and real-FS conformance tests. |
| Fault & compat shims | `c/{shims,supervisor}/` | `libshadow_compat.so` (Shadow v3.3.0 socket/proc compatibility), `libsimfaults_preload.so` (clock jumps/skews, process pauses, socket partitions, negative-control wire mutators), and `simfaults_supervisor` (atomic `SIGKILL` + `simdisk` `fence_crash` + restart coordination). |
| Deterministic client & director | `crates/sim-client/` | Single-threaded `poll()` RESP2/RESP3 load generator, per-worker isolated PRNGs, exact `wire_seq` & `obuf` disconnect accounting, lossless `MONITOR`/PubSub/Tracking/`INFO` observers, and reactive `SimDirector` fault state machine. |
| Offline oracle | `crates/dst-oracle/` | 3-log joiner, durability horizon reconstructor, multi-hop replication lineage DAG, 6-type `KvModel` + exact numeric `PTTL`, `O(N log N)` linearizability checker, real `valkey-server` Unix-socket snapshot verifier, stock safety/liveness invariants, and `FeaturePlugin` extension API. |
| Swarm generator | `crates/dst-gen/` | Domain-separated `ChaCha8Rng` workload and fault-schedule generator with `k=2` pairwise coverage reporting and declarative `FeatureWorkloadProfile` / `ScenarioBundle` JSON loaders. |
| Clean-room reducer | `crates/dst-minimise/` | Clean-room hierarchical `ddmin` reducer with `FailureSignature` anti-slippage guards (subkind + monotonic fault-surface guard), horizon/parameter shrinking, and bracket-preserving `explicit_worker_ops` shrinking. |
| Runner & CLI | `crates/dst-runner/` + `./runtest-dst` | Portable binary/Shadow discovery, Shadow v3.3.0 YAML + `valkey.conf` generation, parallel sweeps, `sometimes` reachability gates, byte-identical determinism checks, negative controls, regressions, and replay. |

## Prerequisites

- **Fast unit, conformance & oracle tests (no Shadow required):**
  - C/C++ compiler + `make`, Rust toolchain (`cargo`/`rustc`), `openssl` (to auto-generate ephemeral TLS test certs via `scripts/gen-test-certs.sh`), and `clang-format-18` (for C format checks).
  - Build Valkey with DST tracing enabled in a sibling `../valkey` checkout (or any path passed via `VALKEY_BIN_DIR` / `--valkey-bin-dir`). Until the read-only `VALKEY_DST=yes` trace seam lands upstream in `valkey-io/valkey`, apply the temporary patches from [`patches/valkey-unstable/`](patches/valkey-unstable/README.md) first:
    ```sh
    git -C ../valkey am ../valkey-dst/patches/valkey-unstable/*.patch
    make -C ../valkey -j4 BUILD_TLS=yes VALKEY_DST=yes
    ```
- **Full simulation tests:**
  - [Shadow v3.3.0](https://github.com/shadow/shadow/releases/tag/v3.3.0) installed on `PATH` or pointed to via `VALKEY_DST_SHADOW_BIN=/path/to/shadow`.
  - `libshadow_libc.so` is auto-discovered relative to the `shadow` binary (or override via `VALKEY_DST_SHADOW_LIBC`).

## Common Commands

```sh
# 1. Fast PR gate (~40s warm, no Shadow required):
#    hygiene, clang-format, C shim/supervisor tests, cargo fmt/clippy, simdisk POSIX conformance,
#    dst-oracle guardrails + real-server snapshot verifier + proptest, dst-gen, dst-minimise, dst-runner
VALKEY_DST_REQUIRE_LIVE_BINS=1 VALKEY_BIN_DIR=../valkey/src make test

# 2. Fast single-node Shadow smoke run
./runtest-dst smoke --valkey-bin-dir ../valkey/src

# 3. Verify byte-identical determinism (same seed twice) and divergence (distinct seed) across io-threads
./runtest-dst verify-determinism --io-threads 1,2,4
./runtest-dst verify-determinism --profile replication_waitaof --io-threads 1,2,4

# 4. Run stock Valkey negative controls (must trip their required invariants)
./runtest-dst neg-controls

# 5. Run curated regression reproducers (10 fixed on unstable, 12 open)
./runtest-dst regressions

# 6. Run a parallel multi-seed sweep (retains failing run directories)
./runtest-dst sweep --profile replication_waitaof --seeds 1..101 --jobs 4 --out-dir /tmp/dst-sweep --clean-passing

# 7. Replay a saved run directory (portable across paths)
./runtest-dst replay --run-dir /tmp/dst-sweep/seed_42 --verify-byte-identical

# 8. Shrink a failing run or bundle with clean-room hierarchical ddmin
./runtest-dst minimise --bundle suites/regressions/stock_bug2_manifest_fsync_dir_eio.json --out-dir /tmp/dst-min

# 9. Inspect k=2 pairwise feature coverage across seeds (no Shadow required)
./runtest-dst matrix-report --profile persistence_single --seeds 0..250

# 10. Optional safe-cluster conformance suite (under suites/cluster/; expected to fail on gossip Cluster v1, pass on Cluster v2)
./runtest-dst cluster-suite
./runtest-dst cluster-suite --neg-controls
./runtest-dst sweep --profile cluster --seeds 1..51 --jobs 4
```

## Adding Coverage for a New Valkey Feature

1. **Declare a composable profile (`suites/profiles/<feature>.json` or any external JSON path):** use `"schema_version": 1` and `"extends": ["packs/base_standalone", ...]` to inherit reusable packs under `suites/packs/` and add `config_axes`, `topology.layouts` (`standalone`, `replication_star`, `replication_chained`, `replication_tree`, `cluster` with `replicas_per_shard` `0..=2`), `keyspaces`, `value_generators`, `command_templates`, `bootstrap_commands` (with `$file:scripts/*.lua`), `worker_pools` / `worker_pool_overlays`, `observer_pools`, `faults.disk_fault_targets` / `faults.director_actions`, and `"plugins": ["<feature>"]` — with zero Rust edits to `dst-gen`.
2. **Add an `Invariant` + `FeaturePlugin` in `crates/dst-oracle/src/` (only if adding new oracle invariants or unmodeled commands):** query pre-joined `CheckContext` helpers (`matched_eu`, `durable_us`, `read_source_eu`, `node_samples`, `snapshot_outcomes`).
3. **Add one guardrail test and one negative-control `ScenarioBundle`** under `suites/negative_controls/` verifying the invariant stays silent on valid runs and fires when broken.
