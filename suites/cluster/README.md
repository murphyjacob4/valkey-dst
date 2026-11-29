# Optional Valkey Cluster & Cluster v2 Conformance Suite

Clustering suites are intentionally separated under `suites/cluster/` so the default
non-clustering suites (`smoke`, `neg-controls`, `regressions`, `suites/profiles/`) remain fast
and focused on standalone and primary/replica persistence & replication.

## Layout

- `conformance/` — Strict Cluster v2 conformance scenarios enforcing **zero violations** with the
  opt-in `cluster_v2` oracle plugin (`NoPartitionedRebootWrites`, `NoSplitBrainWrites`,
  `CrossFailoverDurability`, `ClusterReplicaConvergence`, `ClusterGossipConvergence`) alongside
  all stock persistence, linearizability, and cluster invariants.
  - **Expected behavior:** Stock gossip Cluster v1 fails these scenarios by design (partitioned
    reboot writability, split-brain / lost failover writes, non-fsynced `nodes.conf` rename,
    `BGREWRITEAOF` dropping importing slots, `best-effort` config save race). Consensus-backed
    Cluster v2 implementations should pass all of them.
- `negative_controls/` — Cluster-specific oracle negative controls (`negctl_cluster_*`).
- `regressions/` — Curated Cluster v1 bug reproducers (`stock_bug12_*`).
- `profiles/` — Randomized Cluster sweep profiles (`cluster_failover`, `cluster_migrateslots`,
  and strict `cluster_v2_strict`).

## Running

```bash
# Run strict Cluster v2 conformance scenarios (expected to fail on gossip Cluster v1, pass on Cluster v2):
./runtest-dst cluster-suite

# Run a single conformance scenario and keep artifacts:
./runtest-dst cluster-suite --only cv2_no_partitioned_reboot_writes --out-dir /tmp/cv2-run

# Run Cluster negative controls or Cluster regressions:
./runtest-dst cluster-suite --mode neg-controls
./runtest-dst cluster-suite --mode regressions
./runtest-dst cluster-suite --mode all

# Run a randomized strict Cluster v2 sweep:
./runtest-dst sweep --profile cluster_v2_strict --seeds 50 --jobs 4
```
