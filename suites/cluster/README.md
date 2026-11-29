# Optional Safe Valkey Cluster Suite

All Valkey Cluster testing lives in this single optional suite under `suites/cluster/`, so the
default non-clustering suites (`smoke`, `neg-controls`, `regressions`, `suites/profiles/`) stay
fast and focused on standalone and primary/replica persistence & replication.

Whenever `topology.mode == "cluster"`, `dst-oracle` automatically enforces the full safe-cluster
contract (all 9 Cluster invariants + all stock persistence, linearizability, crash, and liveness
checks):

1. `ClusterConfigDurability` — atomic durable cluster metadata and monotonic identity/epochs
2. `ClusterSlotConsistency` — no same-epoch split-brain, disjoint full 16,384-slot coverage, no orphaned keys
3. `SlotMigrationIntegrity` — lossless value-preserving slot handover and aborted-import cleanup
4. `NoPartitionedRebootWrites` — isolated rebooted nodes cannot declare `cluster_state:ok` or accept writes
5. `NoSplitBrainWrites` — no concurrent, disconnected-partition, or stale-epoch dual-primary writes per slot
6. `CrossFailoverDurability` — no acknowledged writes dropped across failover, resync, or migration
7. `ClusterReadMonotonicity` — global real-time read-your-writes and cross-node monotonic reads across failovers and slot handovers
8. `ClusterReplicaConvergence` — post-quiesce replica DB 0 converges to primary DB 0
9. `ClusterGossipConvergence` — post-quiesce agreement on membership, epoch, and healthy `CLUSTER INFO`

## Layout

- `conformance/` — 6 curated safe-cluster acceptance scenarios asserting **zero violations**
  (expected to fail on stock gossip Cluster v1 and pass on consensus-backed Cluster v2).
- `profiles/cluster.json` — unified strict randomized sweep profile across 3- and 6-node cluster
  topologies (failover, partitions, `CLUSTER MIGRATESLOTS`, and all crash/disk/AOF/RDB faults).
- `negative_controls/` — 2 Cluster oracle self-tests proving the cluster oracle trips on sabotaged
  metadata fsync and permanent majority partitions.

## Running

```bash
# Run the safe-cluster conformance suite (expected to fail on gossip Cluster v1, pass on Cluster v2):
./runtest-dst cluster-suite

# Run a single conformance scenario and keep artifacts:
./runtest-dst cluster-suite --only cluster_read_your_writes_on_failover --out-dir /tmp/cluster-run

# Run the Cluster oracle negative controls:
./runtest-dst cluster-suite --neg-controls

# Run a randomized strict Cluster sweep:
./runtest-dst sweep --profile cluster --seeds 50 --jobs 4
```
