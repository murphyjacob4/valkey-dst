<!--
Copyright (c) Valkey Contributors
All rights reserved.
SPDX-License-Identifier: BSD-3-Clause
-->

# Temporary Valkey `unstable` Trace Seam Patches

These patches add the compile-time gated (`VALKEY_DST=yes`) purely read-only JSONL
trace seam (`src/dst_trace.{h,c}` + `src/unit/test_dst_trace.cpp`) to Valkey `unstable`
with zero fault-injection or behavior-altering hooks in Valkey itself.

They are hosted here temporarily so contributors can build and run `valkey-dst`
before the read-only trace seam lands upstream in `valkey-io/valkey`, and will be
removed once upstream carries the seam.

## Tested Base

- Repository: `https://github.com/valkey-io/valkey`
- Branch: `unstable`
- Base commit: `06ac516cb878b657bc866554b7391608e83fc25a`

## Applying & Building

```sh
git clone --branch unstable https://github.com/valkey-io/valkey ../valkey
cd ../valkey
git am ../valkey-dst/patches/valkey-unstable/*.patch
make -j4 BUILD_TLS=yes VALKEY_DST=yes
```

To also run the Valkey C++ unit tests for the trace seam:

```sh
make -j4 all-with-unit-tests USE_SYSTEMD=no BUILD_TLS=yes VALKEY_DST=yes
./src/unit/valkey-unit-gtests --gtest_filter='DstTraceTest.*'
```

## Patch Series

1. `0001-dst-add-VALKEY_DST-yes-read-only-server-trace-seam.patch` — Core `VALKEY_DST=yes` trace seam, Makefile/CMake/CI wiring, and unit tests.
2. `0002-dst-capture-per-op-client-attribution-at-alsoPropaga.patch` — Per-op client attribution at `alsoPropagate()` for unblocked commands.
3. `0003-DST-Emit-read-only-eventloop_state-lifecycle-trace-s.patch` — Read-only `eventloop_state` lifecycle trace snapshots.
4. `0004-dst_trace-buffer-and-rebase-RDBFLAGS_FEED_REPL-boot-.patch` — Boot-time `RDBFLAGS_FEED_REPL` buffering and offset rebasing.
5. `0005-dst_trace-emit-repl_sync-at-dual-channel-RDB-swap-in.patch` — Emit read-only `repl_sync` (`full_sync=true`) at the dual-channel RDB swap point in `replicaAfterLoadPrimaryRDB()`.
