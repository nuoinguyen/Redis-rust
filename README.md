# Redis-rust / RustCache

Current development baseline v0.1.3: Rust RESP2 server, disk-first redb, optional weighted Moka L1, sharded locks, basic authentication, TTL cleanup, logical quota, opt-in eviction and metrics. Not a production-ready Redis replacement. CI through v0.1.3 reports success; full acceptance and comparative benchmark remain open.

## Project documentation

See [docs index](docs/README.md), [system architecture](docs/ARCHITECTURE.md), [source architecture](docs/CODE-ARCHITECTURE.md), [24h plan](docs/PLAN-24H.md), [BIG BATCH backlog](docs/BACKLOG.md), [acceptance](docs/ACCEPTANCE.md) and [status](docs/STATUS.md).

## Quick start

Rust stable (>= 1.85 required by this package; transitive dependencies may require newer), Linux recommended.

```sh
cargo test --workspace
cargo build
python3 tests/smoke.py
cargo run --release
# separate terminal, using RESP2
redis-cli -p 6380 SET hello world
redis-cli -p 6380 GET hello
```

Environment variables: `RUSTCACHE_MODE=disk|hybrid` (default hybrid), `RUSTCACHE_ADDR=127.0.0.1:6380`, `RUSTCACHE_DB=rustcache.redb`, `RUSTCACHE_PAGE_CACHE_MB=64`, `RUSTCACHE_HOT_CACHE_MB=128`, `RUSTCACHE_MAX_CONNECTIONS=128`, `RUSTCACHE_MAX_WORK=32`, `RUSTCACHE_PASSWORD` (required for non-loopback). `RUSTCACHE_LOGICAL_QUOTA_MB=102400`, `RUSTCACHE_CLEANUP_MS=1000`, `RUSTCACHE_CLEANUP_BATCH=256`. Logical quota counts key and encoded value bytes, not physical file size. Use filesystem quota for a physical limit; redb file growth, free pages and metadata are separate. No TLS: keep behind private networking, do not expose directly on the internet. Cache capacity is a weighted target, not a hard RSS limit. Use filesystem quota/cgroup controls for hard limits.

Supported subset (RESP2 array of bulk strings): PING, ECHO, QUIT, AUTH password, SELECT 0, CLIENT SETNAME/GETNAME/SETINFO, GET, SET (NX/XX/EX/PX/KEEPTTL), SETNX, SETEX, PSETEX, DEL, EXISTS, MGET, MSET, TYPE, TTL, PTTL, PERSIST, EXPIRE, PEXPIRE, INCR, DECR, INCRBY, DECRBY, INFO (storage and cache counters). Unsupported options and commands return errors. No full command parity. TTL lazy cleanup and periodic disk-index cleanup. MSET commits atomically; multi-key operations lock shards in sorted order.

```sh
docker build -t rustcache:dev .
docker run --rm -p 127.0.0.1:6380:6380 -e RUSTCACHE_PASSWORD -v rustcache-data:/data rustcache:dev
```

## Integration

Use a dedicated branch, run GitHub Actions and review build evidence before merging. No automatic merge. See `docs/STATUS.md`.

## Batch 03: runtime hardening (v0.1.2)

- `COMMAND`, `COMMAND COUNT`, and `COMMAND INFO` return legacy RESP2 six-field metadata for supported commands only; RESP3 and modern key specs are not implemented.
- `RUSTCACHE_CONNECTION_BUDGET_MB` (default 4096) limits configured connections at 32 MiB reservation per connection. This is an admission bound, **not** a hard RSS/cgroup limit. Storage caches, allocations and OS page cache need separate budgeting.
- Unix SIGTERM follows the shutdown path; clients get a bounded drain interval. Large empty receive buffers are released.
- Physical disk quotas/eviction, Prometheus HTTP endpoint and full performance benchmarks are still pending. Use a filesystem quota and container memory limit where appropriate.

## Batch 04 (v0.1.3)

- `RUSTCACHE_DISK_EVICTION=noeviction` (default) rejects logical quota growth; opt in to `allkeys-storage-order` for atomic bounded victim deletion (up to 256 victims, 4096 rows scanned). This policy is not LRU/LFU. It locks all shards on single-key and MSET operations in this mode; benchmark before enabling.
- `RUSTCACHE_PHYSICAL_HIGH_WATER_MB=0` disables the soft pre-write file-length guard. Positive values reject puts once current file length reaches the threshold; commits can overshoot, deletes can also allocate pages, and no hard physical capacity or compaction is promised. Use an OS filesystem quota and leave recovery headroom.
- `RUSTCACHE_METRICS_ADDR=127.0.0.1:9091` enables a bounded loopback-only HTTP /metrics endpoint. It is disabled by default.
- `python3 tests/benchmark.py --port 6380 --clients 8 --operations 10000` runs an opt-in latency/throughput workload against an isolated cache. Set password via environment if needed; eviction can affect unrelated keys, so never run on a shared instance.

## Batch 05 — integrity and read-path hardening (v0.1.4)

- GET/TYPE/TTL/PTTL use a single shard even when disk eviction is enabled; expired pure reads return nil/-2 without synchronous deletion. The background TTL cleaner removes expired entries and stale index rows without materializing their values or populating L1.
- Offline maintenance (stop server, take and verify a backup on a separate volume, leave free disk headroom): `RUSTCACHE_DB=/path/to/existing.redb rustcache --check` verifies entry/expiry/meta consistency; `rustcache --compact` with the same environment verifies before and after redb compaction. No auto-repair of application metadata and no online compaction; file shrinking is not guaranteed. redb open can perform its own crash recovery.
- `python3 tests/differential.py` compares the supported RESP2 subset against a temporary local redis-server (required on PATH).

Development resource-limited deployment: `compose.yaml` and [resource acceptance profile](docs/RESOURCE-LIMITS.md). CI also runs the Redis differential suite. The 2 GiB configuration is a test profile, not a verified memory/latency benchmark.

## v0.1.5 runtime and storage hardening

- `RUSTCACHE_FRAME_TIMEOUT_MS=30000` sets the absolute receive deadline for an incomplete RESP frame (100–120000 ms), independent of the idle timeout. Large replies encode into one pre-sized buffer instead of recursive temporary vectors.
- Optional sampled memory-pressure admission: set `RUSTCACHE_MEMORY_SAMPLE_FILE=/sys/fs/cgroup/memory.current`, `RUSTCACHE_MEMORY_HIGH_MB=1792`, `RUSTCACHE_MEMORY_LOW_MB=1536` for a suitable cgroup v2 container. Confirm the file refers to the server's actual cgroup. Disabled by default. Rejects most data operations with BUSY above high and resumes at/below low; diagnostics and DEL remain available. Sampling failures fail closed. This includes reclaimable page cache and is not a hard cap, nor guaranteed to resume without kernel reclaim. Tune with measurements.
- If a redb commit returns an error, the process marks storage uncertain, invalidates L1 and refuses subsequent storage operations until restart/integrity verification. Do not blindly retry an ambiguous write. This is conservative; actual disk-full fault injection still pending.

## v0.1.6 bounded LFU and payload sharing

`RUSTCACHE_DISK_EVICTION=allkeys-lfu-approx` opts into a fixed 16 KiB four-row frequency sketch, saturating counters and approximately 60-second aging during TTL cleanup. Expired candidates rank first; other candidates are ranked by estimated access frequency among the first 4096 storage-order rows, at most 256 retained victims. This is biased bounded selection, not exact LFU or uniform sampling. Frequency is process-local and lost on restart; collisions and access accounting may distort ranks. Default remains noeviction. All victims and incoming mutations commit atomically.

GET/MGET and TTL updates share immutable Bytes payloads; wire encoding still copies into the output buffer and disk decode still copies from redb. MSET borrows parsed pairs until building its transaction map. No claim of full zero-copy or measured performance increase.

Writer/commit telemetry exposes cumulative and maximum wait/commit nanoseconds, attempts and errors via INFO and Prometheus. Use deltas between scrapes for average costs; maxima are process-lifetime, not percentiles. See [resource fault injection](docs/RESOURCE-LIMITS.md) for isolated ENOSPC test, not enabled in ordinary CI.

## v0.1.7 experimental group commit

Set `RUSTCACHE_GROUP_COMMIT_US=1000` to enable a bounded queue for unconditional SET with no options, keys <=4 KiB and values <=256 KiB. Default 0 disables the feature. Window up to 10000 us; queue 32, batch <=16 requests and <=2 MiB key/value bytes. Requires noeviction and disabled physical high-water guard (otherwise startup rejects configuration). Other commands use the existing path. FIFO within each group; no global ordering across overlapping connections. Per-client order is preserved. Each accepted request is acknowledged only after the shared transaction commits; quota rejections are isolated; unexpected transaction failure aborts the group or reports an uncertain commit. Disconnected clients may still have admitted writes committed. No relaxed durability, no measured throughput claim. Observe group_commits/group_writes/group_rejections and writer timings.

## v0.1.8 workspace alignment

The 13-crate workspace uses `cargo build --workspace`, `cargo run -p rustcache-server --release`, and preserves the rustcache binary name. Optional `RUSTCACHE_CONFIG=deploy/rustcache.toml` loads validated flat TOML settings with environment overrides; password stays environment-only. Canonical deployment files are under deploy/; root Dockerfile and compose.yaml remain compatibility copies. Existing test commands are preserved; implementations are grouped by domain. See [workspace migration](docs/BIG-BATCH-09.md).

## BB10 network and reproducible build

Incremental RESP decoder retains completed argument offsets and pending bulk boundaries between TCP reads. Large replies use segmented immutable buffers and bounded vectored writes; request payloads still copy into Vec for current command contracts. Small replies use contiguous encoding. Cargo.lock is committed from actual CI-generated output; use cargo build --locked --workspace. No measured throughput claim.

CI now also executes an isolated Docker runtime/restart regression (256 MiB container cap) and a dedicated tmpfs ENOSPC recovery test. These are development-scale gates, not evidence of full production capacity or NVMe benchmark performance.

## BB11 adaptive eviction window

Approximate LFU now rotates a process-local cursor through bounded windows of up to 4096 keys and retains at most 256 candidates. It wraps without duplicate rows; hash tie-breaking reduces lexical bias. Missing/expired reads no longer increment the sketch. Incoming entries larger than quota reject before scanning. `lfu_scanned` and `lfu_windows` expose scan cost. This is not global LFU; one attempt may fail if its bounded window cannot reclaim enough bytes. The cursor advances even on quota rejection, and resets on restart. Default noeviction unchanged.

## BB12 foundation

Storage contracts now separate transaction projection, quota staging, metadata scans and expiry pruning from redb table details. Hybrid holds ordered locks and publishes L1 only after commit. Disk remains the concrete backend; no new format or migration. See docs/BIG-BATCH-12.md.

## BB13 — adaptive group scheduling

`RUSTCACHE_GROUP_COMMIT_MODE=adaptive` with nonzero `RUSTCACHE_GROUP_COMMIT_US` enables immediate backlog-driven collection, without a timer wait. Default `fixed` retains the configured collection window, measured from enqueue rather than dequeue. `GROUP_COMMIT_US=0` still disables grouping. An 8 MiB admitted key/value budget spans queued, pending and executing writes; queue 32 and batch 16/2 MiB remain. It is a payload admission limit, not an RSS cap. New counters expose queue rejection, dispatch count, singleton count and cumulative/max pre-dispatch wait. All successes still follow durable commit. Compare fixed and adaptive in CI; no performance guarantee.

## BB14 request ownership

The network path decodes transient `Bytes` slices of a completed RESP frame, avoiding per-argument payload copies. Command and storage APIs accept borrowed byte buffers; large ECHO/PING replies may retain shared slices only until the response finishes. Persistent values, session metadata and group queue payloads deliberately copy into independent compact allocations to avoid pinning a large receive buffer and invalidating cache/queue byte accounting. Disk encoding/decoding and kernel I/O still copy; this is not end-to-end zero-copy. No disk format or dependency changes.

## BB15 pressure-aware L1 and write path

Optional sampled pressure now suppresses L1 promotion/publication and sweeps expendable cache state; entries too large for configured L1 bypass it. A skipped replacement invalidates old L1 data after disk commit. Unconditional SET avoids loading the previous value and grouped writes avoid duplicate quota projection. No durability or data format change. See docs/BIG-BATCH-15.md.

## BB16 filesystem headroom

`RUSTCACHE_DISK_RESERVE_MB` (default 0) enables Unix statvfs available-space admission before value-writing transactions. Requires available bytes >= configured reserve + incoming encoded key/value bytes; group batches are checked once conservatively before staging. Reads, DEL and TTL deletion remain available (may still require transaction space). Unsupported platforms or initial sample failure reject enabled configuration; subsequent sampling failure rejects value writes. This is not a physical reservation or guarantee against ENOSPC; external writers, quotas, redb allocation and copy-on-write overhead can exceed the estimate. Use filesystem quotas and independent recovery space. See docs/BIG-BATCH-16.md.

## BB17 storage maintenance

`rustcache --storage-stats` is an offline diagnostic (stop server first). `--compact` now reports page and filesystem allocation statistics before/after compaction. Identical payload+expiry writes and absent deletes skip unnecessary table mutations; unchanged TTL index rows are not rewritten. Existing durability and data format remain unchanged. See docs/BIG-BATCH-17.md.

## BB18 shared request admission

`RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB` selects concurrent active 32 MiB reservation slots; zero derives the limit from max connections or the optional total envelope. Idle sockets hold no active lease. On first received bytes, reserve a slot until the receive allocation and reply are released; detached blocking work retains the lease. Exhaustion returns BUSY and closes the stream rather than attempting to resynchronize a partial command. `RUSTCACHE_MEMORY_BUDGET_MB` optionally validates a planning envelope (page cache + L1 capacity + 8 MiB group budget if enabled + 64 MiB baseline + 1 MiB per allowed connection + active reservations). This is not a hard RSS limit, allocator accounting or cgroup replacement. Existing connection-budget validation remains. See docs/BIG-BATCH-18.md.

## BB19 sustained workload and response deadline

`RUSTCACHE_RESPONSE_TIMEOUT_MS` (100–120000, default 30000) bounds full response transmission; timeout closes the stream and increments response_timeouts. Clients must not blindly retry writes after lost responses. CI mixed workload uses four workers, 1 MiB values, adaptive grouped 64 KiB writes, MSET/MGET, TTL, shared INCR and 256 MiB cgroup. It verifies all final acknowledged state after a drained SIGKILL, not during an in-flight commit or power loss. See docs/BIG-BATCH-19.md.

## BB20 crash boundaries

Storage adapter refuses commit after a failed transaction operation, even if a caller catches the error. CI uses test-only child processes to stage multiple changes, kill before commit or after commit before acknowledgement, reopen redb and verify exact values, TTL index and quota. These are controlled transaction boundaries, not power-loss or a deterministic kill inside redb's commit implementation. See docs/BIG-BATCH-20.md.

## BB21 config and authentication

Use either `RUSTCACHE_PASSWORD` or `RUSTCACHE_PASSWORD_FILE` (regular file, 1–4096 bytes after optional final LF/CRLF), never both. Password file path is supplied only via environment. Invalid UTF-8 environment settings fail closed. `RUSTCACHE_AUTH_MAX_FAILURES` defaults to 5 consecutive failed AUTH attempts per connection, resets on successful AUTH; 0 disables disconnect. This is not IP-based rate limiting; RESP transport is plaintext, use loopback/private trusted network or an external TLS proxy. Never expose unauthenticated or plaintext credentials on untrusted networks. See docs/BIG-BATCH-21.md.

## BB22 memory-efficient storage writes

Changed values are encoded directly in redb's reserved value buffer without an intermediate encoded Vec. Existing v1 disk bytes and durability unchanged. Optional `RUSTCACHE_L1_MAX_ENTRY_KB` limits a single weighted cache entry; zero preserves existing behavior. Large values remain disk-backed. See docs/BIG-BATCH-22.md.

## BB23 read-fill cache policy

`RUSTCACHE_L1_WRITE_POLICY=read-fill` avoids L1 allocation for new blind writes; existing resident keys still update after commit, and reads can promote. `write-allocate` remains the default. A new changed-value hot/cold and pipeline matrix measures both policies without treating repeated identical SETs as changed-write throughput. See docs/BIG-BATCH-23.md.

## BB24 read optimization

TYPE/TTL/PTTL read metadata without copying cold values or promoting them to L1. MGET uses one bounded disk snapshot for cache misses, charging every repeated value against the existing response payload limit before copying. Ordered results, expiration and shard consistency preserved. See docs/BIG-BATCH-24.md.

## BB25 conditional write path

SET with options, SETNX, SETEX and PSETEX use metadata-only decisions under the existing mutation locks, avoiding decoding the previous payload. Quota/TTL and durable commit remain unchanged; failed live-key conditions do not promote cold values or commit. Expired physical rows retain existing cleanup policy. See docs/BIG-BATCH-25.md.

## BB26 expiry-only writes

EXPIRE, PEXPIRE and PERSIST use metadata decisions and a dedicated fresh disk transaction for TTL updates. The old payload is copied from a committed read guard directly to the reserved write buffer, not decoded into an intermediate application Entry. Logical quota and v1 format unchanged; physical reserve still applies. No-op and deletion avoid old payload copies. Cold TTL changes do not populate L1. See docs/BIG-BATCH-26.md.

## BB27 page-cache tuning evidence

INFO/Prometheus now expose `page_cache_configured_bytes` (configured capacity, not measured usage). The TTL/page-cache matrix compares 8/32/64 MiB cache settings for disk and hybrid mode with 1 MiB values and exact integrity verification. See docs/BIG-BATCH-27.md.
