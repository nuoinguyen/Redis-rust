# Resource acceptance profile

Use the included compose.yaml on Linux with Docker cgroups. Set a unique RUSTCACHE_PASSWORD through the environment; do not commit secrets. docker compose up --build starts the isolated loopback-published cache. The profile sets 2 GiB container memory, no additional swap, 32 connection slots, 8 work permits, 128 MiB hot cache, 64 MiB redb cache and 20 GiB logical data quota. These are initial limits, not measured proof of graceful behavior.

Verify docker inspect HostConfig.Memory and MemorySwap; measure cgroup memory.current/memory.peak/memory.events and Docker stats. A cgroup cap may trigger OOM kill; success requires no OOM and controlled BUSY/error behavior. Use disposable volumes for tests.

The named volume does NOT enforce a physical disk quota. For hard disk limits use a dedicated quota-controlled filesystem or volume, with correct ownership (UID 10001) and recovery headroom. Validate disk-full behavior using an isolated test filesystem; do not fill the host root volume. Soft high-water is separate. Run offline check after failure and verify previously acknowledged records. No hard physical limit or ENOSPC result is claimed by this profile.

Docker Desktop runs Linux in a VM; host resource numbers differ. Do not publish unencrypted RESP directly to public networks.

## Optional pressure admission

Use RUSTCACHE_MEMORY_SAMPLE_FILE, MEMORY_HIGH_MB and MEMORY_LOW_MB (RUSTCACHE_ prefix) only with a verified cgroup memory.current source. Sample interval 250 ms; initial read failure prevents startup, subsequent failures block most requests. Hysteresis avoids repeated transitions near the high threshold. PING/INFO/DEL and connection control remain available; DEL still needs disk transaction headroom. Reclaimable page cache is included, so a sustained high reading may require operator action. The 2 GiB compose profile does not enable this guard by default. Smoke uses a synthetic sample file; real cgroup stress remains a separate gate.

## Filesystem-full fault injection (manual Linux gate)

Use a disposable 64 MiB tmpfs mount, never root or a shared mount. The test rejects non-tmpfs, nonempty and out-of-range mounts. It allocates an 8 MiB recovery reserve, writes 1 MiB transactions until storage rejects a write, releases the reserve, checks the database and verifies every acknowledged value after restart. The failing key may be committed or absent but never partially written.

```sh
cargo build
mount_dir=$(mktemp -d)
sudo mount -t tmpfs -o size=64m,uid=$(id -u),gid=$(id -g),mode=0700 tmpfs "$mount_dir"
python3 tests/disk_full.py --mount "$mount_dir"
# clean up even if the test fails
sudo umount "$mount_dir"
rmdir "$mount_dir"
```

This exercises real filesystem capacity when run, not SSD hardware fault or power loss. A failure blocks the gate. Script authoring is not acceptance evidence.

## BB10 automated resource gates

CI builds the locked Docker image and runs tests/container_runtime.py with 256 MiB configured memory, no additional swap, 2 CPUs, 8 connections and isolated anonymous volume. Tests authentication, fragmented 1 MiB requests, segmented pipelined replies, 17+ MiB of persistent data, SIGTERM and restart. Captures cgroup v2 memory.peak if available; absence is not measurement. This is a small runtime regression, not the 20 GiB/2 GiB stress target. CI then runs tests/recovery/run_enospc.sh on a disposable 64 MiB tmpfs and verifies acknowledged writes after exhaustion/restart. Hardware faults, sustained cgroup pressure and NVMe latency remain separate gates.

## BB14 dataset larger than RAM

CI runs a disposable container with 256 MiB cgroup v2 memory, zero additional swap, and 320 MiB of deterministic 1 MiB values. Requires memory.max/peak/events, checks zero OOM/kill, verifies logical bytes and every acknowledged value after restart using 4 readers, and uploads JSON evidence. This uses kernel reclaim, not the optional sampled memory-pressure guard. Test checks disk headroom before writing and removes the volume. For the separate full-scale gate on a suitable isolated Linux host with >61 GiB free volume space: `python3 tests/dataset_stress.py --image rustcache:ci --dataset-mib 20480 --memory-mib 2048 --clients 4`. The 20 GiB run must be recorded separately, is not automatic, and is not a latency SLA or NVMe benchmark. Do not run on a shared production volume.

## BB15 L1 pressure admission

With the optional sampled pressure guard enabled, blocked or invalid samples trigger repeated L1 invalidation and cache maintenance. Promotions and committed writes skip L1 while blocked; skipped replacements invalidate previous cache entries. Oversized entries bypass L1 even when pressure is disabled. `l1_capacity_bytes`, `l1_pressure_sweeps`, `l1_admission_skips` expose configured weighted capacity and events. Cache invalidation is not an immediate RSS reclamation guarantee; in-flight references, allocator and OS page cache may remain. The guard still rejects most commands under pressure and does not replace cgroups.

### Cgroup peak acceptance semantics (BB15)

BB14 CI 48504067460 failed after writing the dataset: memory.max=268435456, memory.peak=269045760, memory.current=264200192, max events=975, oom=0, oom_kill=0. Linux documents that memory.max can be exceeded temporarily during reclaim (https://docs.kernel.org/admin-guide/cgroup-v2.html). The harness retains a strict default of zero overshoot; CI explicitly opts into a maximum 4 MiB temporary peak/current tolerance while still enforcing memory.max, memory.swap.max=0, zero OOM events, clean shutdown, and complete data verification. This is a project test tolerance, not a hard kernel bound. All observed values and tolerance are saved before assertions; failure evidence is saved with complete=false. BB14 did not reach restart verification and remains failed. No full-scale pass claimed.

## BB16 filesystem reserve

Set RUSTCACHE_DISK_RESERVE_MB on supported Unix to preserve best-effort free headroom for recovery. The guard uses statvfs f_bavail * f_frsize (f_bsize fallback), not file length or raw device size. Every value-writing transaction checks free >= reserve + incoming encoded key/value bytes, including overwrites; group check charges all requests before staging. It can reject writes that could reuse existing pages. It does not reserve blocks, account exactly for redb allocation, protect against external writers, or guarantee deletion succeeds at ENOSPC. Reads and deletions remain admissible. Keep physical file high-water and OS quotas distinct. INFO reports disk_space_valid, disk_available_bytes, disk_total_bytes, disk_reserve_bytes, disk_reserve_rejections, disk_sample_errors. Default disabled; non-Unix cannot enable. Full-scale tests remain separate.

### Updated stress provisioning and storage accounting (BB16)

Supersedes the earlier 3x headroom recommendation for dataset_stress.py. BB15 observed apparent file length ~4x logical bytes. The runner now requires free volume bytes >= 5 * payload bytes + 256 MiB, a conservative test policy rather than a capacity guarantee. For 20 GiB this is 100 GiB + 256 MiB free. It records file length, allocated blocks and filesystem available space before writes, after writes and after restart. Sparse file length is not necessarily physical allocation; neither metric is device/flash write amplification. CI 48504770796 passed scaled dataset stress; full-scale still NOT_RUN.

## BB17 offline storage diagnostics

Stop the server first, then `RUSTCACHE_DB=/path/to/file.redb rustcache --storage-stats` or `--compact`. Reports redb page size, allocated/leaf/branch pages, stored/metadata/fragmented bytes and file length; Unix allocated bytes are st_blocks * 512. Redb fragmentation statistics are engine-defined, not a promise of reclaimable disk space. Compaction may need extra free space and time; retain a verified backup before maintenance. No automatic online compaction or guaranteed reduction. Identical writes skip page/index updates but still follow durable transaction acknowledgement.

BB17 churn regression uses disposable files only, reports per-phase file and allocated sizes, validates complete record contents and TTL after offline compaction. No automated compaction on a live production file. BB16 allocated ~640.59 MiB for 320 MiB payload; do not lower the full-scale provisioning margin based on one observation.

## BB18 application memory envelope

Active slots reserve 32 MiB each (planning assumption, not exact allocation). Optional total budget validates configured page/L1 capacities, group 8 MiB, baseline 64 MiB, idle allowance 1 MiB per configured connection and active slots. If active budget is zero and total enabled, derive the largest slot count fitting the envelope. Example 8 connections, disk mode, page 8 MiB, active 32 MiB => 112 MiB planned. Default total=0 and active=0 preserve existing max-connection slot count. Existing connection budget still limits max connections. The new semaphore dynamically holds slots only for admitted streams; no dynamic cache/page resize or exact memory accounting. Runtime pressure and cgroups remain necessary; allocator, OS, redb metadata/eviction and in-flight overhead may exceed estimates. INFO/Prometheus report slot limit, active slots, peak, rejects, planned_memory_mb and memory_budget_mb. Full-scale 20 GiB/2 GiB gate remains open.

## BB19 mixed workload gate

Four active 32 MiB slots, eight allowed connections, 256 MiB application planning envelope and cgroup cap, zero additional swap. Four workers use 64 large persistent 1 MiB records total plus grouped 64 KiB writes, atomic pair updates, TTL and shared counter. CI runs at least 15 seconds (and 8 rounds per worker), verifies no new request/group admission rejects, response timeouts or commit errors, and no OOM; explicit 4 MiB transient peak tolerance. After acknowledged workload drains, SIGKILL and restart validate 77 final records and expiration. No in-flight transaction crash or long-running production stability claim.

## BB21 long soak

The manual soak workflow runs 30 minutes with 256 MiB cgroup limit, four active slots and the mixed workload. Samples cgroup memory every 30 seconds; report retained on observed failure, with stop signal to remaining workers. Full recovery check unchanged. This is not hardware NVMe or full dataset acceptance. Secret and pressure sample paths are trusted operator configuration; reject non-regular files, but do not claim race-proof file access. Pressure sample >128 bytes is invalid, not truncated.

## BB22 per-entry L1 limit

RUSTCACHE_L1_MAX_ENTRY_KB (default 0) sets max weighted entry size, clamped to total L1 capacity. Weight is key + value + 128 estimated overhead. Zero retains prior policy. Example 256 limits entry weight to 256 KiB, not just payload. Oversized entries stay disk-backed and are not promoted on reads; replacing a cached key invalidates previous L1 value after commit. Not a hard RSS bound or dynamic resize. Direct redb reserved insertion avoids an intermediate full encoded buffer, but does not establish reduced disk allocation or flash writes.

## BB22 dataset resource evidence

Dataset stress configures max_connections=max(8,clients+2), page cache 8 MiB, L1 16 MiB, group disabled, active slots=clients and total planned reservation 64+max_connections+8+16+32*clients MiB. Rejects insufficient envelope before starting Docker; use fewer clients for small memory caps. CI 320/256 with four clients plans 224 MiB. Validates effective INFO budget, no increase in write errors/rejections/timeouts, records every 256 acknowledgements and optional cgroup io.stat before/after each phase. Block-device counters may be unavailable or virtualized; no flash amplification claim. 20 GiB/2 GiB still requires an isolated host with at least 100 GiB+256 MiB free volume space.

BB27 page-cache sensitivity: 8/32/64 MiB static redb cache, read-fill hybrid L1 16 MiB, 4 active slots, 320 MiB planning envelope. Host-process matrix is not a cgroup-constrained workload; VmHWM excludes kernel filesystem cache. No live page-cache resize or default tuning from unverified results.

BB28 dataset options: --page-cache-mib 1..512 (default 8), --hot-cache-mib 0..1024 (default 16), --payload-pattern repeat|shake256. Planning formula uses selected budgets, active slots and configured connections. CI explicitly uses shake256; no extra dataset retained client-side. Round-trip latency includes socket/protocol, excludes generation and equality checks. Disk safety floor unchanged. Hard RSS limits remain cgroup-based.
