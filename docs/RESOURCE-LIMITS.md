# Resource acceptance profile

Use the included compose.yaml on Linux with Docker cgroups. Set a unique RUSTCACHE_PASSWORD through the environment; do not commit secrets. docker compose up --build starts the isolated loopback-published cache. The profile sets 2 GiB container memory, no additional swap, 32 connection slots, 8 work permits, 128 MiB hot cache, 64 MiB redb cache and 20 GiB logical data quota. These are initial limits, not measured proof of graceful behavior.

Verify docker inspect HostConfig.Memory and MemorySwap; measure cgroup memory.current/memory.peak/memory.events and Docker stats. A cgroup cap may trigger OOM kill; success requires no OOM and controlled BUSY/error behavior. Use disposable volumes for tests.

The named volume does NOT enforce a physical disk quota. For hard disk limits use a dedicated quota-controlled filesystem or volume, with correct ownership (UID 10001) and recovery headroom. Validate disk-full behavior using an isolated test filesystem; do not fill the host root volume. Soft high-water is separate. Run offline check after failure and verify previously acknowledged records. No hard physical limit or ENOSPC result is claimed by this profile.

Docker Desktop runs Linux in a VM; host resource numbers differ. Do not publish unencrypted RESP directly to public networks.

## Optional pressure admission

Use RUSTCACHE_MEMORY_SAMPLE_FILE, MEMORY_HIGH_MB and MEMORY_LOW_MB (RUSTCACHE_ prefix) only with a verified cgroup memory.current source. Sample interval 250 ms; initial read failure prevents startup, subsequent failures block most requests. Hysteresis avoids repeated transitions near the high threshold. PING/INFO/DEL and connection control remain available; DEL still needs disk transaction headroom. Reclaimable page cache is included, so a sustained high reading may require operator action. The 2 GiB compose profile does not enable this guard by default. Smoke uses a synthetic sample file; real cgroup stress remains a separate gate.
