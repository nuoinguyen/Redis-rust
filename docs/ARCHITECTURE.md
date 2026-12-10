# Kiến trúc hệ thống RustCache

## 1. Mục tiêu
Redis-compatible cache server bằng Rust, lưu dữ liệu chính trên NVMe, RAM làm tầng tăng tốc có giới hạn. Tận dụng CPU nhiều core và Redis SDK hiện có. MVP là standalone RESP2 cho workload string/key-value, không tuyên bố tương thích Redis toàn bộ hay nhanh hơn Redis.

## 2. AS-IS — v0.1.3

```mermaid
flowchart TD
  C[Redis SDK / redis-cli] --> N[TCP Tokio / Connection slots]
  N --> P[RESP2 decoder / encoder]
  P --> A[AUTH / CLIENT / QUIT]
  P --> W[Bounded spawn_blocking workers]
  W --> R[Command dispatcher]
  R --> L[64 ordered shard locks]
  L --> S[Store / atomic mutation]
  S --> M[Moka weighted L1 optional]
  S --> D[redb authoritative storage]
  D --> E[Entries table]
  D --> T[Disk expiry index]
  D --> Q[Logical quota metadata]
  B[Periodic TTL cleanup] --> L
  O[Loopback HTTP metrics] --> S
  S --> H[Physical file high-water guard]
```

| Layer | AS-IS |
|---|---|
| Gateway | TCP, RESP2 arrays of bulk strings, pipelining sequential per connection, password AUTH |
| Runtime | Tokio, connection semaphore, work semaphore, blocking storage calls outside async worker |
| Concurrency | 64 striped locks, sorted lock acquisition; opt-in eviction acquires all shards for single-key/MSET |
| Storage | redb single database; transactions; single write transaction at a time |
| Hot cache | Moka, weighted capacity; disk mode disables L1 |
| Lifecycle | Lazy expiration plus periodic bounded TTL index scan; opt-in storage-order eviction |
| Resources | Logical quota, soft file high-water, frame/argument limits, connection admission budget |
| Observability | INFO and optional loopback Prometheus /metrics |
| Recovery | Transaction commits, restart tests; advanced recovery/compaction pending |

## 3. Luồng đọc/ghi

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Command
  participant S as Store
  participant M as Moka
  participant D as redb
  C->>R: GET key
  R->>S: apply under shard lock
  S->>M: lookup
  alt cache miss or disk mode
    S->>D: read transaction
    D-->>S: entry / absent
    S->>M: optional promotion if live
  end
  S->>S: check TTL
  S-->>R: value or nil (expired cleanup where applicable)
  R-->>C: RESP2 reply
```

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Store
  participant D as redb
  participant M as Moka
  C->>S: SET / MSET / INCR
  S->>S: ordered locks; validate preconditions
  S->>D: begin write; file guard; quota and eviction plan
  S->>D: update entries, expiry index, quota atomically
  alt commit success
    D-->>S: committed
    S->>M: publish or invalidate under locks
    S-->>C: success
  else error
    D-->>S: rollback
    S-->>C: error
  end
```

TTL uses absolute UNIX milliseconds, and expired keys are logically absent. Cleaner rechecks candidates under lock before deleting. MGET/MSET use ordered multi-key locking; MSET commits all-or-nothing. Eviction victims and incoming writes share a transaction. Disk is authoritative; RAM eviction alone must never remove the persistent entry.

## 4. Deployment and resource model

```mermaid
flowchart LR
  App[Application] --> Private[Private network / optional TLS proxy]
  Private --> R[Standalone RustCache container]
  R --> V[Dedicated filesystem / NVMe volume]
  P[Local Prometheus] --> R
  R --> L[Logs]
```

Modes: disk (no L1), hybrid (optional L1, default). Memory-only mode is future work. Configure RUSTCACHE_ADDR, DB, MODE, PAGE_CACHE_MB, HOT_CACHE_MB, MAX_CONNECTIONS, MAX_WORK, CONNECTION_BUDGET_MB, LOGICAL_QUOTA_MB, CLEANUP_MS, CLEANUP_BATCH, DISK_EVICTION, PHYSICAL_HIGH_WATER_MB, METRICS_ADDR, PASSWORD with RUSTCACHE_ prefix. See README for defaults. Non-loopback requires password; no native TLS or ACL, keep isolated. Metrics bind loopback only; use a local scraper. Secrets via environment/secret store, never commit.

Logical quota counts encoded data and keys, not file bytes. Soft physical guard checks current file length before writes and can overshoot; deletes can allocate pages. Hard disk cap requires filesystem quota or dedicated volume plus recovery headroom. Weighted cache and connection reservations are not hard process RAM caps; measure RSS and cgroup memory, account for page cache, allocations and buffers. Use cgroup/container limits and test graceful overload.

## 5. TO-BE — target architecture

```mermaid
flowchart TD
  G[RESP gateway] --> R[Router / scheduler]
  R --> S1[Shard workers / bounded queues]
  S1 --> I[Storage interface]
  I --> H[Bounded hot cache]
  I --> D[NVMe backend]
  I --> T[TTL / eviction / atomicity]
  I --> Q[Memory and disk admission]
  D --> C[Offline compaction and integrity tooling]
  O[Metrics / security / recovery] -.-> I
```

Within MVP: hard resource boundaries via deployment, compaction/integrity procedure, safe overload, comparative tests, measured tuning. Reduce global locking only with proof of atomicity and cache coherence. Do not change engine or split crates just to meet a diagram. After MVP: Redis data structures, RESP3, transactions, pub/sub, replication, cluster and HA.

## 6. Architecture decisions

| ADR | Decision | Trade-off |
|---|---|---|
| ADR-01 | Rust + Tokio | Memory safety and async I/O; correctness still needs tests |
| ADR-02 | redb, disk authoritative | Rust-native transactions, single writer limits throughput |
| ADR-03 | Moka optional weighted L1 | Hot reads; capacity not hard RSS |
| ADR-04 | RESP2 subset first | Reuse Redis clients; unsupported commands error |
| ADR-05 | Sorted shard locking | Atomic multi-key and coherence; contention possible |
| ADR-06 | noeviction default | Protect data; explicit opt-in storage-order eviction, not LRU/LFU |
| ADR-07 | Standalone first | HA/cluster deliberately deferred |
| ADR-08 | Development branch, evidence gates | No automatic master merge |

Dependencies: Tokio, Bytes, redb 2.6.2, Moka 0.12, anyhow, subtle. Audit dependencies/licenses before release; do not copy Redis source without license review.
