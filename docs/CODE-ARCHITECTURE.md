# Kiến trúc source code và contracts

## AS-IS (v0.1.3)

Single crate in Cargo workspace (edition 2021, minimum declared Rust 1.85). This is intentional for the 24h MVP; do not refactor to multiple crates while P0 is open.

```text
Redis-rust/
  Cargo.toml
  src/
    main.rs       # configuration, TCP, AUTH, CLIENT, admission, shutdown, cleaner
    protocol.rs   # RESP2 framing and Reply encoding
    command.rs    # validation, command discovery and dispatch
    storage.rs    # Entry, Store, Change, redb, Moka, TTL, quota, eviction
    metrics.rs    # bounded loopback HTTP endpoint
  tests/
    smoke.py      # disk/hybrid, concurrency, TTL, rollback, recovery, metrics
    benchmark.py  # opt-in isolated workload generator
  Dockerfile
  .github/workflows/ci.yml
  docs/
```

```mermaid
flowchart LR
  main --> protocol
  main --> command
  main --> storage
  main --> metrics
  command --> protocol
  command --> storage
  metrics --> storage
  storage --> redb
  storage --> Moka
```

## Contracts (implemented APIs, summarized)
- protocol::decode(&mut BytesMut) -> Result<Option<Vec<Vec<u8>>>, &'static str>: consume one full frame, None for partial data, error for malformed/oversize. Reply::{Simple, Error, Integer, Bulk, Array}; binary-safe bulk values.
- command::execute(&Store, &[Vec<u8>]) -> Reply: dispatch validated operations. AUTH/CLIENT/QUIT handled in main. COMMAND returns legacy metadata, not full Redis modern key specs.
- storage::Store::open(path, page_cache, hot_cache, quota, physical_high_water, eviction) -> Result<Store>.
- Store::apply(key, closure) -> Result<T>: closure receives live Entry or None and current milliseconds; returns Change::Keep/Put/Delete. Lock and commit before publication.
- Store::mget(keys), mset(pairs), count_keys(keys, delete): sorted shard locks, atomic mutation. MGET bounds aggregate payload.
- Store::cleanup_expired(limit): scan disk expiry index with bounded candidates, recheck under locks.
- Store::info(), prometheus(): storage/cache metrics; metrics endpoint is loopback, bounded request size and timeout.

## Data model
| Table | Key | Value |
|---|---|---|
| entries_v1 | binary key | 8-byte big-endian expiry ms (0 = no TTL), followed by raw bytes |
| expiry_v1 | 8-byte expiry ms + key | u8 marker |
| meta_v1 | logical_bytes | u64 aggregate encoded key/value bytes |

Index and quota must change in the same redb write transaction as entries. Migration initializes missing quota metadata and expiry index without loading all data in RAM. Corrupt entry/index must cause error rather than silently invent data. Full integrity checking and migration tests are pending.

## Invariants and review rules
1. Never publish L1 before successful disk commit; hold locks through cache invalidation/publication.
2. Consistent sorted shard locking; no reverse lock order. If victims may span shards, protect all affected shards until commit and invalidation.
3. TTL checks apply to cache hit and disk read; background cleaner rechecks expiry after obtaining locks.
4. Atomic MSET/INCR/SET NX; overflow/invalid TTL/quota failure must not partially mutate.
5. No blocking DB calls in network async worker; admission and input/output limits remain bounded.
6. Unsupported commands return errors. No fake success. Password and payload not logged.
7. Limits (current): 8 MiB frame, 128 arguments, 64-byte command name, 4 KiB key, 4 MiB value, 8 MiB MGET value payload, 30s I/O timeout. These are intentional deviations from Redis.
8. Do not claim memory or physical disk guarantees from soft limits. Verify OS-level limits with stress/recovery tests.

## TO-BE modules (after MVP acceptance, or only if blocking)
Proposed workspace separation:
```text
crates/
  rustcache-protocol/
  rustcache-network/
  rustcache-command/
  rustcache-core/       # scheduler and shared contracts
  rustcache-storage/    # storage trait, entry, atomic operations
  rustcache-disk/       # redb adapter, integrity/compaction
  rustcache-memory/     # hot cache adapter
  rustcache-hybrid/     # coordination
  rustcache-expiration/
  rustcache-config/
  rustcache-security/
  rustcache-metrics/
  rustcache-server/     # composition root
```

Storage abstraction must expose atomic multi-key writes, conditional mutations, expiration and transaction failure semantics; avoid a get/set-only trait that breaks atomicity. Proposed signatures are not yet implemented. Keep storage adapter swappable without moving disk reads onto Tokio threads. Never split crates solely to increase module count.

## Build and review
Use cargo fmt --check, cargo clippy, cargo test --workspace, cargo build --release, python3 tests/smoke.py; CI currently runs tests, debug/release builds and smoke tests, not every proposed gate. Add missing checks as a separate code batch. Keep changes in develop; record commit SHA and actual results.

## v0.1.4 contract delta

Store::inspect is a pure read under one shard, returning only live entries. GET/TYPE/TTL/PTTL no longer physically delete expired keys. Cleaner reads expiry headers directly under shard locks, removes stale index rows and commits valid expiry deletions before L1 invalidation. Offline maintenance uses redb exclusive open, two-way expiry consistency and quota verification, with optional compact; no online API.

## v0.1.5 contract delta

pressure.rs samples an operator-configured memory.current-like file, keeps atomic hysteresis state and exports counters through INFO/Prometheus. Store refuses storage reads/mutations after an uncertain commit error. DEL/EXISTS use disk metadata snapshot without value copies or L1 promotion. Ordered shard acquisition uses a 64-bit mask. RESP encoding computes wire size and appends into one buffer; incomplete frames have an absolute receive deadline.

## v0.1.6 contract delta

Entry.value is immutable Bytes (on-disk format unchanged). SharedBulk owns a reference-counted payload so GET/MGET release shard locks without a per-reply payload clone; final wire encode copies bytes. MSET takes alternating parsed key/value buffers by reference. frequency.rs implements fixed-size approximate LFU with periodic aging; optional eviction preserves transaction and lock invariants. Candidate scan remains bounded and storage-order biased.

## v0.1.7 contract delta

Optional group.rs scheduler owns a bounded mpsc queue and oneshot response per request. Only unconditional small SET is eligible, noeviction with physical guard disabled. Store::group_set obtains ordered affected shards and writer gate, evaluates quota per request against uncommitted sequential state, commits once, then publishes final L1 values before responding. Unexpected storage errors abort the transaction; ambiguous commit is fail-closed. Other commands preserve existing contracts. Queue window is a collection bound, not end-to-end latency guarantee. Shutdown drains admitted group writes.

## v0.1.8 workspace alignment (supersedes historical single-crate layout)

13 members: server (composition), protocol (RESP), network (connection), command (generic Engine dispatch), core (group scheduler), storage (Entry/Change/Engine contract), disk (redb schema/mutation/maintenance), memory (Moka, frequency, pressure), hybrid (atomic coordination and locking), expiration (clock/index encoding/cleaner scheduling), security (authentication), config (environment/TOML), metrics (counters and callback HTTP). Disk exports transaction handles to hybrid for multi-key, eviction and group semantics; full opaque backend replacement is not claimed. Existing on-disk format and lock order preserved by design. See BIG-BATCH-09.md.

## BB10 protocol/network delta

Decoder is connection-local; buffer is append-only until one full frame is consumed, and offsets reset on successful decode. Large reply segments retain immutable Bytes payloads until bounded vectored writes complete. Short writes advance segment and byte offsets; timeout covers the full reply. Small responses use compact encoding. Command contract remains Vec-based. Cargo.lock pinned via actual CI output, builds use --locked.

## BB11 eviction delta

Disk exposes a bounded cyclic window visitor over a single write snapshot, plus read_entry and logical_bytes helpers. Hybrid owns process-local cursor, candidate ranking and atomic eviction plan. The cursor mutex is acquired only inside the ordered writer gate; no reverse dependency. The scan cap and heap cap remain 4096/256. No per-key frequency table or on-disk schema change. Read misses do not inflate frequency. Full transaction abstraction is not yet implemented.

## BB12 — foundation transaction boundary

Storage defines Backend, Transaction, EntryMeta, Projection, Stage and Integrity. Disk implements these contracts with opaque Disk and DiskTransaction wrappers. Hybrid uses metadata visitors, logical projections, quota staging, TTL prune and commit without raw redb tables or encoded values. It retains shard/writer locks, cache publication and uncertain-commit latch. Store still selects concrete Disk at construction; an alternate backend is not yet implemented. No schema or durability change. QuotaRejected stages nothing; all other stage failures require transaction abort. TTL cleanup skips commits if revalidation finds no changes.

## BB13 scheduler contract

Core Group supports Fixed(window) or Adaptive (drain currently queued requests without waiting). A request owns a byte semaphore permit from admission through blocking commit. FIFO and pending-overflow order preserved; fixed deadline begins at admission, not dequeue. Batch and queue bounds unchanged; queue/commit errors are distinct. Dispatch timing excludes storage execution, not an end-to-end latency metric. No dependency or disk schema change.

## BB14 ownership contract

Decoder::decode_shared splits and freezes the completed frame, then yields transient immutable Bytes slices. Network uses this path; legacy decode still returns independent Vecs. Command executes on &[Bytes], Engine and Backend multi-key methods accept AsRef<[u8]> slices. Do not retain input frame slices in Moka, session state or group queue; copy at retention boundaries. ECHO/PING can share transient input until write completion. Existing group byte permits charge compact retained buffers, not receive allocations. Atomic locks and disk schema unchanged.

## BB15 cache admission and write path

Hybrid checks pressure and configured weighted capacity before L1 promotion and post-commit publication. A non-admitted replacement invalidates its old cached entry under shard lock. The background pressure sampler invalidates L1 and runs cache maintenance while blocked, including sample errors; sweeps may race inserts but cannot publish stale data and repeat while blocked. Existing disk data is never removed by L1 pressure sweeps. Ordinary unconditional SET uses the atomic multi-key staging path for one pair, avoiding old payload decode. Group stage returns typed quota rejection without a duplicate projection. Disk format and durability unchanged.

## BB16 disk capacity boundary

Disk crate owns Unix statvfs wrapper with checked block arithmetic and available (unprivileged) blocks. Hybrid samples before beginning value-write transactions under writer gate; reserve + incoming encoded bytes is a conservative admission estimate, not predicted file growth. Group batches reject as a whole before staging on capacity failure. Delete/TTL paths bypass guard, not storage errors. INFO and Prometheus report capacity sample validity and counters. No new disk schema. Disk mutation reuses a scratch encoding buffer and avoids rewriting logical quota metadata if unchanged; no change to TTL index semantics or commit durability.

## BB17 storage maintenance boundary

Disk mutation compares existing encoded payload and expiry with the requested entry; identical puts and absent deletes skip data/index changes, changed value with unchanged expiry skips index rewrite. Quota projection remains unchanged, transaction staging and acknowledgement semantics are preserved. Offline --storage-stats obtains redb statistics in an aborted diagnostic write transaction; --compact reports before/after page stats and allocated file bytes. Never run heavy diagnostics on the online INFO path. No format migration, page-size change or automatic compaction.

## BB18 shared request memory reservation

Config computes optional total planning envelope and active slot count. Network owns a shared semaphore, one Arc lease per nonempty receive/response lifecycle. Blocking execution clones the lease so cancellation cannot release before command completion. Group commit retains its independent compact-payload byte permits. At empty receive boundary drop wire segments and backing allocation before release. Pipelined unread data retains the slot, incomplete frame timeout releases it. BUSY then close on first-byte admission failure prevents partial-frame replay. Metrics are reservation counts, not measured memory. No storage or dependency change.

## BB19 slow consumer boundary

Network uses a configurable whole-response deadline, closes a partially written stream on expiry and records response_timeouts. Read/idle timeout remains independent. Request receive allocation is declared after its lease to ensure reverse drop ordering; blocking command drops transient args before its lease. Group queue ownership unchanged. A response timeout does not roll back a committed mutation. No storage format or dependency changes.

## BB20 transaction failure boundary

DiskTransaction marks itself failed before each operation and clears the latch only on successful return. Stage::QuotaRejected is a non-mutating success outcome; any other operation error or unwinding panic leaves the latch set. Commit refuses poisoned transactions; dropping aborts staged state. No change to redb durability or disk format. Test-only subprocess fixtures stop at fully staged/uncommitted and fully committed/pre-ack boundaries; production server has no crash trigger. Exact values, quota and expiry index checked after actual SIGKILL.

## BB21 authentication and config hardening

Loader distinguishes missing from malformed environment values and rejects invalid UTF-8 without echoing contents. Password comes from one environment variable or one regular secret file (bounded read, optional final LF/CRLF); never TOML. Invalid pressure thresholds reject before storage open. Network counts consecutive failed AUTH on each configured-password connection, resets on success, sends error and closes at configurable limit (default 5; 0 disables). INFO/Prometheus expose aggregate counters only. No IP-wide throttling, TLS, ACL or brute-force resistance across reconnects claimed.

## BB22 storage encoding and cache admission

Disk writes header and payload directly to redb insert_reserve's mutable value guard, initializing all bytes and dropping guard before further mutations. Existing v1 encoding, transaction failure latch and durability unchanged. No extra encoded value Vec in write path; redb internally still allocates pages. Hybrid optionally caps individual L1 entry weight (key + value + 128 bytes); replacements bypassing admission invalidate stale L1 under the same shard lock. Disk authoritative. Default cap equals L1 capacity; no live resize or measured RSS claim.

## BB23 L1 write admission policy

RUSTCACHE_L1_WRITE_POLICY defaults to write-allocate. read-fill suppresses allocation on new blind writes, but updates already-resident keys after durable commit under shard locks. Reads may promote, and read-dependent commands can promote while inspecting prior values. Pressure/size/expiry restrictions still take precedence; rejected replacement invalidates prior cache state. No schema/durability changes. l1_write_allocate is a policy gauge, l1_admission_skips includes skipped writes.

## BB24 read path

Engine::inspect_meta and Backend::read_meta expose metadata without copying cold payload. TYPE/TTL/PTTL use the key shard and a single timestamp; metadata access uses separate counters and records live LFU access, not cold L1 promotion. MGET locks all affected shards, resolves L1 entries, and fetches misses in one redb read snapshot. A cumulative 8 MiB payload budget is charged per wire occurrence before decoding disk values; duplicate keys retain order and count toward budget. No response semantics or schema change. Read snapshot releases before publishing L1; no borrowed redb memory escapes.

BB24 final: Disk::read_live filters expiry before decoding cold GET; Store::apply still reads physical expired rows to maintain cleanup. Disk::read_live_many memoizes borrowed key indices within the read snapshot and shares immutable Bytes for duplicate cold keys, including memoized absence; every response occurrence still consumes budget. No persistent format change or cross-request cache added.

## BB25 metadata mutation

Engine::apply_meta observes raw metadata under the same mutation lock scope as commit/publication. SET with options, SETNX, SETEX and PSETEX use this path, not a separate read-then-write sequence. Raw metadata retains expired-row presence, while the callback sees only live entries; finish_change shared with payload mutations preserves rollback, expired cleanup, quota and cache coherence. Read-fill does not promote cold values during condition checks. Existing unconditional SET path and payload-dependent INCR/DECR/TTL changes unchanged. metadata_reads includes lookup-only and mutation decisions; metadata_mutations counts metadata mutation attempts.

## BB26 expiry-only mutation

Engine Change::SetExpiry is applied under mutation locks; Disk::begin_expiry obtains a fresh exclusive write transaction before opening a committed read snapshot. The old guard pins the base value while reserved destination is filled with new 8-byte expiry and unchanged payload. No prior staged changes allowed by construction. Expected metadata is checked, index changes are atomic, logical length unchanged, and all read handles drop before commit. Physical guard/reserve remain conservative. Hot cache entry shares immutable payload after commit; cold values never promoted merely to change expiry. Not an in-place disk header update; redb copy-on-write still rewrites pages.

BB27 observability: Store records configured redb cache bytes at open and reports page_cache_configured_bytes via INFO/Prometheus. This is the configuration passed to redb, not live residency or a hard allocator cap. TTL/page matrix checks it against the requested configuration.
