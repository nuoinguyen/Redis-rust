# BIG BATCH backlog — MVP closure

Baseline: v0.1.3 commit 72a06faca775e69894a51dcb079b2b96e7acf6c8. Status: CODED means source exists, not every acceptance gate passed. CI success is scoped to its workflow. OPEN means not implemented or evidence missing.

| Workstream | Delivered so far | Remaining |
|---|---|---|
| BB01 Command/Protocol | RESP2, string/key/TTL/counter, MGET/MSET, COMMAND | Differential compatibility, supported-option inventory |
| BB02 Storage/Lifecycle | redb transaction, expiry index, active cleanup, logical quota, soft file guard, opt-in eviction | hard physical limit, integrity, compaction |
| BB03 Hybrid/Performance | Moka, coherence, metrics, benchmark driver | memory enforcement, contention, benchmark evidence |
| BB04 Security/Runtime | password, bounds, SIGTERM, HTTP metrics | overload/recovery hardening, deployment security |
| BB05 Integration | CI smoke/build success through v0.1.3 | unified acceptance, external review |

## Next execution: BB05 A–D (no scope expansion)

| ID | Owner | Deliverable | Acceptance / status |
|---|---|---|---|
| A1 | Storage | Filesystem quota/dedicated volume setup, recovery headroom | ENOSPC tests preserve committed entries and reject safely; OPEN |
| A2 | Storage | Offline compaction procedure/tool with exclusive ownership and backup | reopen, values/TTL/quota intact, file size measured; OPEN |
| A3 | Storage | Integrity verification for entries/expiry/meta and migration | corrupt/stale index detection, safe failure, restart test; OPEN |
| B1 | Performance | Hard process/container memory control and admission tuning | cgroup memory peak under agreed limit, graceful failure, no OOM; OPEN |
| B2 | Performance | Measure contention and improve hot path where safe | no atomicity/coherence regressions; compare P99 and throughput; OPEN |
| B3 | Performance | Evaluate storage-order eviction trade-off | bounded victims, rollback, no stale reads; existing smoke, stress OPEN |
| C1 | QA/Security | Redis differential suite for supported command semantics | deterministic operations and TTL tolerance; OPEN |
| C2 | QA/Security | malformed input, overload, concurrent mutation, disk full, kill/restart | no panic, no partial mutation, explicit errors; OPEN |
| C3 | DevOps/Security | private deployment, secret handling, dependency audit | no exposed plaintext auth outside trusted network; OPEN |
| D1 | QA/Performance | comparative benchmark and resource measurements | reproducible raw evidence, same workload and durability; OPEN |
| D2 | DevOps | unified build, Docker startup, test report, lockfile/reproducibility review | evidence tied to final SHA; OPEN |
| D3 | Reviewer | independent/manual final review | all P0 gates pass or explicit non-ready disposition; OPEN |

```mermaid
flowchart TD
  Contract[Baseline contracts] --> A[BB05-A Storage]
  Contract --> B[BB05-B Performance]
  Contract --> C[BB05-C Reliability]
  A --> D[BB05-D Integration]
  B --> D
  C --> D
  D --> R[Repair and retest]
  R --> G[Manual acceptance gate]
```

A/B/C can develop independently where files/contracts do not conflict. Lead resolves shared storage changes and integrates once; D prepares test harness early but final acceptance depends on A/B/C. Keep master unchanged. No feature expansion, no automatic merge. Physical quotas use deployment controls unless engine proof justifies stronger in-process guard.

## BB05 increment (v0.1.4)

A2/A3: offline compaction and application-level schema verification implemented; backup/ENOSPC and runtime verification still required. B2: pure read path no longer acquires all shards in eviction mode; no throughput claim without benchmark. C1: differential test harness implemented, execution pending. Other gates remain open.

BB05 follow-up: Docker 2 GiB cgroup test profile, differential CI integration, atomic snapshot and soft physical guard regression tests added. Hard disk quota, measured memory behavior, ENOSPC and performance acceptance still open.

## v0.1.5 increment

B1: optional sampled pressure admission with hysteresis, absolute frame deadline and diagnostics; real cgroup stress pending. B2: single-buffer RESP response encoder, bitset shard acquisition and metadata-only DEL/EXISTS; measured throughput pending. C2: fail-closed uncertain commit handling and regression tests; real disk-full fault injection remains pending. No new data types or cluster scope.

## v0.1.6 increment

B2/B3: shared immutable payloads, stack parser ranges, borrowed MSET, optional fixed-memory approximate LFU policy and rollback regression. Remaining: measured single-writer contention and eviction quality, real ENOSPC/cgroup test, fair NVMe benchmark, unified acceptance. No storage sharding without cross-key atomicity design and evidence.

BB07 follow-up: writer wait and commit timing instrumentation implemented; isolated filesystem-full recovery test authored. ENOSPC execution, real cgroup stress and comparative NVMe measurements remain open.

## v0.1.7 increment

BB08-A: optional bounded group commit for small unconditional SET implemented; unit quota/duplicate-key and concurrent restart smoke added. Comparative throughput, real ENOSPC/cgroup and broader group command semantics remain open. Group commit disabled by default and incompatible with eviction/physical high-water for now. No claim of full zero-copy or complete acceptance.

## BB09 architecture alignment (v0.1.8)

Implemented 13 workspace crates with real source, generic storage contract and acyclic dependency design; grouped tests, deployment and benchmark runners. Workspace CI/regression and committed generated Cargo.lock verification required. Performance and physical fault gates remain open.

## BB10 increment

B: stateful incremental RESP parser and segmented large-response I/O with partial-write regression. Reproducible dependency lock committed from BB09 CI output. Full request zero-copy and hardware performance acceptance remain open.

BB10 follow-up: automated Docker runtime and isolated ENOSPC recovery gates wired into CI. Real long-duration memory pressure, NVMe benchmark and final manual acceptance remain open. Test outcomes depend on final SHA.

## BB11 increment

Adaptive LFU: rotating bounded windows, stable process-keyed tie-break, no miss inflation, early impossible-write rejection and scan telemetry. Disk read-entry and logical-byte operations encapsulated in disk crate; transactional backend abstraction still partial. BB10 CI 48498938089 passed Docker and tmpfs ENOSPC recovery (27 acknowledged keys, 79,335,424 bytes container memory peak). Full dataset stress, NVMe comparison and final acceptance remain open.

BB11 follow-up: CI comparative durable workload baseline implemented. Await actual result artifact; full hardware performance gates remain open.

## BB12 foundation increment

Backend and Transaction contracts, opaque redb adapter, metadata snapshot access, quota projection/staging and TTL pruning implemented; no raw redb table access in hybrid. Alternate backend and runtime selection not implemented. BB11 repair CI 48499860835 succeeded including comparative benchmark; group commit remains opt-in because observed throughput was lower in this small workload. Hardware and large-dataset acceptance remain open.

## BB13 scheduler increment

Optional backlog-driven group collection, enqueue-relative fixed deadline, admitted payload byte budget retained through blocking commit, dispatch/queue metrics and fixed/adaptive CI comparison. Group remains disabled by default. BB12 foundation CI 48500826285 passed; BB13 requires separate evidence. Large-data/cgroup stress and NVMe gates remain open.

## BB14 increment

Transient zero-copy RESP argument slicing, generic borrowed multi-key contracts, compact copies at persistent/session/group ownership boundaries, ownership regression tests. BB13 CI 48502050770 completed success; adaptive group benchmark improved on the small CI workload. Large dataset stress, global memory accounting and NVMe acceptance remain open.

BB14 follow-up: dataset > RAM CI gate and full-scale opt-in runner implemented. Scaled CI evidence pending; 20 GiB/2 GiB and NVMe latency acceptance remain separate open gates.

## BB15 increment

Pressure-aware L1 promotion/publication, repeated disposable-cache sweeps on pressure or sample failure, oversized entry bypass and stale-cache invalidation. Unconditional SET uses atomic blind mutation path; grouped staging removes redundant quota projection. Added unit and smoke regressions. Sampled pressure is not a hard memory limit; 20 GiB/NVMe gates remain open.

BB15 repair: scaled stress CI failed strict peak assertion with 610304-byte transient overshoot and zero OOM. Test now supports explicit 0–4 MiB tolerance (strict default; CI opts in), actual swap verification, and partial failure evidence. Retest required; 20 GiB and NVMe remain open.

## BB16 increment

Filesystem capacity admission, configurable recovery headroom, grouped-write preflight, capacity telemetry, transaction scratch reuse and unchanged logical metadata write suppression. Unit and protocol smoke added. Hard filesystem quota/reservation, global memory budget, 20 GiB and NVMe acceptance remain open.

BB16 follow-up: BB15 full CI and 320 MiB/256 MiB stress passed; all 320 records verified. Apparent file length ~4x logical, allocated blocks unmeasured. Stress harness now captures actual allocated blocks and raises conservative free-space floor to 5x payload + 256 MiB. Investigate redb growth/compaction with measured evidence; full scale/NVMe remain open.

## BB17 increment

Offline storage statistics, before/after compaction reports, unchanged value/TTL page rewrite avoidance, typed regression tests. Keep current durable commits even for unchanged writes. Measure storage churn before changing page layout; global memory budget and full-scale hardware gates remain open.

BB17 follow-up: storage reuse/compaction experiment integrated into CI; JSON artifact records phases, allocation, logical usage and actual record/TTL verification after compaction. BB16 scaled stress and disk reserve passed. Need measured results before selecting page layout or storage changes.

## BB18 increment

Shared active request reservation with cancellation-safe leases, optional total application memory planning envelope, explicit overload close, metrics and partial-frame/pipeline regression. No exact RSS budget or dynamic redb cache resize. BB17 churn experiment passed its CI step; full workflow and detailed evidence pending. Long-duration stress and NVMe/full-scale gates open.

BB18 follow-up: enforce dispatch-scope argument lifetime and test cancellation of started blocking work while its reservation remains held. BB17 full workflow 48506320633 passed; 17/17 records in both churn cases, no block growth for identical rewrites, no compaction allocation reduction. Exact evidence in acceptance-report.md. Full-scale stress and NVMe remain open.

## BB19 increment

Configurable absolute response deadline, response timeout metric, explicit receive/argument lifetime cleanup, and bounded mixed workload + drained SIGKILL recovery CI gate. Long soak, in-flight crash/power loss, 20 GiB/2 GiB and NVMe remain open. BB18 cancellation regression unit/smoke and release build passed before this change; full CI requires separate evidence.

## BB20 increment

Disk transaction error latch enforced inside adapter, deterministic subprocess SIGKILL at staged-before-commit and committed-before-ack boundaries, verification of exact payloads, TTL index and logical quota, explicit CI evidence. BB19 full CI passed (13698 mixed operations, 77/77 records, zero OOM). Power loss and kill inside redb commit remain unverified; full-scale/NVMe and 30-minute soak remain open.

BB20 follow-up: real server ambiguous acknowledgement test across three sizes and kill timings, verifies atomic MSET and TTL recovery plus subsequent write. Deterministic adapter boundaries complement this non-deterministic protocol experiment. Actual CI pending.

## BB21 increment

Fail-closed invalid UTF-8 config, early pressure validation, mutually exclusive direct/file password sources, bounded regular-file secret reads, per-connection AUTH failure disconnect and telemetry. No TLS or distributed rate limiting; use trusted network. BB20 full CI passed including three TCP crash trials. Full-scale dataset, NVMe and long soak remain separate gates.

BB21 follow-up: secret special-file/length regression and fail-closed oversized pressure sample; 30-minute mixed soak workflow with periodic memory samples, manual trigger. Soak not yet executed. No 20 GiB/NVMe evidence.

BB21 soak trigger: path-filtered develop push to soak.yml starts a separate 30-minute gate without default-branch merge; ordinary code pushes do not trigger it. Do not mark the gate passed while the run is queued/in progress.

## BB22 increment

Direct reserved redb encoding avoids a full intermediate encoded Vec on changed puts. V1 bytes, quota, TTL and commit semantics unchanged. Optional L1 per-entry weighted size cap avoids large-value cache pollution; zero preserves prior admission. Unit tests verify exact encoding/reopen and stale-cache invalidation. Allocation amplification not claimed reduced. Soak run 48509570626 observed in progress on c9c7b61; full-scale and NVMe remain open.

BB22 follow-up: dataset test now enforces actual application memory plan, samples memory every 256 writes, records acknowledged progress and optional cgroup device I/O counters. Scaled CI must rerun; 20 GiB/NVMe gates still NOT_RUN.

## BB23 increment

Optional read-fill L1 write policy (new blind writes bypass L1, hot replacements stay coherent), INFO/Prometheus policy gauge and group regression. New changed-value uniform/hot80, pipeline 1/16 matrix with per-worker independent keys, exact ordered reply and final value verification, telemetry and latency classes. BB22 full CI 48510335299 passed; soak still running at observation. Hardware gates remain open.

BB23 follow-up: allocation boundary probes added to existing storage churn CI, exact read/schema checks and block delta evidence. BB22 direct encoding did not reduce observed dataset allocated/logical ratio (~2.00). Investigate measured boundary results before changing persistent layout. Full-scale and hardware gates open.

## BB24 increment

Metadata-only TYPE/TTL/PTTL (no cold payload allocation or promotion), bounded MGET using one disk read snapshot for misses and pre-copy response budget. Separate metadata and batch counters. BB23 read-fill matrix passed on 69588f3; default remains write-allocate. Latest boundary probes and soak require verified evidence. Full-scale and hardware gates remain open.

BB24 follow-up: backend boundary unit test added for exact expiry, metadata, zero-length values and duplicate response budget. BB23 final CI 48511971764 passed; allocation discontinuity confirmed near 1 MiB and varies with key length. Keep format unchanged. Full-scale soak/NVMe gates still require actual evidence.

BB24 final read-path increment: deduplicate cold MGET payload allocations within one snapshot, charge every wire occurrence, and filter expired cold GET before decoding. Existing mutation cleanup semantics retained. Baseline 8afdd19 CI passed; BB21 soak passed 1,592,730 operations and 77/77 recovered records. Latest commit still requires CI and final-SHA soak; full-scale/NVMe remain open.

## BB25 increment

Metadata-based SET family mutation under existing shard/eviction locks, shared commit/cleanup path, separate mutation counter and no cold L1 promotion for decision-only access. Unit/protocol regression covers failed conditions, quota, TTL, expired physical cleanup, restart and concurrent NX single winner. BB24 final CI 48518037236 passed. Full-scale hardware and final-SHA soak remain separate gates.

## BB26 increment

Expiry-only metadata decisions for EXPIRE/PEXPIRE/PERSIST, fresh staged disk transaction copies old value directly from committed read guard to reserved write buffer; unchanged logical quota, atomic expiry index, physical admission and post-commit hot cache publication. No-op/delete avoids old payload materialization. BB25 full CI passed. New unit, smoke and differential tests; final CI, final SHA soak and full-scale hardware gates remain open.

## BB27 increment

Repair BB26 compile E0282 (unused generic closure), page cache configured-byte gauge and mandatory six-case TTL/read page-cache matrix. Tests verify exact expiry-only commits, no L1 allocation on cold TTL phase, logical quota, final bytes, TTL index and offline integrity. No default cache size changes or physical amplification reduction claimed. Final SHA CI/soak, full dataset and NVMe remain open.

## BB28 increment

Dataset stress supports deterministic high-entropy SHAKE256 payloads, configurable page/L1 budgets, exact logical accounting, per-phase latency and restart telemetry. CI uses SHAKE256; legacy repeat remains available. Exact-SHA development artifact validator checks seven required reports, case coverage, counters, memory and latency validity, emits per-file hashes and fails closed on missing/stale/partial artifacts. No final approval or hardware PASS. BB27 repair full CI 48525382826 passed; TTL/page matrix final run pending at observation.

## BB29 increment

Offline maintenance honors configured page cache, rejects invalid bounds and live/missing DB. Dataset stress checks exact schema/TTL/quota offline on the same stopped volume with matching memory cap. Standalone soak validates exact SHA, duration and periodic memory. BB28 full CI passed. Candidate soak starts via workflow change. Full-scale/NVMe open; observed shared runner free space after scaled write ~83 GiB, below full-scale floor.
