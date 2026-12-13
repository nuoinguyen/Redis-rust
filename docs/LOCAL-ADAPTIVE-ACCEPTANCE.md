# Local adaptive acceptance — stage 1

Development only. No release authorization. This stage implements advisory preflight and strict raw content validation, not automatic workload execution. Existing full-scale and NVMe gates are unchanged.

Run on the actual local machine from develop:

```sh
python3 -E -B tests/acceptance/test_runtime_local_acceptance.py
python3 -E -B tests/acceptance/runtime_local_acceptance.py preflight --host-path /path/to/actual/backing/filesystem --output /new/preflight.json
```

Without an actual Docker volume free-space observation every profile remains BLOCKED. After measuring disposable Docker volume free space independently, supply `--observed-volume-free-bytes N`. This is an operator observation, not automated proof; Unix socket does not prove daemon locality. Verify Docker context, host backing filesystem including Docker Desktop disk image, and image architecture independently. Minimum 20 GiB reserve, 4 Docker CPUs and 4 GiB VM memory. Plans are advisory, never launch containers. Recheck resource capacity and exclusive workload ownership immediately before execution. Do not prune existing resources.

Use the frozen workload and verified physical archive per V2-PHYSICAL-HARDWARE-ACCEPTANCE.md / Codex handover. For a new local raw result:

```sh
python3 -E -B tests/acceptance/runtime_local_acceptance.py validate --level L0 --raw /path/to/dataset.raw.json --output /new/validation.json
```

Zero tolerance default; explicitly supply only approved tolerance. RAW_CONTENT_VALIDATED is not local acceptance: cleanup, live provenance, actual hardware and image loading must be separately verified. Synthetic tests exercise L0-L4 profile contracts, storage boundaries and malformed reports. No workload is executed in those tests. Future work: actual volume probe, bounded scheduler, per-case inventory and end-to-end local acceptance. RC-R01 workflow is redirected to develop for relevant changes; RC-R04 remains open pending local execution and orchestration.

## Stage 2 — execute explicitly requested profiles

On your own machine only, ensure Docker context is local and isolated (no running or stopped containers), actual backing filesystem is identified, and GitHub read access is available. Do not stop or delete other applications. For Docker Desktop, identify the host filesystem containing the VM disk image, not simply the repository directory. This runner does not establish hardware attestation or reserve physical disk blocks.

```sh
git worktree add --detach ../rustcache-frozen 35d710d4a53c34646289c64409b2dcb59369ce89
python3 -E -B tests/acceptance/runtime_local_execution.py \
  --candidate ../rustcache-frozen --host-path /actual/docker/backing/filesystem \
  --output ../local-baseline-new --confirm-isolated-docker --max-level L0
```

Default is L0 only. After a successful baseline and checking actual space, use a new output with `--max-level L2` (or L3/L4 if eligible). A requested higher level never runs before the lower levels pass. Live pinned artifact verification is mandatory; optionally supply `--retained-evidence /independent/bundle`. The verified image is intentionally retained; no preexisting image/tag is overwritten or deleted. An architecture mismatch blocks execution unless explicitly permitted with `--allow-emulation`; results are not native performance evidence. Strict zero peak tolerance is default.

Before each case, a bounded, network-disabled probe initializes a fresh anonymous volume using the frozen image and reads native disk telemetry from that volume. The probe deletes only known created container IDs and checks the inventory. The frozen workload rechecks its actual volume before writing. Host reserve is a conservative observation, not an OS reservation. Use no concurrent Docker activity; a Unix socket alone cannot prove daemon locality. Docker client timeouts, hard kill, host crash or a changed daemon can leave resources; fail closed, inspect manually, never prune unknown resources. The runner records raw log/hash, records/s, P99, memory peak and allocation, plus resource inventory. A profile PASS is only local workload/validation/cleanup for that profile; `PASS_REQUESTED_PROFILES` is not a full local acceptance or release approval. Resource skips stop progression with nonzero exit and a partial report. Regression tests are synthetic and do not run Docker.

## Stage 3 — independently reconstruct local metrics

```sh
python3 -E -B tests/acceptance/runtime_local_analysis.py \
  --result ../local-baseline-new --output ../local-analysis.json
```

Analysis is read-only with respect to evidence. It revalidates each completed raw report, checks its hash against the wrapper, reconstructs the wrapper metrics and checks both per-case and final Docker inventories. Only a valid completed prefix followed by a resource skip can contribute partial-run trends; failed or unfinished wrappers are not eligible. It records P50/P95/P99/max, write/read records per second (each record carries one MiB), cgroup peak/cap, dataset/cap and allocated/apparent/logical ratios. The 90% memory observation is diagnostic, not a new acceptance threshold. Fixed-cap and changed-configuration trends are distinguished. It does not claim physical disk write amplification or a causal bottleneck.

For a separate same-image repeat add `--reference ../previous-run`. Identical wrapper/raw digests, changed recorded environment or disjoint profiles are rejected. Matching metadata is not proof of identical hardware; repeat comparison is not a comparison of different code candidates. No production authorization or new performance policy. Historical live provenance is checked as recorded, not independently contacted by this read-only analyzer. Redis-vs-RustCache and genuine candidate A/B performance measurement are separate remaining work; do not label same-image repeat as either.

## Stage 4 — native local Redis comparison (Linux only)

The Batch 03 contract CI exposed a shared-object test-fixture issue: mutating a case inventory also mutated the before/after inventory. Use independent copies to exercise actual cleanup mismatch detection. No production validator weakened.

Reuse the frozen native matrix workload and V2 row validator, but not the official NVMe host gate. Requires an isolated Linux host or Linux VM with /proc, existing Redis and Rust tooling/cached Cargo dependencies, at least 4 available CPUs, 4 GiB available memory and 20 GiB reserve plus build/data space. No dependency installation or paid infrastructure is initiated; Cargo builds offline. Use a new empty data directory outside checkout/output.

```sh
mkdir -m 700 ../local-native-data
python3 -E -B tests/acceptance/runtime_local_comparison.py \
  --candidate ../rustcache-frozen --data-root ../local-native-data \
  --output ../local-native-comparison-new --confirm-isolated-local
```

12 cases per repeat: Redis AOF always, V2 disk, V2 hybrid; hot80 and uniform; pipeline 1 and 16; 2 clients, 256 keys, 4 KiB values, 1024 operations. Default 1 repeat, optional 3 with rotating engine order. Validate exact executable SHA before and after restart, deterministic workload/recovery and per-case raw hashes. Record median/min/max throughput, P99, process HWM and allocation ratios against Redis. Native processes are not subject to a common cgroup cap; do not infer equal memory pressure or power-loss equivalence. No direct NVMe claim or exact container image identity. No code-change speedup claim. Build and cases use the existing Linux process-group supervisor. Failed cases preserve remaining files for manual inspection; do not prune unknown files. Real execution remains required; unit tests validate planning and aggregation only.

## Stage 5 — independent native content replay and candidate A/B

Schema 2 reports bind the candidate build SHA separately from the frozen workload SHA. The default build remains the frozen candidate. For a new candidate, explicitly supply both `--build-source /trusted/clean/worktree` and `--build-sha FULL_SHA` to the Stage 4 command; only use source you trust to execute Cargo build scripts. The benchmark workload and child validator still come from the frozen checkout. Keep output and empty data root outside both checkouts. Record Rust compiler, Cargo version, lockfile digest, CPU affinity and executable digest. Build offline; no new services or packages are installed.

For each run, replay all raw rows and verify the exact planned matrix, executable identity, hashes and summary:
```sh
python3 -E -B tests/acceptance/runtime_local_comparison_review.py \
  --result ../local-native-comparison-new --output ../native-content-review.json
```

For a distinct candidate build, use a fresh result directory, same trusted Linux host, workload configuration and repeat count, then add `--baseline ../baseline-native-result --confirm-same-host`. The reviewer rejects changed recorded environment, identical binaries, reused raw evidence and incomplete/tampered matrices. It reports median and observed range changes for RustCache and Redis controls; no automatic regression PASS or approved policy is implied. Identical recorded metadata is not proof of actual host conditions. Do not compare schema 1 reports as schema 2; rerun if needed. Native A/B is not physical-image A/B or NVMe acceptance. Unit fixtures are synthetic, not measured benchmarks.

## Stage 6 — unified local quality evidence

Run read-only consolidation on raw result directories (not on caller-supplied analysis summaries):
```sh
python3 -E -B tests/acceptance/runtime_local_quality.py \
  --dataset ../local-dataset-result --native ../local-native-result \
  --output ../local-quality-report.json
```
Each input is optional and missing input remains NOT_RUN. A completed L2 content replay records the first 10x dataset/memory milestone, not local or production authorization. Dataset evidence belongs to the frozen physical image; native evidence belongs to a native binary, potentially a different source SHA. No inheritance of audit or acceptance across these subjects.

For A/B evaluation supply `--baseline ../native-baseline --confirm-same-host`. Optional policy requires both `--policy /trusted/local-ab-policy.json --policy-sha256 EXTERNALLY_APPROVED_SHA256`. Schema 1 uses scope LOCAL_NATIVE_AB, policy_id, baseline_sha, candidate_sha, workload_sha and targets for all 12 cases (engine, distribution, read_ratio, pipeline). Each row supplies max_throughput_drop_pct, max_p99_increase_pct, max_hwm_increase_pct, max_allocation_increase_pct. Redis controls are evaluated for absolute drift; RustCache for adverse changes. Zero-baseline metrics remain NOT_EVALUABLE. No default thresholds. Policy bytes pinned by SHA do not prove approval identity. PASS_CONTENT never authorizes local acceptance or release; current CI, manual security review, human review, actual host attestation and stability remain separately checked. CONTENT_FAILURE exits 2; REVIEW_REQUIRED is a successful report generation, not acceptance.

### Security workflow restoration (RC-R02)

V2 security automatic push triggers now follow develop runtime source inputs; other nominated exact SHAs require explicit workflow dispatch where available. No paid runner is selected, and this tooling-only commit does not trigger a full security rebuild/soak by path. Confirm standard Actions quota before dispatch. The signature and inventory jobs no longer depend on deleted branch names; collector always requires both for new audits. No security result from the frozen image is transferred to a new build. Previous frozen run artifacts/pins and official release gates remain unchanged. Actual develop security audit and manual 26-finding review remain open.

## Stage 7 — local stability and historical security register

Use isolated Docker and the same clean frozen checkout as Stage 2. The local stability runner reuses the frozen mixed workload unchanged (256 MiB cgroup cap, zero swap, fixed 4 MiB peak tolerance). Default 65 seconds, optional 300 or 1800. It verifies the exact retained image with live GitHub provenance, probes the disposable volume, requires 5 GiB available volume and 20 GiB host reserve plus 5 GiB workload margin. These are conservative preflight observations, not continuous reservations; monitor free space manually while running, especially Docker Desktop. The frozen runner's internal minimum is only 1 GiB; post-run raw validation requires the stronger local initial floor. Stop if space is threatened. No concurrent Docker activity. Timeout or abrupt host/process kill can leave containers; inspect manually without pruning unrelated resources.

```sh
python3 -E -B tests/acceptance/runtime_local_stability.py run \
  --candidate ../rustcache-frozen --host-path /actual/docker/backing/filesystem \
  --output ../local-stability-new --confirm-isolated-docker --seconds 65
python3 -E -B tests/acceptance/runtime_local_stability.py review \
  --result ../local-stability-new --output ../stability-review.json
```

The mixed workload verifies 77 records after a drained SIGKILL, not mid-commit crash or power-loss. Review replays raw bytes, validates elapsed duration, progress, memory, disk, group writes, raw hash and inventories. It computes running/restart peaks and observed disk allocation/free-space snapshots. Add `--stability ../local-stability-new` to Stage 6 consolidation; the external local stability attestation remains NOT_VERIFIED. The scope is not official audited-soak acceptance.

Generate the pending historical advisory register from verified retained physical evidence:
```sh
python3 -E -B tests/acceptance/runtime_local_security_register.py \
  --scan ../local-stability-new/verified/producer/prune-experiment/derived-rescan.json \
  --output ../physical-security-register.json
```
The exact pinned scan digest, image identity, 12 packages and 26 findings are checked. Each package/advisory is emitted as PENDING_REVIEW, not accepted or dismissed. This is not a fresh scan. Review applicability, package versions, fix state and mitigation separately with an authorized reviewer; no automatic closure of RC-R03.

## Stage 8 — single-command local acceptance session

Run from develop after preparing the clean frozen checkout. Output must be a new directory outside both checkouts. Confirm Docker is local and isolated, with no existing running/stopped containers, identify the actual backing host filesystem, and ensure GitHub read access.

```sh
python3 -E -B tests/acceptance/runtime_local_session.py \
  --candidate ../rustcache-frozen \
  --host-path /actual/docker/backing/filesystem \
  --output ../local-session-new --confirm-isolated-docker
```

Default L0 and 65 seconds; after successful baseline, request L2 and 300 seconds with a new output. Optional Linux native comparison requires both `--native-data-root /new/empty/directory --confirm-isolated-local`. It requires existing Redis/Cargo and cached dependencies; no automatic installation. Optional trusted candidate build uses both --build-source and --build-sha. Optional --retained-evidence uses live pinned provenance. Dataset default peak tolerance zero; frozen stability remains fixed at 4 MiB.

The coordinator runs stages sequentially, stops on resource block, failure or operator interrupt, checks requested profile/duration/build coverage, and replays available valid raw evidence. It retains stage logs, session.json, quality.json and the pending security register if the preceding stages succeed. No outer timeout bypasses the child runners' own limits. On abnormal interruption check the Docker/native resources manually; the coordinator is not a daemon or hard-kill recovery mechanism. Exit 0 means REVIEW_REQUIRED report generated for requested stages; exit 2 means BLOCKED_RESOURCE; exit 1 means failed/interrupted. All outputs explicitly deny local and release authorization. Actual local execution is still required. No security approval or CI inheritance. CI contract additionally generates the real pending advisory register from the already downloaded pinned scan, not a fresh audit.

## Stage 9 — bounded runtime smoke and host reserve guard

Dataset and stability subprocesses now poll the actual operator-specified host filesystem every two seconds while the workload runs, including a final observation. A breach, filesystem change, timeout or interruption cancels the child, first by SIGINT to allow its cleanup and only then best-effort kill of its owned process group if needed. The caller checks Docker inventories independently; no automatic deletion of unknown resources. Successful guard observations are recorded as host_space_guard. Polling cannot reserve disk or prove Docker VM headroom at every instant; fast writes, a changed daemon, an escaped child or hard kill remain possible. Keep exclusive Docker use and manually inspect any leftovers.

The existing standard Ubuntu CI verified-evidence job now attempts a single L0 + 65-second session on the actual retained physical image, with explicitly diagnostic 4 MiB tolerance and 300-second dataset timeout. It first checks the Docker backing filesystem and local resource floor; insufficient capacity produces SKIPPED_RESOURCE, not a PASS. The actual stage evidence and smoke.json are uploaded. This is not a user-machine test or official full-scale/soak acceptance. No paid runner or separate security rebuild is requested; normal Actions quota still applies. Local CLI zero dataset peak tolerance remains unchanged.

### Stage 10 — host reserve evidence replay

New dataset and stability wrappers bind the configured host reserve. Independent replay validates the exact guard fields, reserve, minimum observed free bytes, sample count, interval and explicitly unverified hardware status. Older wrappers without observations are labeled NOT_RECORDED; they do not satisfy a fresh session's guard requirement. Recorded observations are content checks only, not disk reservation, authenticated telemetry, actual host attestation or release authorization. The session requires the 20 GiB reserve and validated observations for every completed profile and stability stage. Regression fixtures cover missing, malformed and below-reserve observations.

### Stage 11 — independent session evidence replay

New sessions use schema 2 and bind requested native SHA/repeats, dataset tolerance, quality report digest and pending security register digest. Replay a finalized session without Docker, Redis or any workload execution:

```sh
python3 -E -B tests/acceptance/runtime_local_session_review.py \
  --result ../local-session-new --output ../local-session-review.json
```

The reviewer reconstructs quality from raw stage evidence, verifies exact stage order and states, requested coverage, recorded host guards, native identity and the pinned historical security register. A dataset resource-blocked prefix is replayable but exits 2; a complete content replay exits 0. Failed, interrupted, unfinished and schema 1 sessions are not eligible for this replay; retain them for diagnostics and rerun to generate schema 2. Standard runner smoke now requires independent replay and retains its review JSON when the session is eligible. Evidence must remain unchanged during review; local file hashes are not signatures or proof of execution. No approval, host attestation, fresh security scan or release authorization is granted.

### Stage 12 — native bottleneck observations

Opt in to descriptive diagnostics when replaying an existing native matrix:

```sh
python3 -E -B tests/acceptance/runtime_local_comparison_review.py \
  --result ../local-native-comparison-new --diagnostics --output ../native-diagnostics.json
```

Every case is verified against the raw hash and frozen row validator before diagnostics. Report per-operation CPU ticks and process I/O, RSS change/HWM, payload and allocation ratios, read/write/hot/other P99, L1 hit/miss fractions and configured layout. Compare paired repeats against Redis for the same profile/pipeline, hybrid against V2 disk, and pipeline 16 against pipeline 1. Missing counters and zero denominators are NOT_AVAILABLE, not zero measurements; median/min/max summarize observed repeats only. CPU ticks cannot establish utilization without clock frequency and an exact counter interval. No device latency, fsync latency, actual page-cache residency or media write amplification is measured. The workload changes with pipeline size; no causal bottleneck, speedup, performance threshold or release approval is inferred. Diagnostics are opt-in so existing quality and session evidence schemas remain unchanged.


### Stage 13 — Storage V2 metadata hot-path optimization

The V2 writer reuses the validated HEAD lookup to decide whether a header needs re-encoding; equal-length inline payloads are compared byte-for-byte. Unchanged chunk and TTL checks still execute. TTL transitions use the previous value returned by remove/insert to validate index existence/absence without a redundant lookup. No-op expiry updates validate the index before returning without copying the payload. All errors remain transaction-poisoning, including an orphan destination discovered after an index mutation. Format, quota, durability and transaction boundaries are unchanged. Regression covers inline/chunked writes, stale/missing indexes, rollback of earlier stages, expiry removal and reopen. Run targeted validation with `cargo test -p rustcache-disk --features experimental-v2 metadata_write_fast_path_preserves_payload_quota_and_rollback`, followed by the full disk suite. The changes reduce metadata lookups/copies in source; no latency, RAM or I/O gain is claimed before candidate A/B on comparable hardware.

### Stage 14 — controlled V2 transaction crash recovery

Run `cargo test --locked -p rustcache-disk --features experimental-v2 --test crash_boundary_v2 -- --nocapture` on Unix. Nine controlled subprocess SIGKILL cases cover 60/120/240 KiB chunk layouts and staged, committed-before-ack (test boundary), and poisoned-rejected transactions. The fixture transitions inline/chunked values, renews TTL, prunes expired chunked data, rejects an over-quota stage, and checks precommit reader isolation. After restart it verifies exact payloads, metadata, logical quota, TTL index, ordered snapshot including duplicates, and a durable follow-up write plus second reopen. The standard CI test job includes this suite. These tests introduce no production crash switches, do not interrupt redb inside commit or fsync, and do not prove power-loss durability or physical-device acceptance. Evidence requires successful execution on the exact candidate; source implementation alone is not a pass.

### Stage 15 — signed command boundary compatibility

Compare supported commands with isolated Redis 7-compatible reference behavior. Fix DECRBY minimum signed operand handling and EXPIRE/PEXPIRE overflow validation prior to existence checks; keep valid negative expiry deletion and preserve payload/TTL on command errors. Extend the shared differential suite used by both V1 and V2 disk/hybrid paths with signed boundary, missing-key, binary/duplicate MGET and fragmented mixed pipeline cases. No new command families or protocol versions. Run `cargo test --locked -p rustcache-command` and the existing V1/V2 differential suites against the exact candidate; no success is inferred from source changes.

### Stage 16 — exact-candidate closure checklist

The existing V2 security collector now binds audits to the clean candidate checkout's Cargo.lock and Dockerfile.v2 bytes, verifies successful RustSec/image audit jobs and the named controlled V2 crash CI step, and reports functional, security, physical/performance, CI provenance and manual review separately. Runtime inventory artifacts are published on eligible branches instead of only the experiment branch. First-attempt-only collection is deliberate: named artifacts can survive reruns and are not yet independently bound to attempts. A rerun cannot satisfy provenance; dispatch a fresh security run and obtain fresh first-attempt functional evidence. The collector remains partial when CI is still running, and does not collect official full-scale/NVMe or an approved policy in its automated invocation. No local frozen-image report substitutes for exact-candidate security. Collection errors and missing gates prevent technical readiness; human approval, deployment and policy authority remain pending even if supplied as PASS. No release is authorized.

### Final integration A — audit provenance classification

A completed, validated audit reporting REVIEW_REQUIRED intentionally exits nonzero. Treat its matching failed audit step/job as observed execution provenance, not as a clean scan or approved advisory disposition. Missing/invalid content, mismatched conclusions, skipped or incomplete steps still fail provenance. Use a single attempt-specific job snapshot for security checks, share the functional job snapshot, and recheck run identity/attempt after collecting artifacts. This prevents a detected mid-collection rerun from satisfying the checklist. No security review, performance approval or release authority is granted.

### Final integration B — typed RESP2 differential regression

The shared acceptance client preserves RESP type tags on demand while retaining its existing value-only API for workloads. The V1/V2 shared differential suite compares reply types and nested values against Redis, and checks an explicit mixed pipeline with null versus empty bulk, simple versus bulk, integers, binary data, duplicate MGET/EXISTS/DEL, CLIENT naming and recovery after a command-level error. Error text parity is outside the contract. These are source-level regression additions; exact-candidate execution is required.


### Final integration C — disk-only read fast path

Disk-only GET borrows the owned Entry directly without allocating an Arc. Disk-only MGET bypasses cache partition/position buffers, uses one backend read snapshot, and moves owned Bytes into the response, retaining per-wire-occurrence payload budget and LFU accounting. Single-key MGET uses a stack key array. Both modes reject inconsistent backend result cardinality before publication. Shared V1/V2 regression covers binary keys, empty/missing/expired values, duplicate 4 MiB payloads, exact 8 MiB payload budget, over-budget rejection, metrics, integrity and the uncertain-commit latch. Run `cargo test --locked -p rustcache-hybrid --features experimental-v2 disk_read_fast_path` to exercise both formats. Source-level allocation reduction only; actual RSS/latency/throughput gains require an exact-candidate benchmark.


### Final integration C — duplicate MSET payload ownership

MSET builds its transaction-owned map in reverse request order and lazily copies only the final value of each key. Earlier duplicate payloads are not materialized; the final detached Bytes still preserve the existing last-wins, TTL clearing, net quota and atomic commit contracts. Shared V1/V2 regression instruments AsRef accesses to prove superseded payloads are not copied, checks empty values and TTL index cleanup, and verifies rollback of an over-quota final value. Run `cargo test --locked -p rustcache-hybrid --features experimental-v2 duplicate_mset_copies_only_final_payload`. The allocation reduction is specific to duplicate-key MSET; no measured RSS or throughput claim is made.


### Final integration C — V2 direct single read and reusable chunk-key scratch

V2 GET returns the decoded Entry directly without a one-element results vector. GET and MGET share header, expiry, payload-budget and chunk-length checks. A batch reuses a single chunk-key buffer across distinct binary keys, expanding only if required; repeated keys still share immutable payloads and consume per-occurrence budget. The read snapshot and on-disk encoding are unchanged. Regression covers all three chunk layouts, zero-length and 4096-byte keys, inline/chunked values, duplicate payload sharing, expiry, malformed and missing chunks. Run `cargo test --locked -p rustcache-disk --features experimental-v2 single_and_batch_reads_share_validation_and_chunk_key_scratch`. Source-level reduction in auxiliary allocations; no measured RSS or throughput claim.


### Final integration C — V2 chunk mutation lookup reduction

Reuse one chunk-key scratch across a write batch. New chunk inserts validate absence via the returned previous row; removals validate existence and exact old length via the returned row. Shared chunks still require an exact byte comparison before skipping writes. Every non-quota staging error poisons the transaction, including orphan insert and malformed/missing removal; a rejected commit rolls back earlier stages. Regression covers all supported chunk layouts, mixed shrink/growth, maximum-length keys, rollback and reopen. Run `cargo test --locked -p rustcache-disk --features experimental-v2 chunk_insert_remove_validate_previous_rows_and_poison_batch`. The change removes redundant explicit B-tree lookups for new/deleted chunks, not a measured disk I/O reduction. Storage format and durability are unchanged.


### Final integration C — bounded single-pass TTL cleanup

V1 online expiry removal now updates entry, index and quota in one checked write transaction without building a mutation map or replaying generic quota projection. Matching rows require their index; stale candidates remove only their stale index. Both V2 cleanup paths reuse chunk and TTL key scratch across the batch; online removal validates index existence using the returned previous row. Non-quota errors poison the writer; deletion may shrink a database above a lowered quota. Regression covers duplicate/renewed candidates, binary and maximum-length keys, missing index, quota underflow, rollback and reopen. Run `cargo test --locked -p rustcache-disk --features experimental-v2 ttl_cleanup`. The cleanup bound is 4096 candidates, not a physical I/O or RSS bound. No measured performance claim.


### Final integration C — memory pressure sampling failure boundary

The periodic memory sampler reads into a fixed 129-byte stack buffer (128-byte cap plus overflow detection), handling short reads and EINTR. Invalid UTF-8, overflow and malformed samples fail closed. An unexpected sampler task failure invalidates the previous healthy sample and sweeps L1 under the admission gate before stopping the sampler. Already-admitted operations may complete durably, but L1 cannot refill while blocked. A valid sample below the low watermark restores admission when sampling resumes; the server requires restart after a sampler task failure. Regression covers exact input bound, invalid samples, explicit sampler invalidation, hysteresis and V2 cache coherence. This is a software admission guard, not a hard RSS limit or proof of page-cache reclamation.


### Final integration C — detach small pipeline tails after large frames

Once a completed frame of at least 64 KiB has been dispatched and its reply sent, drop the response segments before detaching any unread tail up to 8 KiB into its own compact allocation. A small BytesMut tail may otherwise pin the old large receive backing even while waiting for more bytes. Empty buffers still release their active request lease; nonempty tails retain it. No change to the 8 MiB frame limit, RESP2 ordering, timeout policy or durable storage. Regression exercises a 4 MiB binary ECHO with fragmented next command, detached backing ownership, pipeline continuation and skip conditions. Run `cargo test --locked -p rustcache-network compaction` and `cargo test --locked -p rustcache-network large_frame_tail`. This reduces retained backing in the targeted case, not a hard RSS guarantee.


### Final integration C — grouped SET single-entry staging and queue admission

V1 single-entry staging reads the previous row once for quota, expiry and content equality, rather than traversing the generic multi-entry mutation twice. Each request still observes earlier stages in FIFO order, and quota rejection remains non-poisoning. Missing or conflicting expiry index rows poison the writer; rollback preserves all earlier staged state. Group submit reserves channel capacity before detaching payload, so full/closed queues avoid unnecessary copies and return byte permits. Regression covers sequential quota admission, identical updates above lowered quota, index corruption rollback and queue saturation/closure. No storage-format change or measured throughput/RSS claim.


### Final integration C — inline shard guards and borrowed hybrid GET

Single-shard operations hold the mutex guard inline instead of allocating a Vec; repeated keys on the same shard use the same fast path. Multi-shard and global eviction acquisitions retain ascending order and RAII release. Hybrid GET now borrows a disk-owned cold entry and only allocates an Arc for an L1 admission attempt. Hot hits and cache-fill policy, TTL, LFU and admission metrics retain their existing behavior. Shared V1/V2 regression covers duplicate shard requests, guard lifetimes, cache payload sharing, oversized reads, missing keys, metrics and the uncertain-commit latch. Run `cargo test --locked -p rustcache-hybrid --features experimental-v2 hybrid_borrowed_read_and_inline_shards`. This removes specific auxiliary allocations; it does not establish measured throughput or lower lock wait time.


### Final integration C — early-stop storage-order eviction scan

The transaction visitor now supports an explicit stop after the current row, reporting the exact last visited key and count. Both V1 and V2 stop iterating immediately (including before cyclic wrap), while the full-window LFU visitor retains its previous semantics. Storage-order eviction ends when enough logical bytes are reclaimed or 256 victims are selected, without parsing unnecessary later metadata. Incoming keys remain protected, scan cap remains 4096, and rejected writes roll back all victims. Regression covers stop across wrap, first row, zero limit, visitor errors and actual storage-order victim selection. Source-level reduction in iterator work, not measured I/O or latency. No format or eviction policy change.


### Final D — database pathname identity without optional capacity limits

Previously only the optional disk reserve and physical high-water growth guards checked database pathname identity. Growth mutations (including TTL-only updates and grouped SET) now also check the opened database pathname when both guards are disabled. Failure rejects the operation before starting the write transaction and increments disk_sample_errors, without marking a commit uncertain. Existing guarded paths do not gain a redundant identity lookup. Read/delete recovery on the original open handle is unchanged; restoring the original pathname permits growth again. Regression covers missing and replacement path, rejected commits, unchanged replacement contents, original-handle deletion, restoration and reopen on V1/V2. On Unix the check compares device/inode; elsewhere it verifies regular-file availability only. Trusted directory management is still required: this does not prevent an adversarial concurrent pathname swap, and adds a metadata syscall to previously unguarded growth. No measured performance claim or storage format change.


### Final D — batch expiry integrity and failure telemetry

V1 generic mutation now checks expiry sentinel, existing TTL index and destination conflicts, including otherwise identical updates. A staging error poisons the transaction and rolls back prior changes; V1 single-entry and V2 already have these checks. Store precommit_errors reports failed backend begin/project/visit/stage/expiry/prune operations separately from quota rejections and commit_errors; it does not imply corruption or uncertain commit and does not change existing recovery policy. Tests cover invalid expiry, missing/conflicting index, rollback, metrics and subsequent valid writes. Also repair exact-candidate advisory register inventory parsing using the existing Debian PURL/epoch SBOM parser, and emit explicit failure diagnostics. Prior security run 48767870387 failed at register generation without console error detail; the parser mismatch is a suspected cause, not a verified artifact diagnosis. No waivers or approval.


### Final D — V1 storage boundary validation

Enforce existing protocol limits (4096-byte keys, 4 MiB payloads) in V1 staging/projection, read metadata and offline integrity checks, including malformed stored rows before payload copies. Reject zero/oversized/truncated TTL index keys before candidate allocation; empty binary keys remain valid. Invalid input poisons write staging even with a low quota. A previously persisted oversized row is now reported invalid rather than silently accepted; no encoding change. Regression includes boundary values, rollback, and injected malformed rows. Also isolate CI Redis reference installation to signed Ubuntu sources after run 48776667823 failed on an unrelated Microsoft repository HTTP 403; reference tests remain mandatory. No production claim.


### Final D — logical byte budget for online TTL cleanup

Online cleanup now limits each transaction to 32 MiB of deleted logical bytes as well as the existing candidate count. The budget is charged against current write-snapshot metadata after confirming matching expiration; candidates beyond it remain in the TTL index for the next tick. Stale/duplicate candidates remain count-bounded and cannot remove renewed values. The bounded backend method permits one first entry larger than a caller's budget to ensure progress; the fixed online limit exceeds the maximum entry size, so the online cap is strict for valid records. Existing unbounded transaction API and strict offline cleanup retain their behavior. Regression seeds nine 4 MiB records, expects seven then two deletions, checks remaining index, quota, commits, live key, tiny-budget progress and reopen on both formats. This bounds logical deletion volume, not actual transaction allocator/RSS, physical writes or lock duration; candidate scanning/shard acquisition are still count-bounded. No format change.


### Final D — absolute unauthenticated connection deadline

Password-protected connections must complete AUTH within a fixed 30-second interval from handler start, including partial frames and repeated NOAUTH requests. Successful AUTH clears the deadline; a failed reauthentication that revokes authorization starts another interval. Idle/frame/response limits remain independent and the earliest deadline wins. AUTH failure-count policy is unchanged, including zero disabling only the count limit. INFO and Prometheus expose auth_timeout_disconnects for normal deadline termination; terminal protocol/BUSY replies are also time-bounded. Regression uses local TCP, a shortened deadline, partial frame slot release, authorized operation after the deadline, and failed reauthentication. This limits individual unauthenticated connection lifetime, not aggregate connection-flood attacks or encrypted transport. No new configuration or storage format change.


### Final D — loopback operational probes

The existing optional loopback metrics listener (`RUSTCACHE_METRICS_ADDR`) serves GET /livez (200 if the listener responds) and GET /readyz (200 when the sampled storage identity/metadata and resource guards permit service, otherwise 503 with a fixed reason). Readiness checks the uncertain latch, memory pressure, physical high-water, configured disk reserve, and readable logical quota metadata; it does not scan the database, promise arbitrary writes fit, or authorize release. Readiness/metrics acquire the shared work permit and bound blocking snapshot wait to two seconds; a detached task retains its permit until completion. Liveness requires no storage/work permit. Existing request/header and response deadlines remain; listener is serial and local, so slow probes can still briefly delay others. Tests cover overload, detached snapshot lifetime, path replacement/restoration, capacity/pressure transitions and uncertain latch on V1/V2. No new network exposure, no deployment probe changes, no storage format change.


### Final D — graceful shutdown admission and worker drain

Bind both listeners before launching tasks. On termination or listener accept error, close the Redis listener and broadcast a watch signal; idle and partial-frame connections wake immediately, and buffered requests are not dispatched after observing shutdown. Already dispatched requests keep normal commit semantics; after the existing five-second client grace, async waiters may be cancelled but their started blocking work retains its permits. Drain group commit, then acquire all shared worker permits before reporting success. Pressure sampling stops cooperatively and joins its active sample. This deliberately does not claim a bounded total shutdown if storage blocks indefinitely; an external orchestrator kill still has crash-recovery semantics. No format or durability change. Regression checks partial-frame abandonment and lease recovery on TCP.


### Final D — background task supervision

The server now supervises configured group commit, pressure sampling, loopback monitoring and TTL cleaner handles in its accept loop. Unexpected normal exit or panic stops new admission and enters the existing graceful drain, returning a nonzero service result; disabled worker branches remain pending. Completed handles are not polled twice. Client task completion is reaped before accepting more connections, with panic diagnostics. A TTL blocking-task JoinError terminates the cleaner instead of silently retrying a panicked task; ordinary cleanup Result errors remain recoverable. Group commit terminates on a blocking task JoinError or inconsistent result count, returning unknown-outcome errors rather than continuing queued writes; normal backend Result errors retain their existing semantics. Supervisor and cleaner regression tests cover unexpected exit, panic, cancelled poll, recoverable error and permit release. Recovery requires an external restart policy/operator; no automatic retry of ambiguous writes or new durability guarantee. Prior health and shutdown candidates passed Functional CI (48780288236, 48781076044).


### Final D — process-level graceful shutdown regression

CI runs a dedicated SIGTERM/reopen experiment for V1 and V2 with group commit disabled and fixed 10 ms grouping. Each case verifies acknowledged binary/TTL and durable anchor writes, observes a partial frame holding one active lease, leaves an idle socket open, sends eight complete writes on separate clients and terminates the actual server. Require exit 0, closed idle/partial sockets, no partial write, exact recovered values for every acknowledged complete write, either absent or exact value for unobserved replies, successful new write after reopen and offline integrity/counts. Raw evidence binds candidate SHA and executable SHA-256. The timing experiment does not guarantee an internal commit phase or that every pending write was admitted; no retry, hardware or production acceptance claim. Existing SIGKILL and ENOSPC suites remain unchanged.


### Final D — connection overload accounting and recovery

Connection admission owns the semaphore permit and gauge in a single RAII lease constructed before spawning the client future. Drop decrements the gauge before returning the slot, including abort before first poll. Over-limit sockets still close immediately without spawning a rejection task or reading commands. INFO/Prometheus expose active_connections, connection_peak, connection_limit, connection_admission_rejections and worker_admission_rejections (normal command work semaphore only, distinct from group and request-memory rejections). Saturation is not treated as a storage integrity failure or a reason to restart. Tests cover cancellation and real TCP saturation at three slots, eight denied connections, continued PING, all slots released, and successful new write after recovery. No global/per-IP rate limiter, TLS or claim of flood resistance. Previous runtime supervision candidate passed Functional CI 48782548371.


### Final D — actual commit-error path and shutdown failure propagation

Preserve a typed group-worker failure result through normal supervision and shutdown drain, instead of treating a failed worker's normal task completion as success. Group commit stops after a latched ambiguous backend commit and closes queued replies; ordinary staging errors remain recoverable. After all admitted workers drain, shutdown refuses exit success if the sticky commit-uncertain latch is set. No retry or reset in the live store. Unit-test-only one-shot injection exercises the actual Store commit_measured error branch using real V1/V2 transactions: drop before commit versus durable commit then return an error, across MSET, grouped SET, expiry-only mutation and TTL cleanup (16 cases). Check cache invalidation, no subsequent service operations, error classification, exact values/TTL/index/quota after reopen, and subsequent write. This models ambiguous outcomes, not a real redb/fsync fault; existing crash and ENOSPC tests remain required. Latest prior functional CI 48784109881 and recovery CI 48783480367 passed; security run 48784109622 image scan REVIEW_REQUIRED (HIGH=0, CRITICAL=0), not approved. No release acceptance or merge.


### Final D — V1 startup schema classification

Opening a V1 database now classifies its table set in a read snapshot before any write-table open. Only an empty schema or original entries-only legacy schema is initialized/upgraded in an atomic transaction; current three-table schema requires all typed tables and existing logical quota metadata. Incomplete schema and unexpected table names fail closed without creating replacement tables; healthy current open avoids a redundant write transaction. Legacy upgrade streams validated metadata and constructs expiry index and quota. Regression covers legacy migration/reopen and missing entry, expiry, metadata table or quota row without silently repairing the file. This is structural validation, not a full startup integrity scan; operator must still run offline --check following uncertain commits. A file with only entries_v1 is indistinguishable from the original legacy schema, so loss of both auxiliary tables cannot be detected without a durable format marker; no format change is made. Existing unknown-table databases now fail closed. Prior workspace and V2 hybrid CI steps passed for 3b5f539c; full CI pending.


### Final D — shared startup and verification schema checks

V2 startup and full structural verification now share one read-snapshot schema validator: expected normal table names, four metadata rows, format version, inline limit, supported chunk marker and quota presence. Verification also rejects drift from the adapter's pinned chunk size. V1 startup and offline integrity reject unexpected metadata rows; offline integrity rejects unexpected normal table names just as startup does. No data is repaired or removed. Tests cover unknown tables/metadata, invalid format/inline marker, missing quota/table and supported chunk drift. Supported chunk marker on a freshly reopened empty V2 file remains valid; no durable marker authentication is claimed. No full startup scan, no format change, no acceptance. Previous 9dbb37d3 workspace and V2 hybrid tests passed; full CI still running at inspection.


### Final D — V1 compaction content verification

V1 offline compaction now compares both the integrity summary and a pair of in-process seeded fingerprints over length-delimited ordered binary keys and encoded entries (including TTL and payload), matching V2's existing strategy. Fingerprints are computed during structural verification using borrowed slices; no extra full scan beyond the existing before/after passes and no full dataset materialization. Plain --check remains structural without hashing. A content mismatch returns an error before reporting integrity success; compaction is in-place and cannot automatically undo a detected mismatch, so offline backup is still required. Regression detects equal-size payload changes, equal-count TTL changes, and same-length key substitution, then checks restoration and two real compaction/reopen cycles. Fingerprints are probabilistic, not authenticated persistent checksums or proof against arbitrary corruption. Backup/restore already hashes copied physical files with SHA-256; unchanged in this batch. Prior schema candidate workspace and V2 hybrid tests passed, full CI pending. No acceptance or merge.


### Final D — offline backup/restore failure boundaries

Fix prior compaction regression build failure E0433 (run 48808103049): infer the existing Entry value type from Vec conversion rather than referencing an undeclared bytes crate; no dependency change. Backup/restore now reject duplicate JSON keys, malformed digest/length/source-copy/integrity/cache fields, boolean-as-integer counts, and checker binary digest drift before/after verification. Hashing also checks pathname identity. Restore directory fsync failure after hard-link publication explicitly reports uncertain durability and preserves the already published destination for inspection; subsequent restore refuses overwrite. Tests exercise malformed manifest, checker change, failure cleanup and ambiguous publication using a mocked checker plus existing real V1/V2 backup/restore tests. Trusted operator-controlled paths/binary remain required: digest checks are not adversarial TOCTOU protection or signed backup authentication. No new storage format, no acceptance or merge.


### Final D — bounded migration and publication recovery

Existing offline V1→V2 migration now stages up to 256 rows and 16 MiB of logical bytes per durable transaction (maximum valid record fits), instead of committing every record. Source rows remain borrowed and destination remains private until complete structural and exact payload/TTL comparison. Reuse the V1 streaming fingerprint to compare source content before/after migration, not just counts. Keep the verified destination redb handle open through hard-link publication and directory sync; post-publication errors report uncertain completion and preserve the destination without overwrite. Existing crash checkpoints now fire after committed batches; tests cover 257 small plus five maximum-size values (three batches), post-publication failure, reopen and exact source/destination content. No physical performance measurement, no claim of bounded RSS, no protection from malicious external file mutation, no automatic activation. Previous backup candidate workspace, V2 hybrid and V1 backup steps passed; remaining CI pending. No storage format change, acceptance or merge.


### Final D — identity guard for all durable mutation paths

Supersedes the earlier deletion-on-detached-handle policy: explicit DEL, metadata-based deletion, expired-row removal and background TTL cleanup now require the configured pathname to identify the opened database before starting a write transaction. A capacity guard may still be bypassed for deletion to reclaim space, but identity cannot be bypassed. Reads on the original handle remain available for diagnostics, readiness remains unavailable while the path is missing/replaced, and restoring the original pathname allows mutation again. No uncertainty latch for rejected precommit identity checks. Shared V1/V2 regression exercises missing and replacement path, all six mutation paths, unchanged commit count/rows/TTL, original-handle reads, replacement preservation and restored-path deletion/cleanup. Existing guarded V1 regression updated; low-space/high-water recovery tests remain. Trusted directory required: pathname checks are not adversarial race prevention; an extra stat on delete/cleanup is intentional. Previous backup candidate 0efcd7dc both functional CI runs passed, migration candidate workspace/chunk lifecycle/V2 hybrid steps passed at inspection. No acceptance or merge.


### Final D — shard panic fail-closed contract

A shard guard now latches a distinct storage_shard_failed flag on unwind before its mutex unlocks; observing a poisoned shard also latches it. This covers callback/read failures before writer gate acquisition without misclassifying them as ambiguous durable commits. Single and multi-shard paths share the guard, retain ascending lock order, and keep the inline single guard. All subsequent storage admissions, cache promotions, readiness, group worker failure and shutdown result respect the sticky runtime failure; INFO/Prometheus expose it separately. Already dispatched concurrent operations retain normal transaction semantics; this is not a cancellation guarantee. V1/V2 tests inject a precommit callback panic, verify unrelated shard operations rejected, unchanged commit counts and content, separate metrics and successful reopen. Existing postcommit panic uncertainty tests remain. No automatic clearing/retry, no format change, no acceptance or merge. Both migration functional runs 48809724487 and 48809734435 passed.


### Final D — final precommit failure boundary and idle supervision

Recheck the fatal storage latch immediately before the shared durable commit call, after staging, and before successful no-op callback completion. A rejected staged transaction drops without counting a commit attempt or latching commit uncertainty. V1/V2 regression now stages a real write while a different shard panics on another thread, verifies the staged transaction rolls back, no commit count change, and reopen preserves old values. The accept loop checks fatal storage state before admission and pins an independent 250 ms supervisor future so even a completely idle process with no group worker stops admission and enters graceful drain with an error. No blocking database I/O in this monitor; no restart or retry. A test covers idle supervision after a read callback panic. This narrows the race window but is not atomic with the actual backend commit: work that passed the last check may still durably finish, and is drained, not undone. Prior ff90977e workspace and V2 hybrid steps passed; full CI pending. No acceptance or merge.


### Final D — storage identity at the durable commit boundary

The shared commit path now rechecks database identity immediately before and after the backend commit, in addition to existing capacity/identity preflight. A detached staged transaction is dropped without a commit attempt or uncertainty latch. A successful backend commit followed by failed identity validation latches service-level commit uncertainty, invalidates L1 and returns an error before publication/ACK; commit_errors remains a backend-error counter, disk_sample_errors records identity failure. Restoring the path does not clear this postcommit latch: verify the original database and reopen. Shared Unix V1/V2 tests replace the path before and after a real transaction commit, verify old/new durable values respectively, unchanged replacement file, distinct accounting and recovery after reopen. Adds two filesystem metadata checks per successful durable transaction; no benchmark claim. Trusted directory management remains required; checks do not make pathname identity atomic with commit or ACK, and cannot detect a swap-and-restore between samples. Previous ff90977e both functional runs passed; 0b03c16a workspace/V2 hybrid passed at inspection. No format change, acceptance or merge.


### Final D — shell-free deployment readiness integration

Add explicit `rustcache --healthcheck live|ready 127.0.0.1:8081` (or numeric IPv6 loopback). This CLI runs before service config loading, never opens the database or reads a password, uses one current-thread runtime, one four-second total I/O deadline and a fixed 1024-byte response buffer. Require exact HTTP 200, matching Content-Length and expected body; reject nonloopback endpoints, incomplete/malformed or oversized responses and all non-200 responses. Enable loopback metrics address and exec-form readiness healthcheck in existing root, development and hardened Compose profiles (15s interval, 5s timeout, 3 retries, 30s start period). No host port, new dependency, image base change, automatic restart or release approval. Existing images must be rebuilt with this CLI before using the updated Compose profile; the hardened image pin must be a compatible trusted candidate. Docker unhealthy is an observation, not automatic restart. Unit tests cover real monitoring listener healthy/blocked/busy/recovered, malformed response, nonlocal address and stalled peer. Prior durable commit boundary workspace and V2 hybrid tests passed; full pipeline pending. Actual container healthcheck execution remains to be verified. No acceptance or merge.


### Final D — Docker-managed health regression

Extend the existing hardened Compose V1/V2 Functional CI regression with exact exec healthcheck settings, loopback configuration, existing port publication constraint, direct native live/ready probes, and a fresh successful Docker-managed probe from the current process incarnation before and after restart. Record timestamps and results in the existing evidence report. Fail missing, stale, unhealthy or timed-out status. Existing authentication, resource, data durability and cleanup assertions remain unchanged. No credential override or new exposure; actual container execution on this candidate remains unverified. Previous a5195d39 workspace and V2 hybrid tests passed at inspection. No acceptance or merge.


### Final D — degraded monitoring during database path or metadata failure

Preserve strict Redis INFO errors, but decouple Prometheus telemetry from a failed storage sample. Export independent storage_identity_valid and storage_logical_sample_valid gauges; omit unavailable physical/logical byte measurements instead of reporting fabricated zero. Retain process-local counters and sticky failure state. An HTTP 200 metrics scrape is not readiness; /readyz remains unchanged. Shared V1/V2 readiness regression covers missing pathname, omitted physical gauge, retained logical and failure gauges, and restoration. Monitoring still shares the worker permit/deadline and cannot promise a successful scrape if backend sampling hangs. Security evidence for a5195d39 (48815311335 image job 150089300874): 40 package findings, 19 unique advisories, 25 medium/12 low/3 unknown, 0 high/critical, no fix reported by scanner; exact-candidate register generation passed, security gate remains REVIEW_REQUIRED. Do not waive findings or change pinned image without verified remediation. ad3c10a0 workspace and V2 hybrid steps passed at inspection; container result pending. No acceptance or merge.


### Final D — bounded concurrent monitoring and single-flight storage sampling

Replace serial loopback HTTP handling with a four-slot JoinSet-owned connection budget and one shared storage sampling permit across readiness and metrics. Excess sockets close without spawning another task. Liveness does not acquire a storage/command permit and can proceed while an admitted scrape is blocked, provided a monitoring HTTP slot is free. A blocking scrape retains both sampling and existing command-work permits until it actually returns, including timeout/cancellation; repeated probes cannot occupy the remaining worker pool. Dropping the monitored service aborts owned HTTP tasks; existing server worker drain still covers detached blocking samples. Regression uses three work permits, a deliberately stalled snapshot, concurrent liveness, repeated rejected readiness/metrics, timeout, retained permits and recovery. No new exposed endpoint, dependency or storage format. All four HTTP slots can still be saturated, and a hung sample still blocks readiness/metrics until it returns; no unconditional liveness guarantee. Prior 8e5f2d89 workspace and V2 hybrid tests passed; ad3c10a0 V2 hardened Compose restart step passed. Full current CI pending. No acceptance or merge.


### Final C/D — expired payload mutation snapshot

The internal Backend contract now returns raw metadata plus only a live decoded entry in a single read snapshot. V1 skips expired payload copying; V2 reuses header validation and skips chunk traversal/allocation for expired values. Hybrid apply uses one command-time snapshot under the shard lock and borrows cold live entries, avoiding a temporary Arc in disk-only mode. Expired metadata still flows into the existing atomic cleanup/replacement path; transaction validation is unchanged and callback errors do not delete the old row. Shared V1/V2 disk/hybrid tests seed two 4 MiB expired values, verify absent/live/expired snapshot semantics, rejected callback rollback, expired cleanup/replacement, live TTL preservation, exact logical quota and reopen. This avoids materializing expired values during the read phase, not necessarily backend I/O during validated removal, and is not a measured RSS or latency improvement. Prior 8f84ebd3 workspace and V2 hybrid steps passed at inspection. No new commands, storage format, acceptance or merge.


### Final C/D — single-entry mutation staging

For non-eviction single-key SET/MSET and callback Put, reuse Backend::Transaction::stage_entry rather than constructing a BTreeMap of owned keys and generic batch projection. The same writer gate, capacity admission, precommit error classification, commit identity checks and postcommit cache publication remain. Disk-only writes need no owned key in the hybrid staging layer. Eviction-enabled writes retain the full atomic victim plan; multi-key MSET keeps its whole-batch quota projection and last-occurrence semantics. Shared V1/V2 disk/hybrid tests cover rejected growth, malformed expiry, unchanged cache/TTL/quota after errors, non-growing replacement above quota, and reopen. Extend actual commit fault matrix from 16 to 24 cases with unconditional and callback single-key replacement, before/after durable commit. This is a source-level allocation/lookup optimization, not measured throughput or RSS. Prior 43aef9bd workspace and V2 hybrid checks passed at inspection; 8f84ebd3 both functional CI runs passed. No new commands, format, acceptance or merge.

### Final closure — requested dataset coverage

The local quality report exposes requested_profile_count, requested_profiles_status and unexecuted_profiles separately from the replayed content status. A resource-blocked run must not be interpreted as complete just because an earlier profile passed replay. Tests cover partial, entirely skipped and complete requested profiles. No new hardware evidence or approval is granted; exact-SHA contract CI is required. The concurrent read-failure change on develop is separate and must retain its own regression evidence.
