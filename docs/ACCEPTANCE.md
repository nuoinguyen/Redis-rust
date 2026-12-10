# Acceptance and benchmark

## Gate checklist (target; not completed by this document)

| Gate | Required evidence |
|---|---|
| G1 scope | architecture, command inventory, explicit unsupported features |
| G2 functional | cargo test; disk/hybrid smoke; redis-cli; binary-safe RESP; pipelining order; TTL; MSET rollback; atomic counters |
| G3 runtime | release build, Docker startup, AUTH, malformed frames, bounded work, SIGTERM, restart |
| G4 resources | logical quota and eviction tests; physical ENOSPC/quota; peak memory under cgroup; no corruption; storage recovery/compaction |
| G5 performance | comparative load tests, P50/P95/P99, ops/s, error rate, hit/miss, CPU, RSS/cgroup, file bytes and IOPS |
| G6 delivery | final commit SHA, CI links, raw benchmark artifacts, known limits, manual review, no auto merge |

P0 failures block MVP_DEVELOPMENT_READY. NOT_RUN is not PASS.

## Test execution
```sh
cargo fmt --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo build
python3 tests/smoke.py
cargo build --release
docker build -t rustcache:dev .
```
Formatting, clippy, Docker runtime, differential, hard-resource and benchmark gates may not be present in current CI. Add or run explicitly, record actual output. CI workflow currently cargo test/build/smoke/release and upload binary. Do not conflate workflow success with all gates.

Differential test matrix: GET/SET NX/XX/EX/PX/KEEPTTL, TTL/PTTL (tolerance), PERSIST, negative expiration, INCR/DECR overflow and invalid integers, MSET duplicate keys and atomicity, DEL/EXISTS duplicate keys, binary payloads, auth and pipelining. Compare Redis supported subset only; explicit size and unsupported-option deviations recorded. Test concurrent readers/writers and kill/restart on separate data volumes.

## Performance experiment
Proposed hardware: Linux, >=8 cores, 32–64 GiB host, NVMe. Run both engines on identical hardware, isolated instances, equal protocol, payload, persistence/durability, client count, pipeline and workload. Report if no equivalent durability config. Compare Redis RAM baseline (if fits) and RustCache disk/hybrid, with fixed resource budgets. Never infer hardware from CI.

| Dimension | Matrix |
|---|---|
| Dataset | 1, 5, 20 GiB |
| Values | 128 B, 1 KiB, 4 KiB, 64 KiB |
| Clients | 50, 100, 500 (adjust admission limits explicitly) |
| Read/write | 100/0, 95/5, 80/20, 50/50 |
| Distribution | uniform, Zipfian, hot key |
| Pipeline | 1, 16, 64 |
| Duration | warmup + at least 30 min stress |

Current Python driver supports uniform unpipelined workload only; additional patterns/pipeline require another harness or redis-benchmark. Use isolated cache instances, not production; opt-in eviction can remove unrelated keys. Example:

```sh
python3 tests/benchmark.py --port 6380 --clients 32 --keys 10000 --operations 100000 --value-bytes 1024 --read-ratio 0.95
```

Proposed target, not result: 20 GiB dataset / 2 GiB total cgroup memory (including page cache), hot-read P99 <= 1 ms, disk-read P99 <= 5 ms on agreed workload. Record throughput and errors separately; do not claim if workload or hardware differs. Actual baseline and targets may require adjustment after measurement.

## Evidence record template
- commit SHA, branch, date/time, version, host CPU/RAM/NVMe, OS, engine configs, durability;
- command, exit status, raw log/artifact URI, PASS/FAIL/NOT_RUN/BLOCKED;
- benchmark CSV/JSON, sample count, latency/throughput, CPU, memory peak, IOPS, file bytes;
- known deviations and regressions, repair SHA, rerun evidence;
- reviewer identity and final decision. Development self/team review is not production approval.

## BB20 crash evidence scope

Controlled disk-adapter subprocess tests kill a live staged transaction before commit and a committed transaction before hypothetical acknowledgement. The separate real TCP test kills after sending MSET but before observing the reply; either whole old pair or whole new pair is valid. Acknowledged anchor must survive; TTL and quota/index integrity must match recovered state. Neither proves interruption inside redb commit or hardware power-loss durability. Do not retry an uncertain write without reconciliation. All mandatory CI steps must pass on the final SHA; 30-minute soak, 20 GiB/2 GiB and hardware comparison still separate gates.

## BB21 soak and security evidence

Manual `.github/workflows/soak.yml` runs the existing mixed workload for 1800 seconds with periodic cgroup accounting and final drained SIGKILL verification. Equivalent local command: `python3 tests/mixed_stress.py --image rustcache:ci --seconds 1800`. It is a scaled 256 MiB/4-worker soak, not a 20 GiB/NVMe test. Require complete=true and no OOM, timeout, admission or commit errors. Do not mark PASS until the actual run completes. Secret files and malformed settings must fail closed; authentication failure cap is per connection, not a network-wide throttle.

Soak trigger: on develop only, modifying `.github/workflows/soak.yml` starts the standalone soak workflow. Manual dispatch may require the workflow on the default branch; do not merge master merely to trigger this gate. A push-triggered result applies only to its exact SHA.

## BB22 full dataset evidence

`python3 tests/dataset_stress.py --image rustcache:ci --dataset-mib 20480 --memory-mib 2048 --clients 4` now checks actual application memory reservation config as well as cgroup cap. Strict default peak tolerance remains 0; explicit up to 4 MiB option is a separately recorded policy. Capture acknowledged and verified counts, periodic memory samples, file allocation and optional cgroup I/O counters. No PASS until complete=true, all 20480 records verified, and exact SHA recorded. Dedicated volume preflight requires 100 GiB+256 MiB free. NVMe latency acceptance remains separate.

## BB28 evidence gate

`python3 tests/acceptance/evidence.py --sha <full git SHA>` validates seven development JSON artifacts from the trusted CI job, including full case coverage and key correctness counters. It fails on missing/stale/partial reports, and records hashes in acceptance-evidence.json. Hashes are not signatures or independent provenance. This gate does not replace workflow status, final SHA soak, full-scale dataset, NVMe or manual approval. Full-scale dataset command can explicitly choose `--payload-pattern shake256 --page-cache-mib 64 --hot-cache-mib 128` to avoid repeated compressible payloads; memory and disk preflights still apply. Record all options and raw artifacts.

## BB29 candidate gates

Offline --check/--compact/--storage-stats honor RUSTCACHE_PAGE_CACHE_MB (default 64, valid 1..16384 MiB). Dataset stress stops server then runs the same image --check against its anonymous volume with matching memory/swap limit and no network. Requires exact entries, TTL count and logical quota; checker peak not separately measured. Soak validates same-SHA 1800-second report, ordered periodic memory samples, recovery and errors. Candidate CI and soak must pass independently; hardware/manual gates remain separate. Do not lower disk floor to fit shared runner.
