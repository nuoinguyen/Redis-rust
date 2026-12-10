# BB55 — experimental V2 release evidence and operations

V1 remains default. V2 is opt-in and its on-disk format remains experimental. No automatic release, merge, deployment or rollback.

## Candidate and evidence
Pin a full trusted commit SHA; build with cargo --locked and experimental-v2, or deploy/Dockerfile.v2. CI validates the 20 reference comparisons, four large-value cases, six tuning cases, runtime acceptance, scaled cgroup dataset, ambiguous ACK and mixed recovery. Backup and ENOSPC steps must separately be confirmed on the same successful CI run. Collect original artifacts from trusted runs, not caller-generated status claims.

Run the manual exact-SHA V2 soak workflow for 1800 seconds; download its artifact. Run full_scale.py --storage-format v2 on a dedicated cgroup-v2 Docker host with >=100 GiB + 256 MiB free. Run nvme_matrix.py --experimental-v2 with default 8 clients, 16384 keys, 65536-byte values, 32768 operations per case on dedicated direct PCIe NVMe. Optional large-value matrices are diagnostic, not substitutes. Obtain externally agreed per-case policy (schema 1, candidate_sha, policy_id, targets keyed by engine/distribution/read_ratio/pipeline, min_ops_per_sec, max_p99_ms, max_allocated_to_payload_ratio).

```sh
python3 tests/acceptance/v2_release_gate.py --sha FULL_SHA --development /trusted/ci --soak /trusted/v2-soak-results.json --full-scale /trusted/full-scale --nvme /trusted/v2-nvme-matrix.json --policy /trusted/policy.json --output /new/v2-release-report.json
```

Missing = NOT_RUN; invalid = FAIL; absent targets = PENDING. Technical content completeness never confers release authorization. External checks remain mandatory: successful exact-SHA CI/provenance, backup and ENOSPC steps, RustSec lockfile review, actual V2 runtime image scan (V1 image scan is not equivalent), human approval. No external audit is asserted by this gate.

## Operational runbook
- Use isolated non-root V2 image, private persistent volume, authenticated loopback/private network, configured memory and quota. Do not expose RESP publicly. Create a fresh DB with --init-v2 before server start; choose format explicitly. Keep V1 and V2 paths separate.
- Stop ALL writers, make verified offline backup with offline_backup.py --storage-format v1, migrate using V2 feature binary --migrate-v2 NEW_PATH, then --check against V2 path. Do not overwrite V1. Review capacity and checksum, TTL, and application acceptance before switching.
- Restore using matching trusted binary and --storage-format v2 to a new path. Backups are not encrypted; restrict access. Retain source V1 and backup, but rollback after V2 writes is not lossless: stop traffic and reconcile newer writes before switching. Do not silently revert to stale V1.
- For ENOSPC or uncertain commit, stop admission and inspect logs, preserve source, free reserved space, restart and verify --check with writers stopped. Do not blindly retry ambiguous writes. For memory pressure monitor cgroup and request rejection metrics. For compaction use offline --compact after verified backup.
- Long-running soak is process recovery evidence, not physical power-loss proof. Full-scale and direct NVMe gates remain independent. No production activation until an authorized human approves the exact candidate.
