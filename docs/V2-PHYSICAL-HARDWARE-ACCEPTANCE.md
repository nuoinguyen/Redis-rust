# Physical V2 hardware acceptance (experiment only)

Use this separate tooling branch, not the frozen server branch. The producer and
30-minute soak must first succeed in the same push workflow on
`experiment/v2-live-library-observation`. The reviewed producer is pinned to source SHA `d498fa54ae75cb18ae1dd152cbd1865caf769adb` and run `48685831645`, attempt 1 only. A rerun is not eligible because the original reports lack attempt identity. A future producer requires a deliberate tooling review and new pin. Do not use production data or a production host. Authenticate
`gh` for repository read and artifact download. Use a dedicated Linux host with
local Docker, cgroup v2, at least 4 CPUs, 4 GiB RAM and 100 GiB + 256 MiB free on
the disposable Docker volume filesystem. Native NVMe acceptance is separate.

```sh
git worktree add --detach /path/to/frozen 35d710d4a53c34646289c64409b2dcb59369ce89
python3 -E -B tests/acceptance/runtime_prune_full_scale.py \
  --candidate /path/to/frozen \
  --source-sha d498fa54ae75cb18ae1dd152cbd1865caf769adb --run-id 48685831645 \
  --output /path/to/new/evidence --dedicated-disposable-host
```

Default peak tolerance is zero; only use a previously approved explicit
0–4 MiB tolerance. The runner verifies the successful experiment run and both
job steps, downloads the original same-run artifacts, revalidates paired
scanner evidence, raw regression reports, retained archive and 1800-second
soak, then runs the frozen 20 GiB / 2 GiB dataset validator on that image ID.
No rebuilding. It retains raw and wrapper reports with artifact identifiers,
hashes and cleanup status. It never authorizes release. Any failure is a
blocker. Do not treat experimental data as official frozen-candidate evidence.

Closure 52 adds this manual hardware path without modifying or restarting
Closure 51's experiment workflow. No dedicated hardware run has been executed.

Closure 53: fail closed on any unreviewed source/run, workflow rerun, duplicate/expired artifact, invalid size/ID, or artifact listing change across downloads. Retain exact artifact IDs in the final report. This narrows the trusted workflow boundary; it does not grant release authority or replace external security approval. No changes to the active experiment or frozen candidate.

## Closure 54 — freeze the reviewed physical payload and separate preflight

Pin producer artifact 16475115005, image `sha256:0f86ff3ee5363b1dac15b74f6a555a390cd797eaaa9bba4da350aeeeeef2b627`, uncompressed and compressed archive SHA-256, and derived scan SHA-256 to the reviewed producer payload. The separate `--verify-only` mode replaces `--dedicated-disposable-host` in the command above, requires a new output directory and a successful exact workflow, and does not access Docker. It writes `physical-evidence-verification.json` with evidence verification PASS and dataset execution NOT_RUN; never creates a full-scale acceptance report. Actual hardware mode must still verify the entire lineage. Regression tests reject a different image/archive/scan. This is a deliberately fixed experiment, not a generic release runner. Independent security review remains pending.

## Closure 55 — independently review returned hardware evidence

Pin the complete reviewed producer report SHA-256 `8391fbf9a36cda5729a9ea909bd61c0f07a15de267339f51445aa4ace1976aa9` (verified from artifact 16475115005), transitively binding its paired scan and all raw regression digests. After a genuine full-scale run, use a separate reviewer machine with repository read access:

```sh
python3 -E -B tests/acceptance/runtime_prune_result_review.py \
  --candidate /path/to/frozen --result /path/to/hardware/evidence \
  --output /path/to/new-review.json
```

The reviewer fetches original CI artifacts again instead of trusting the copies supplied by the hardware operator, checks exact run/image/soak bindings, replays the frozen full-scale raw validator and compares its reconstruction to the hardware wrapper. Default peak tolerance is zero; any permitted override must be independently supplied by reviewer. This is content validation, not cryptographic hardware attestation or release authorization. Unit tests use synthetic wrappers to reject tampered raw bytes, wrong mode, cleanup error, altered evidence and nonapproved tolerance. Actual 20 GiB hardware execution remains NOT_RUN until an eligible host runs it. No changes to active soak or frozen candidate.

## Closure 57 — protect assert-based frozen workload validation

The frozen dataset runner checks payload equality, recovery, accounting and configuration with Python assertions. A local probe reproduced `PYTHONOPTIMIZE=1` silently disabling `assert False` (exit 0). The hardware runner and reviewer now reject optimized interpreters, including `-O`/`-OO`; the dataset child is invoked with `-E -B` so inherited Python environment variables cannot disable its assertions or override Python import paths through PYTHONPATH. Unit tests exercise the real child interpreter with PYTHONOPTIMIZE=1 and verify AssertionError and nonzero exit, and exercise both optimized entry points. Use `python3 -E -B` for normal invocation. This protects the supported hardware path; it is not a claim of hostile-host attestation, and no previous evidence was shown to have been generated with disabled assertions. The frozen image and active soak are unchanged.

## Closure 58 — dedicated host resource isolation and cleanup evidence

Require zero existing Docker containers (running or stopped) before loading the experiment image. Existing volumes are inventoried, not deleted. Record exact container IDs and volume names before/after the workload, including timeout and keyboard interruption paths where the Python parent can still execute its finally block. Fail the wrapper if the inventory changes or cannot be read; the independent reviewer also revalidates the reported delta. Do not automatically delete any container or volume of uncertain ownership. Inspect and clean remaining test resources manually on the dedicated host. Snapshot equality is not isolation from concurrent Docker users and cannot cover a hard-killed parent, host crash, or resources created and deleted between snapshots. New hardware reports must include cleanup evidence. No actual hardware test has been run; the active experiment and frozen candidate are unchanged.

## Closure 59 — native NVMe acceptance with predeclared performance policy

Reuse the frozen `nvme_matrix.py` and `v2_release_gate.hardware/policy` validators rather than duplicate the benchmark. On a dedicated Linux host (frozen runner requires at least 8 available CPUs, about 32 GiB RAM, direct PCIe NVMe ext4/xfs and sufficient free space), prepare an empty benchmark directory on the NVMe filesystem. The performance policy must be externally agreed before measurement: schema 1, frozen candidate SHA, policy_id, exactly 20 engine/profile/pipeline target rows, each with positive finite min_ops_per_sec, max_p99_ms and max_allocated_to_payload_ratio. Obtain its approved SHA-256 independently; no numeric targets are invented here.

```sh
python3 -E -B tests/acceptance/runtime_native_acceptance.py \
  --candidate /path/to/frozen --data-root /mnt/nvme/empty-benchmark \
  --output /path/to/new/native-evidence --policy /path/to/approved-policy.json \
  --policy-sha256 APPROVED_SHA256 --dedicated-disposable-host
```

Report native benchmark validation and target compliance separately. Preserve raw matrix and policy hashes, native and Redis executable digests, storage identity and cleanup checks. No claim of exact audited container executable identity, hardware attestation, or release approval. Actual host execution remains NOT_RUN; no policy thresholds supplied or approved. Closure 58 cleanup contract tests passed. No changes to active image/soak.

## Closure 60 — physical soak passed, freeze the entire lineage

Experiment run 48685831645 jobs observe and physical-soak passed. Producer artifact 16475115005 and soak artifact 16476750364 are now pinned together with raw and wrapper soak SHA-256. Raw evidence reports 2,844,891 operations over 1800.008 seconds, 59 periodic samples, peak 197,238,784 bytes, zero OOM, 77/77 recovered, exact physical image ID. Add CI evidence-only integration job to replay the existing qualification and frozen validator using original artifacts. This does not run Docker, full-scale or NVMe workloads; only the small verification report is uploaded. Closure 59 contract tests PASS. No security approval or release authorization. Dedicated hardware and externally approved policy still required.

## Closure 61 — portable evidence verification

Closure 60 online evidence replay passed (run 48691011560, both contract and verified-evidence jobs). Preserve the extracted `producer/prune-experiment/` and `soak/` directories containing the ten required files. Run the existing evidence-only command with `--offline-evidence /path/to/extracted/bundle` and a separate new output directory. The verifier uses the same immutable producer, image, scan and soak pins and frozen validators, rejects missing/empty/oversized files and symlinks, and writes `mode: OFFLINE_EVIDENCE_ONLY`, `provenance_verification: NOT_CHECKED_OFFLINE`, `dataset_execution: NOT_RUN`. This mode works without GitHub artifact downloads but does not replace live CI provenance or authorize full-scale execution. CI now replays both modes from the original artifacts. Preserve the frozen source checkout and tooling commit separately. No hardware execution or security approval claimed.

## Closure 62 — retained bundle hardware path with live provenance

Closure 61 online and offline evidence verification passed (run 48691311977). Use `--retained-evidence /path/to/extracted/bundle` with either `--verify-only` or `--dedicated-disposable-host` to avoid re-downloading artifact payloads. The runner stages only the ten expected files in the new output directory, verifies all pinned bytes, checks the exact successful workflow/jobs and both pinned artifact IDs before and after staging. Expired artifact metadata is allowed; missing/deleted metadata, reruns, changed identity or unavailable GitHub remain blockers. Report `LIVE_GITHUB_PINNED_RETAINED_PASS`, not offline approval. The independent reviewer supports the same option, using an independently retained bundle separate from the hardware submission. Fully offline mode still cannot execute hardware tests. CI exercises retained mode without executing Docker. Unit tests cover expired metadata, missing artifacts and exclusive staging. No hardware execution or release approval is claimed.

## Closure 63 — independent native result review

Closure 62 all three evidence paths passed (run 48691701448). Native NVMe result review now uses the existing `runtime_native_acceptance.py` with `--review-result /path/to/native-evidence` instead of `--data-root` and `--dedicated-disposable-host`. Supply the frozen checkout, a separately retained approved policy, its independently approved SHA-256, and a new JSON output path. The reviewer replays the frozen native matrix and target validators, compares raw matrix hash, policy bytes, executable digests, case counts, storage identity, and cleanup evidence. Reject altered results and failed target checks. This validates content, not the hardware operator or source of the report. Native workload remains NOT_RUN; no new policy targets, storage changes, or image rebuild. Unit tests use synthetic wrapper fixtures, not actual benchmark results.

```sh
python3 -E -B tests/acceptance/runtime_native_acceptance.py \
  --candidate /path/to/frozen --review-result /path/to/native-evidence \
  --policy /path/to/independent/approved-policy.json \
  --policy-sha256 APPROVED_SHA256 --output /path/to/native-review.json
```

## Closure 64 — explicit native target diagnostics and fail-closed cleanup

Closure 63 contract and evidence replay passed (run 48691962773). Fix a native runner exit-status defect: if data-root cleanup failed only in the final check, the old wrapper could mark `complete: false` but still exit zero. Now the finalizer persists failure and raises; a missing/unreadable data directory also produces a failed report instead of silently losing evidence. Unknown files are not removed. After frozen matrix validation, compute per-case observed values versus all three approved thresholds (20 cases / 60 metric checks), retain diagnostics even when the frozen policy rejects a case, and keep the frozen policy authoritative. Reviewer independently reconstructs the diagnostics and requires explicit cleanup PASS. Synthetic tests exercise three distinct threshold misses, incomplete/duplicate coverage, leftover files and unavailable directories. No real NVMe measurements or thresholds are fabricated; hardware execution remains NOT_RUN.

## Closure 65 — single-snapshot result and policy validation

Closure 64 contract and three evidence verification paths passed (run 48692543002). Hardware and native reviewers previously parsed JSON and later re-read the file for SHA-256. A changing file could make the reported digest refer to different bytes than those validated. The new bounded regular-file snapshot returns parsed content and digest from the same byte sequence. It rejects final symlinks, nonregular files (including FIFOs), empty/oversized files, detectable modification during reading, duplicate JSON keys at any nesting level, nonfinite numbers and non-object roots. Native policy bytes are also parsed strictly. Full-scale and NVMe execution wrappers use the same snapshot for raw result validation and hash. Docker resource review requires exact canonical inventories, rejecting malformed names and duplicates. Regression tests exercise ambiguous JSON even when its digest matches a submitted wrapper, and verify snapshot hash stability. This is content hardening, not protection against an adversarial host or cryptographic attestation. No change to the frozen candidate, producer or soak; dedicated hardware and manual approvals still required.

## Closure 66 — native workload process lifecycle

Closure 65 full functional CI and acceptance contract/evidence CI passed (runs 48692786983 and 48692786774). Native matrix execution previously used subprocess.run with a four-hour timeout, which kills only the direct Python child and may leave inherited Redis/RustCache/build descendants alive. Run it in a fresh Linux session, observe leader exit without reaping, reject live group members after leader exit, and on timeout/error/interruption send TERM followed by bounded grace and KILL before reaping the leader. Never signal unrelated process groups. Regression tests launch real disposable Python processes, exercise timeout with TERM ignored, normal exit, nonzero exit, and successful leader with surviving child. This covers inherited process groups, not descendants deliberately escaping sessions, host crashes, or hard-killed supervisors. Docker workload cleanup remains separately checked. No NVMe hardware execution or release approval claimed.

## Closure 67 — native supervisor signal handling and bounded termination verification

Closure 66 contract and all evidence replay jobs passed (run 48696284426). During the native workload, install temporary SIGTERM/SIGINT handlers that record cancellation, then route it through group cleanup rather than allow the supervisor to terminate before cleanup. Restore the original handlers afterwards. Preserve the unreaped group leader during signalling, use bounded TERM/KILL escalation, and verify no live inherited group members remain after KILL. A failed verification cannot produce PASS. New real-process regression sends SIGTERM to the supervisor while its child group is active, checks cancellation, handler restoration, termination of inherited descendants, and survival of an unrelated process. The signal-handling scope is only the active native workload, not all preflight/finalization; SIGKILL, host crash, escaped sessions and uninterruptible kernel waits remain limitations. No actual hardware benchmark or approval is claimed.
