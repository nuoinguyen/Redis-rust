# Final closure — V2 security evidence

Use the actual experimental Dockerfile.v2, never the V1 image scan as proof of V2. The existing image audit runner now supports --storage-format v2, binds the archive environment and exact image identity, and exercises the same built image through hardened Compose before scanning. The separate scaled V2 gate now requires hardened runtime evidence (UID 10001, read-only root, secret mount, loopback, 2 GiB/no swap configuration and restart). The V1 path stays default.

On a trusted clean checkout and with verified scanner binaries installed:

```sh
python3 tests/acceptance/dependency_audit.py --candidate . --sha FULL_SHA --output /new/rustsec
python3 tests/acceptance/image_audit.py --candidate . --sha FULL_SHA --storage-format v2 --scanner /trusted/trivy --output /new/v2-image-audit
```

Use the original candidate image, not a patched variant, for candidate evidence. Any findings need independent review. Scan scope is OS packages and RustSec separately; neither proves absence of vulnerabilities. No release authorization; hardware, soak and approval remain separate.

## Closure 02 — security workflow and gate

The dedicated v2-security workflow audits its own exact SHA, not the fixed legacy V1 candidate. Both jobs are read-only with respect to the repository, and findings are not suppressed. Automatic runs are limited to the experimental branch and audit/build/runtime paths; manually dispatch the workflow at the final candidate ref for other changes. The V2 content gate accepts --dependency DIR and --image DIR, revalidates raw scan output, checks hashes, image/format/runtime identity and lockfile consistency. Findings produce REVIEW_REQUIRED and prevent technical content completeness. Scaled CI remains independent of external security evidence. Trusted CI provenance and human review are still mandatory; a content check does not verify signatures or authorize release. The actual image tested and scanned is identified by its image ID, not merely a mutable Docker tag. No automatic promotion.

## Closure 03 — actual candidate OS remediation

Baseline security run 48557862532, image job 149191874119, candidate 467a6d51547819378f9c2a6dee3e865163e0acbb: build, hardened runtime and scan completed; 88 OS packages, 255 package-vulnerability findings (UNKNOWN 16, LOW 99, MEDIUM 115, HIGH 24, CRITICAL 1). The scanner returned REVIEW_REQUIRED, not a scanner execution error. Findings are package/advisory pairs, not necessarily unique vulnerabilities or demonstrated application exploitability. Examples with fixed versions included libc6, libpam, util-linux, libzstd1 and zlib1g; the reported zlib1g critical advisory had no Debian 12 fix. No finding was suppressed.

Change the actual V2 runtime recipe to Debian Trixie slim plus apt security/package upgrades during build; retain the Bookworm Rust builder for compatibility and leave the legacy V1 Dockerfile untouched. This is a remediation attempt, not proof that the new image is free of findings. Audit detects the actual original runtime base and rebuilds V2 with --pull --no-cache, runs hardened runtime on the same image and rescans it. Base tags and apt repositories are mutable, so image ID and evidence are specific to each build; promote only an independently reviewed immutable image digest, never a rebuild from a mutable tag. Recheck full CI and compare the new scan before declaring remediation. Remaining findings remain REVIEW_REQUIRED.

## Closure 04 — regression repair

CI 48558275164 and security image job 149193325270 failed before image build because of a Python syntax error in the runtime recipe parser introduced in Closure 03. Replace the parser with explicit token handling, preserve the supported literal Debian bases, and test whitespace, duplicate and unsupported stages. Move pure-Python syntax and acceptance tests ahead of expensive Rust compilation, and run audit unit tests before downloading Trivy. No security finding waived. RustSec on 467a6d5 passed; the patched Trixie image still needs its own scan and exact-SHA validation.

## Closure 05 — remove duplicated source tail

CI 48558699478 and security job 149194847923 failed at the early preflight: a duplicated old source tail remained after the first complete CLI entry point. Remove the entire duplicate suffix, not just the offending line. Add AST regression asserting unique module-level definitions and a single terminal CLI entry point. No changes to engine behavior, V2 Docker recipe, or release criteria. The repaired candidate still requires fresh CI and security results.

## Closure 06 — security triage and soak identity

Actual Trixie scan on 7ecab48, run 48559015308 job 149195943269: 78 OS packages; 183 package/advisory pairs (UNKNOWN 17, LOW 66, MEDIUM 54, HIGH 46, CRITICAL 0); scanner reports zero available fixes. Compared with Bookworm, total findings decreased 72 (28.2%), critical decreased 1 to 0, but high increased 24 to 46. No automatic suppression, risk acceptance or claim of exploitability. Retain Trixie pending independent advisory review; group advisory IDs with all affected packages, installed/fixed versions and statuses, and recompute triage from raw scan at the V2 gate. No finding is omitted or waived. Add exact-revision, immutable local image ID checks and fail-closed cleanup evidence to 30-minute soak; push on the soak workflow change triggers an isolated run for this SHA, manual dispatch remains available. This is not the scanned-image identity across different builds, nor hardware/power-loss proof. Subsequent source changes require fresh candidate evidence.

## Closure 06 — retain the scanned candidate

Trixie scan run 48559015308 / job 149195943269 on 7ecab48: hardened runtime and scan ran, 78 OS packages, 183 findings (UNKNOWN 17, LOW 66, MEDIUM 54, HIGH 46, CRITICAL 0); no fix versions reported. Prior Bookworm comparison: 255 findings, HIGH 24 and CRITICAL 1. Total dropped 28.2%, HIGH increased; no claim of overall security PASS. No suppression or speculative patch for advisories without a reported fixed version. Independent applicability review remains mandatory.

The original V2 audit can now retain the exact scanned Docker archive, gzip-compressed and verified against the pre-scan uncompressed SHA256. The dedicated V2 security workflow uploads that archive alongside the raw scan, even for REVIEW_REQUIRED (14-day retention). This is a quarantined evidence artifact, not a published release. Verify both compressed and uncompressed checksums before independent review. Do not deploy the retained image until explicit approval. The source SHA alone cannot identify an identical rebuild from mutable base tags or repositories. The current content gate remains report-only; independent verification of the retained archive is required before promotion.

## Closure 07 — serialize L1 admission with pressure and commit-failure invalidation

Review found a check-then-insert race: admission could observe low pressure, then insert after a concurrent high-pressure sweep. Add a shared/exclusive coordination gate around cache publication and pressure sampling/invalidation. Lock order remains shards -> writer -> cache admission; sampler acquires only the cache gate, never shards or writer. An insert before transition is swept, an insert after transition is refused. The uncertain-commit latch also prevents late promotion. Existing reads admitted before a commit failure may overlap it; no stronger in-flight cancellation guarantee is claimed. Add bounded V2 concurrency regression, pressure/recovery checks and durable integrity checks. No format changes. This is a new candidate; the running previous-SHA soak remains diagnostic and cannot authorize this commit.

## Closure 08 — fail closed on writer unwind

The writer gate previously rejected poisoned locks for future writers but did not latch uncertainty on a panic between durable commit and L1 publication. A different reader could still observe stale cache state. A WriterGuard now latches uncertainty during unwinding, before releasing the serialized writer gate. It performs only an atomic store, not fallible cache work, during panic. The existing admission and health checks reject subsequent reads, writes and late promotions; already in-flight operations may overlap the failure. Normal quota errors do not latch uncertainty. Deterministic V2 regression injects a panic after a committed replacement but before publication, asserts all subsequent storage operations fail closed, and verifies the durable new value after reopen. This is unwind fault injection, not power-loss proof. No automatic retry, repair or format change. The new candidate requires fresh CI and soak evidence.

## Closure 09 — request and group payload lifetime

CI 48560819503 failed compiling the V2 writer unwind regression because the inherent ExperimentalTransaction::stage shadows the storage Transaction trait. Use Transaction::stage explicitly. Network blocking work now owns arguments and request lease in one object, then returns a reply with that lease; a detached completed result cannot return the admission slot while it still retains response data. The connection retains its own lease through wire delivery. Group writes and byte permits are owned by one batch, with field drop order releasing payloads before the semaphore permits. Add a completed-blocking-reply admission regression. These are lifetime/accounting improvements, not a claim of total RSS bounds or automatic retry. Exact-SHA CI remains required.

## Closure 11 — bounded command and integer parsing

Use one shared stack-based ASCII normalization helper for command dispatch, COMMAND subcommands and SET options. Oversized tokens map to unsupported syntax without allocating proportional to their length. The RESP command limit remains 64 bytes. Validate canonical signed decimal input before the standard checked i64 parse, preserving previous round-trip semantics (reject leading zeros, plus sign, negative zero, whitespace and overflow). Reuse parsed expiry delta. Add boundary, binary-token, and differential parser tests against the previous integer implementation. This is an allocation-path improvement, not measured throughput. No Redis command expansion or storage changes.

## Closure 12 — borrowed single-entry group staging

Add Transaction::stage_entry with the same snapshot/poison/quota contract and optimized implementations for both existing backends. V1 reuses its existing two-pass mutation algorithm over borrowed entries; V2 reuses the existing chunk stage and sentinel guard. Group SET avoids allocating a single-entry BTreeMap and cloning its key per staged write; only final accepted keys are copied for cache publication, and disk-only mode does not populate a publication map. Queue-order quota rejection, duplicate last accepted value, TTL clearing and abort on error remain unchanged. Add V2 disk/hybrid regression and explicit poison/rollback test. This is an allocation-path optimization; no measured throughput or latency claim. V1 production candidate is not changed; the development branch still requires regression for both formats.

## Closure 13 — TTL index fail-closed and bounded header update

Expiry-only mutation now checks that the previous index row exists even on a no-op (V1), and rejects an already occupied destination index row in both formats before changing either index or header. V2 copies its validated header into a bounded 1040-byte stack buffer rather than allocating a Vec, preserving inline bytes and never rewriting chunk data. Add deliberate missing/orphan index injections, poisoned transaction rollback, exact payload and quota verification, and boundary cases for empty/inline/chunked values. These targeted checks are not a full online database integrity scan. No format or TTL semantics changes for valid data. No measured throughput claim.

## Closure 14 — online TTL cleanup single-pass deletion

Optimize the actual Backend/Transaction cleanup path, not only the offline experimental helper. V2 now checks each candidate against the current write snapshot, removes verified chunks and header/index directly, updates quota once per batch and returns sorted deleted keys. No intermediate mutation map or second projection pass. Stale candidates remove only their obsolete index, duplicates do not double-charge quota, and future candidates matching a renewed entry are preserved. A lowered quota cannot reject shrinking data. Missing/malformed chunk, missing index or quota underflow poisons the entire transaction; the caller cannot commit partial cleanup. Add online mixed candidate and corruption rollback regression. Retain the existing 4096 batch bound, lock order and disk format. No benchmark claim.

## Closure 15 — LFU counter and eviction candidate efficiency

Saturated approximate-LFU counters no longer perform redundant atomic RMW, and aging skips unchanged counters. Catch up whole elapsed 60-second intervals in one bounded sketch pass (8 halvings saturate at zero); preserve the interval remainder and claim each interval through CAS. Concurrent records remain approximate by design, not an exact snapshot. Reuse the worst candidate key buffer via BinaryHeap::peek_mut and preallocate the existing 256-candidate heap; no change to ranking, victim limits, lock order or transactional eviction. Add deterministic delayed-aging and concurrent saturation/interval claim tests. No benchmark claim; measured hit ratio and latency require workload evidence.

## Closure 16 — cold MGET promotion and ownership

Keep backend snapshot deduplication and wire payload accounting unchanged. In hybrid MGET, attempt L1 promotion at most once per distinct live cold key in the response; retain LFU access and hit/miss accounting per wire occurrence. Allocate Arc<Entry> only on actual L1 admission; disk-only and repeated cold responses move Bytes directly. A borrowed-key set is used only for multiple cold keys with L1 enabled. The l1_admission_skips metric now counts actual cold MGET admission attempts rather than duplicate occurrences; other accounting remains unchanged. Cache promotion still observes the shared admission gate, pressure, uncertain commit, TTL and entry-size limits. Add regression for repeated 4 MiB payload, wire rejection, LFU counts, one skipped admission, mixed missing/small keys and disk-only reopen. No format change or measured latency claim.

## Closure 17 — compaction content verification

The previous offline V2 compaction compared structural counts and logical charge only. Compare two independently seeded process-local fingerprints of the ordered keys, validated headers (including inline bytes and TTL), and verified chunk contents before and after compaction. Hash during the existing integrity traversal, with bounded memory and no extra traversal, while holding the exclusive database handle. Normal verify/inspect does not hash payloads. CLI reports content_verified=true only after successful comparison. This is an accidental-change check, not a cryptographic or portable digest; collisions remain possible, and a failed in-place compaction cannot restore the original database automatically. Keep verified backups. Test equal-length inline/chunk mutation and TTL change detection, and exact payload preservation across existing compaction regression. No new dependency or format change.

## Closure 18 — capacity sample identity guard

Record Unix device/inode identity observed when the store opens; validate metadata and bracket pathname-based filesystem capacity samples to detect ordinary replacement or rename of a live database path. Both physical high-water and recovery-reserve admission fail before staging a write when identity changes, and INFO cannot publish another file's size as the database size. Read/delete recovery behavior remains available through the existing open handle; when both guards are disabled ordinary writes retain their existing policy. No additional per-write syscall when both guards are disabled. This is a best-effort check, not an OS reservation, protection against adversarial rename races, or a guarantee that startup cannot race external file replacement. Non-Unix retains the existing unsupported reserve behavior. Regression replaces the path while V1 is open, checks SET/group/TTL/physical rejection and metrics, restores the path, verifies durable data and reopen. Shared implementation also applies to V2. No new dependency or format change.

## Closure 19 — mixed workload evidence schema 2

Capture per-worker completed-round snapshots and disk apparent/allocated/free bytes alongside periodic cgroup samples, plus before-kill disk accounting. Progress updates are synchronized and occur only after all nine commands of a round have completed. The V2 gate requires schema 2, four unique workers, at least eight rounds each, exact operations and deterministic final revision vectors, finite worker latency, monotonic progress and pre-restart peak, valid disk measurements and bounded sample gaps (90 seconds evidence coverage tolerance for nominal 30-second sampling). No invented throughput or disk growth threshold, and file allocation does not measure physical SSD writes. Older reports remain historical results but cannot satisfy the new exact-candidate gate. V1 evidence validation remains unchanged. Add malformed evidence regression fixtures. Full soak on the final SHA remains required.

## Closure 20 — exact scanned-image soak binding

Require an explicit candidate SHA and completed V2 security run. Verify source workflow identity, download retained image artifact, validate scan and archive hashes, load and verify image ID, layers and revision, then run schema-2 soak without rebuilding. The final gate compares image ID, scan and archive hashes. REVIEW_REQUIRED remains blocking; no risk acceptance. This is trusted CI content checking, not independent attestation. Dispatch only candidates containing this runner. No production deployment.

## Closure 21 — automatic audited-soak continuation

Add an isolated downstream job to the exact-SHA security workflow. Even when the image scan exits nonzero for REVIEW_REQUIRED, only a successful archive artifact upload and validated complete scan/retained archive can enable the soak job. The original image job still fails on findings; do not use continue-on-error or grant release approval. The downstream job downloads the same run's artifact, validates again and tests the exact loaded image. Automatic triggering now follows the existing security workflow trigger (one soak per eligible workflow run, including future qualifying pushes). Explicit manual soak remains available. Separate raw workload output from bound final evidence; publish complete only after identity and schema verification, and on failure publish complete=false without overwriting existing output. Add unit failure regression. No external hardware or production approval implied.

## Closure 22 — unified evidence collection

After security, RustSec and audited soak finish or are blocked, collect their same-run artifacts and select the newest push CI run for the exact candidate SHA from the trusted repository and workflow. Never fall back to older passing runs. Only completed successful functional CI supplies development artifacts and backup/ENOSPC step evidence. Consolidate validated content and source run IDs; missing downloads are explicitly recorded, pending functional CI stays pending, mismatched soak source fails. Upload only the consolidated report (not a duplicate retained image). The collector is diagnostic, never release authority. Full-scale and NVMe remain separate external gates. A pending functional run is not polled; rerun collection with the intended exact-candidate workflow if needed.

## Closure 23 — raw soak evidence lineage

Bind the exact raw workload JSON SHA-256 when producing the final soak report. Reject binding fields in raw data, reconstruct the final report independently from raw bytes and the security summary, compare every field with strict canonical JSON, and require a successful completed audited-soak job and workload step in the same security run before the collector can mark raw provenance PASS. Missing or inconsistent raw evidence and job failures cannot produce technical_content_complete. Preserve raw evidence for manual workflow too. Add tamper, failed job, wrong run and injected binding regression tests. This detects inconsistent artifacts from trusted CI, not malicious CI itself; it does not grant release approval. Existing earlier soak runs are historical and lack the new raw digest.
