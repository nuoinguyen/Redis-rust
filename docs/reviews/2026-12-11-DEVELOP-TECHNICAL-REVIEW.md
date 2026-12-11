# RustCache — Technical review evidence

- Review ID: RC-REV-20261211-001
- Date: 2026-12-11 (Asia/Bangkok)
- Reviewed repository: `nuoinguyen/Redis-rust`
- Reviewed branch: `develop`
- Reviewed commit: `6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6`
- Frozen candidate: `35d710d4a53c34646289c64409b2dcb59369ce89`
- Reviewer: ChatGPT, automated technical/documentary review via GitHub connector; not a named human reviewer or formal PR approval.
- Decision: **CHANGES_REQUESTED / LOCAL_ACCEPTANCE_PENDING / PRODUCTION_BLOCKED**
- Release authorized: **false**.

## 1. Method and scope

Read selected source files at the exact reviewed SHA, inspect the integrated diff file inventory, inspect GitHub workflow/job conclusions and historical evidence, and compare against the existing acceptance runbook and local handover plan. This is a targeted technical review, not exhaustive line-by-line review of all Rust modules, a fresh SAST/DAST run, a pentest, a hardware benchmark, or a new local execution. CI evidence is historical and scoped to its own SHA/image. No source changes or approvals are performed by this review. No PR review was found in the GitHub search at review time. Teo/GitLab did not locate this repository; this record is not a claim that Teo executed a review.

## 2. Evidence register

| Evidence | Subject | Observed outcome |
|---|---|---|
| [48705708065](https://github.com/nuoinguyen/Redis-rust/actions/runs/48705708065) | Integrated develop SHA above | Rust MVP CI success; build, workspace tests, differential, backup, recovery, scaled memory and exact-SHA evidence validation passed |
| [48696899237](https://github.com/nuoinguyen/Redis-rust/actions/runs/48696899237) | Tooling ancestor 6107c66fb669ce5a4702b9301d65e43bae7b3258 | Three contract self-tests and online/offline/retained replay passed; not hardware execution |
| [48580141055](https://github.com/nuoinguyen/Redis-rust/actions/runs/48580141055) | Frozen source candidate audit | RustSec and upstream signature jobs success; image job failure at actual image build/harden/scan step; audited-soak and consolidation jobs success do not waive image gate |
| [48685831645](https://github.com/nuoinguyen/Redis-rust/actions/runs/48685831645) | Physical experiment d498fa54ae75cb18ae1dd152cbd1865caf769adb | Observe and physical-soak jobs success; producer artifact 16475115005, soak artifact 16476750364 |
| [48707965836](https://github.com/nuoinguyen/Redis-rust/actions/runs/48707965836) | Branch cleanup | Success; develop and master retained |

Physical experiment image: `sha256:0f86ff3ee5363b1dac15b74f6a555a390cd797eaaa9bba4da350aeeeeef2b627`. Derived raw scan SHA256: `8ed293aededdfe4cd71b9a2e1564d39050089c6787e9367a96889a7dffa34714`. Historical paired scan: 40 -> 26 findings (13 MEDIUM, 10 LOW, 3 UNKNOWN, zero HIGH/CRITICAL); not an approval. Historical 30-minute soak: 2,844,891 operations, 1800.008 seconds, peak 197,238,784 bytes, zero swap/OOM, 77/77 recovery. These numbers are retained historical evidence from the handover/runbook, not new measurements or a fresh scan in this review.

## 3. Targeted source review

| Area | Source at reviewed SHA | Assessment |
|---|---|---|
| Protocol | [protocol/src/lib.rs L4-L5,L130-L155](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-protocol/src/lib.rs#L130-L155) | Frame/argument bounds and checked length arithmetic present; RESP2 subset only. CI differential passed. |
| Network | [network/src/lib.rs L89-L194](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-network/src/lib.rs#L89-L194) | Bounded receive, active-request lease, frame/response deadlines, auth gate, per-connection failure counter. Plain TCP trust boundary requires deployment controls. |
| Auth/config | [security/src/lib.rs L3-L9](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-security/src/lib.rs#L3-L9), [config/src/lib.rs L101-L136](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-config/src/lib.rs#L101-L136) | Constant-time equality primitive, bounded candidate length, password required for nonloopback, metrics loopback; not TLS or global rate limiting. |
| Hybrid storage | [hybrid/src/lib.rs L15-L25](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-hybrid/src/lib.rs#L15-L25), [L706-L742](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-hybrid/src/lib.rs#L706-L742) | Writer guard and targeted unwind/pressure regressions present. No claim of exhaustive race analysis. |
| V2 disk | [experimental_v2.rs L176-L225](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-disk/src/experimental_v2.rs#L176-L225), [L1201-L1355](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-disk/src/experimental_v2.rs#L1201-L1355) | Poisoned transaction checks; staged quota, expiry and chunk lifecycle regression functions present. CI passes; physical durability not established. |
| Hardened deployment | [docker-compose.hardened.yml L5-L42](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/deploy/docker-compose.hardened.yml#L5-L42) | Nonroot UID, read-only root, local port bind, password file, dropped caps, no-new-privileges and bounded resources. |
| Security tests | [tests/security/suite.py L86-L135](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/tests/security/suite.py#L86-L135) | Authentication failure, secret/config rejection and INFO non-disclosure assertions present; smoke CI passed. |
| Acceptance | [full_scale.py L10-L17](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/tests/acceptance/full_scale.py#L10-L17), [runtime_native_acceptance.py L15-L64](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/tests/acceptance/runtime_native_acceptance.py#L15-L64) | Fixed official profile and policy/runner contracts exist; contract tests are not physical measurements. |
| Release | [v2_release_gate.py L280-L293](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/tests/acceptance/v2_release_gate.py#L280-L293) | Review-required state and release_authorized=false preserved. |

## 4. Open findings and required closure evidence

Priority P0/P1 refers to project acceptance priority, not a CVSS rating. No new confirmed exploitable vulnerability is claimed from this limited source review.

| ID | Priority / status | Finding | Closure evidence |
|---|---|---|---|
| RC-R01 | P1 OPEN, confirmed configuration gap | [Hardware contract workflow L2-L4](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/.github/workflows/v2-physical-hardware-contract.yml#L2-L4) only triggers a deleted branch; develop CI does not run this separate workflow. | Enable suitable develop trigger and run all three self-tests and provenance replays on new exact SHA. Preserve original historical pins. |
| RC-R02 | P1 OPEN, confirmed configuration gap | [V2 security workflow L2-L11](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/.github/workflows/v2-security.yml#L2-L11) automatic push triggers target deleted branches, and signature job condition targets deleted branch. Manual dispatch exists, but no current develop exact-SHA security success was demonstrated. | Define deliberate develop/candidate security trigger and signature applicability, audit actual candidate, retain scan, identity and job evidence. Do not rerun/repin historical producer. |
| RC-R03 | P0 BLOCKED, security release gate | Original image audit failed. Separate filtered physical image has 26 outstanding findings, zero HIGH/CRITICAL in historical paired scan. No independent risk decisions recorded. | Review each package/advisory pair, applicability, fix state, mitigation and signed/authorized decision for chosen exact image; fresh candidate audit as needed. No blanket waiver. |
| RC-R04 | P0 OPEN, local acceptance | No verified local host preflight, adaptive orchestration or actual progressive run on user's 16GB/100GB machine. Existing dataset workload is reusable. | Implement local plan, bounded resource checks, safe cleanup, strict raw validation; actual L0 and eligible progressive runs, raw hashes and logs. Skips explicit. |
| RC-R05 | P0 BLOCKED_RESOURCE, production only | [full_scale.py L10-L15](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/tests/acceptance/full_scale.py#L10-L15) fixes 20 GiB / 2 GiB and 100.25 GiB free floor; native matrix requires eligible direct NVMe and approved policy. Neither run is available. | Official independent full-scale and NVMe results; approved policy hash, correct candidate identity, cleanup and reviewer validation. Do not lower gates for local. |
| RC-R06 | P1 OPEN, deployment boundary | [server/src/main.rs L121-L137](https://github.com/nuoinguyen/Redis-rust/blob/6dfbdefcb07dccf0d368003d87b0d299e8ebe6b6/crates/rustcache-server/src/main.rs#L121-L137) and network source use TCP directly; auth retry counter is per connection. Hardened compose limits exposure to loopback. Public/untrusted network deployment cannot rely on AUTH alone for transport confidentiality or cross-connection throttling. | Document and verify isolated trusted-network deployment; for remote exposure require approved encrypted transport and rate limiting at trusted boundary. Not an instruction to expand MVP protocol scope. |
| RC-R07 | P1 OPEN, assurance gap | No comprehensive independent human source review, coverage report or SAST/DAST evidence confirmed. No formal reviewer approval found. | Named reviewer independently reviews exact SHA/diff and findings; record actual test/security scope and decision, not self-issued approval. |

## 5. Five-dimension disposition

| Dimension | Verdict | Rationale |
|---|---|---|
| Code | PARTIAL / core implemented | Core source present and CI tested; local adaptive tooling remaining. |
| Testing | PASS_DEVELOPMENT / PARTIAL overall | Integrated functional CI passed; contract evidence belongs to ancestor; local and official hardware tests missing. |
| Acceptance | PARTIAL | Scaled and historical soak evidence; local acceptance and production gates incomplete. |
| Security | REVIEW_REQUIRED | RustSec pass at frozen SHA; original image gate failed, physical image findings awaiting review; current develop audit unconfirmed. |
| Review | AUTOMATED_TECHNICAL_REVIEW_RECORDED | This targeted review is recorded for exact SHA; human independent approval pending. |

## 6. Follow-up for Codex / project owner

First address RC-R01 and RC-R04; retain a baseline before optimizing core. RC-R02 and RC-R03 can progress independently without paid infrastructure; schedule security only on eligible standard runner or local tool with approval and record exact image identity. RC-R06 is a deployment boundary decision, not automatic backlog expansion. RC-R05 remains deferred for insufficient resources; RC-R07 requires a separate reviewer. Re-review new source commits and attach fresh CI/raw evidence to each finding before closure. Keep master unchanged, no automatic merge/release and no paid infrastructure.

This record is review evidence, not final release acceptance. An evidence-only commit containing this document does not transfer the reviewed SHA's CI, security or review results to a new code candidate. Any later code change requires its own review. Do not mark findings resolved without actual evidence.
