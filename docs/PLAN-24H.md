# Kế hoạch phát triển 24 giờ

Target: MVP_DEVELOPMENT_READY, not production-ready. Timebox starts at execution kickoff; no claim elapsed time or completion date. Baseline v0.1.3 already has implementation from batches 01–04. Prioritize closing remaining P0 and evidence; do not expand scope.

## Product scope
- Standalone Rust TCP server with RESP2, Redis client compatibility for string/key-value subset.
- Disk and hybrid modes, NVMe authoritative storage, bounded hot cache, TTL, atomic operations, logical quota, opt-in eviction, basic authentication, metrics and Docker.
- Resource control, recovery, differential compatibility, stress tests and fair benchmark.
- Memory mode, compression, advanced structures, RESP3, Pub/Sub, MULTI/EXEC, Lua, Streams, Cluster, Sentinel, replication and HA are outside 24h MVP.
- Full parity, hard memory/RAM and physical disk limits require evidence; no claim of 0 RAM or faster than Redis.

## Original 24h execution schedule
| Window | Deliverable | Gate |
|---|---|---|
| H0–H2 | Foundation, ADR, contracts, workspace | G1 scope/contracts |
| H2–H8 | TCP/RESP, storage foundation | server startup |
| H8–H12 | Commands, TTL, hybrid, atomicity | G2 feature completion |
| H12–H17 | Unified build, security/resource handling | G3 integration |
| H17–H20 | Differential, recovery, stress, benchmark | G4 evidence |
| H20–H23 | Repair/retest failed gates | G5 release candidate |
| H23–H24 | Manual review and release documentation | G6 development ready |

```mermaid
gantt
  title Relative 24-hour timebox (illustrative)
  dateFormat HH:mm
  axisFormat %H:%M
  section Design
  Foundation : 00:00, 2h
  section Parallel coding
  Network and protocol : 02:00, 6h
  Command core : 02:00, 8h
  Disk engine : 02:00, 8h
  Hybrid and lifecycle : 02:00, 10h
  QA test authoring : 02:00, 15h
  section Integration
  Unified build : 12:00, 5h
  Tests and benchmark : 17:00, 3h
  Repair and retest : 20:00, 3h
  Manual release review : 23:00, 1h
```

## Original 8 workstreams
| ID | Scope | Owner role | Dependency |
|---|---|---|---|
| 01 | Architecture / foundation / contracts | Tech Lead | none |
| 02 | Network and RESP | Backend A | 01 |
| 03 | Command and concurrency | Backend B | 01 |
| 04 | Disk and transaction | Storage | 01 |
| 05 | Hybrid and memory | Performance | 01, storage contract |
| 06 | TTL, security, quotas | Security/Backend | 01, storage contract |
| 07 | Test and benchmark | QA | 01; final integration |
| 08 | Integration and delivery | DevOps/Lead | 02–07 |

Roles represent planned ownership, not proof of independent agents running.

## Current closure strategy
Use BB05-A through D in BACKLOG.md. Focus on actual source changes; reuse libraries; no unrelated refactoring; group commits, avoid redundant CI during feature coding; run unified checks at integration. No self-approval as production evidence. Keep master unchanged. If a gate cannot run, label NOT_RUN/BLOCKED with reason and do not claim completion.

## Roadmap (after MVP, estimates only)
v0.2 data structures; v0.3 RESP3/PubSub/transactions; v0.4 adaptive tiering/compression; v0.5 replication/backup/ACL/TLS; v0.6 cluster/failover; v1.0 production hardening. Schedule depends on verified results and staffing.
