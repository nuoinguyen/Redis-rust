# BB11 — adaptive eviction and storage boundaries

Rotating cyclic eviction window (4096 scanned, 256 candidates), process-keyed tie breaks, missing/expired reads excluded from frequency, impossible writes rejected early, scan metrics. Cursor is ephemeral and can advance on rejected writes; no exact global LFU or throughput claim. Disk owns read and logical-byte helpers. Tests cover >4096 rows, wrap, removed cursor, no duplicates and miss accounting. On-disk schema and transaction/lock ordering unchanged. CI required for the new commit. Prior resource acceptance evidence recorded in acceptance-report.md.

Follow-up: mandatory CI comparative small durable baseline (Redis AOF always, disk/hybrid/group RustCache), eight workload cases, raw JSON artifact, error/miss checks. No latency SLA on shared runners; full dataset benchmark remains open.

Repair: CI 48499629610 passed compilation/unit tests but failed LFU smoke on SET. Release quota projection table handles before the rotating disk visitor reopens the table in the same write transaction. Added direct integration-style storage unit regression and diagnostic assertion. New CI must verify the repair; previous failure remains recorded.
