# BB30 — separate full-scale acceptance tooling

Candidate 7c5a1b2ee6fd1d3cf6e7f3867362391cd56d8c86: CI 48528003046 passed; exact candidate soak 48528003023 running at observation. Preserve develop and candidate while building this tooling on acceptance/full-scale-bb30. No production source or storage format changes.

Run on a dedicated Linux Docker host with cgroup v2 and at least 100 GiB + 256 MiB free on the disposable volume filesystem (candidate preflight remains authoritative). From tooling branch checkout:

```sh
python3 tests/acceptance/full_scale.py --repo . --sha 7c5a1b2ee6fd1d3cf6e7f3867362391cd56d8c86 --output /path/to/new-evidence-directory
```

Creates detached exact-SHA worktree and uniquely tagged image, records immutable image ID and revision label, uses candidate's own stress test with 20,480 SHAKE256 1 MiB records, 2 GiB memory/no swap, four clients, page 64 MiB and L1 128 MiB. Plan 392 MiB is only application reservation estimate. Default strict peak; explicit --peak-tolerance-mib 4 is separately recorded. Verify every record, 80 write checkpoints, latency count, memory events, offline integrity and quota. Record raw SHA256, build/dataset logs and observed Docker inventory; no claim of independent provenance or NVMe hardware identity from inventory. No existing database, production endpoint, or automatic merge. Clean up only own unique image tag and detached worktree. Unit fixtures test evidence validation, not real hardware execution. Full-scale and NVMe remain NOT_RUN until actual dedicated-host evidence.
BB31 extends the separate tooling branch with native NVMe comparative benchmark; see BIG-BATCH-31.md. Candidate remains unchanged; native comparison is separate from capped full-scale gate.
