# BB14 — transient request ownership

Reuse immutable slices of one completed frame instead of allocating each argument. Use generic borrowed multi-key contracts to avoid converting all arguments into vectors. Compact retained values and keys at storage/group/session boundaries to prevent backing allocation pinning. Existing payload limits, group admission, auth and atomicity remain unchanged. Tests cover pointer sharing, binary pipeline, cache retention isolation and duplicate key semantics. No full zero-copy or measured speedup claim. BB13 benchmark verified in acceptance-report.md; hardware stress remains open.

Follow-up: mandatory scaled dataset stress CI (320 MiB payload, 256 MiB cgroup memory, zero extra swap), cgroup v2 peak/events, full restart validation and evidence artifact. Same harness supports explicit 20 GiB/2 GiB run on an isolated host with sufficient disk. No result claimed until CI or manual execution completes.
