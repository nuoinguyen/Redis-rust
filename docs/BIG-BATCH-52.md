# BB52 — V2 cgroup memory acceptance

A separate experimental Docker image supports explicit V2 initialization on a disposable anonymous volume. The shared dataset runner checks actual cgroup v2 memory.max, memory.swap.max=0, memory.current/peak, OOM events, exact acknowledged records, logical quota, server format, restart recovery and offline integrity. V2 CLI exposes format and configured page cache for the offline gate. Reports are atomically replaced. CI adds an isolated 320 MiB / 256 MiB V2 case with explicit 4 MiB transient tolerance; V1 evidence and default Docker image remain unchanged.

Full-scale on a dedicated Linux Docker cgroup-v2 host, exact trusted SHA, at least 100 GiB + 256 MiB free on the volume filesystem:

```sh
python3 tests/acceptance/full_scale.py --storage-format v2 --sha FULL_40_HEX_SHA --output /new/evidence-directory
```

20 GiB high-entropy payload, 2 GiB memory, zero swap, four concurrent verification clients, 64 MiB page cache, 128 MiB L1, no eviction. The existing stress writer is sequential; concurrent read verification runs after restart. Default peak tolerance is zero; explicit 0–4 MiB only. Actual kernel memory accounting includes filesystem cache, unlike RSS. Full-scale run is NOT executed by ordinary CI, and scaled results must not be promoted to production acceptance. No physical NVMe or power-loss claim. The dedicated host and completed exact-SHA evidence remain required.
