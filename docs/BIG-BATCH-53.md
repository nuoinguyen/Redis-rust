# BB53 — experimental NVMe comparison and layout tuning

V2 chunk layout is configurable at creation/migration only using RUSTCACHE_V2_CHUNK_KB (60/120/240, default 60). Existing files use their persisted marker; no implicit re-chunking or automatic selection. Invalid creation settings fail before writing.

Dedicated Linux host, OS-reported direct PCIe NVMe ext4/xfs, >=8 available CPUs and approximately 32 GiB RAM. Exact SHA build, separate fresh case directories, no production paths. Example for multi-chunk 1 MiB values:

```sh
python3 tests/acceptance/nvme_matrix.py --experimental-v2 --sha FULL_40_HEX_SHA --data-root /dedicated-nvme/test --output /new/evidence-dir --keys 1024 --value-bytes 1048576 --operations 2048
```

Five engines compared with common hot80 and uniform workloads. Pipeline 1 for values above 64 KiB to avoid send/read deadlock. For smaller values, pipelines 1 and 16. Six independent V2 Hybrid uniform/p1 tuning cases: 60/120/240 KiB chunk x 16/64 MiB page cache. Verify configured page cache and persisted chunk size from server INFO, all responses and all records after restart. Record per-process CPU/RSS/HWM/I/O, latency percentiles, throughput, apparent/allocated file size, logical payload and acknowledged read/write bytes. Process I/O ratios are NOT physical flash write amplification; no device-level or power-loss claim. No hard RAM limit on this native benchmark.

The V2 report is v2-nvme-matrix.json, distinct from the existing 12-case V1 release evidence. Ordinary CI exercises six scaled tuning cases (256 KiB values), not NVMe hardware. No automatic tuning, no default change, no production promotion. Choose a layout only after repeatable workload-specific measurements.
