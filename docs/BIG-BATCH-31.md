# BB31 — native NVMe comparison tooling

Candidate 7c5a1b2 unchanged, full CI 48528003046 passed and soak 48528003023 running at observation. BB30 tooling CI 48532839675 passed. Continue separate acceptance/full-scale-bb30 branch, no production source change.

Run on dedicated Linux host with >=8 available CPUs, approximately 32 GiB RAM, Redis server and Rust toolchain. Choose a directory on a direct ext4/XFS PCIe NVMe namespace; reject overlay, device mapper and ambiguous mappings. Kernel device number, mount, namespace, controller transport and actual test directory cross-check. OS evidence does not prove non-virtual physical hardware. No raw-device operations. Only unique temporary test directories removed.

```sh
python3 tests/acceptance/nvme_matrix.py --repo . --sha 7c5a1b2ee6fd1d3cf6e7f3867362391cd56d8c86 --data-root /mnt/nvme/bench --output /path/to/new-nvme-evidence
```

Default 1 GiB logical payload (16384 x 64 KiB), 8 clients, 32768 measured operations/case, 12 fresh cases: Redis AOF always, RustCache disk and hybrid (64 MiB page, 128 MiB L1, no group commit); hot80/95% read and uniform/50% read, pipeline 1/16. Every write changes bytes, every reply validated, full exact-state verification before and after clean restart. Seeded disjoint worker partitions. Process RSS/HWM, CPU ticks, I/O byte deltas, file allocated bytes and RustCache telemetry captured; native comparison deliberately does not impose cgroup cap, separate full-scale 2 GiB gate. Latency from batch send to observed reply, not server service time; hot-key class is not a proven cache hit and other-key reads are not necessarily physical disk I/O. No fixed performance PASS threshold until workload and targets approved; no claim of equivalent durability/power-loss model. Report records binary hash, exact candidate SHA and host data; CI regression runs six small real-process cases without hardware claims. Actual NVMe and 20 GiB remain NOT_RUN.
BB32 repair: CI 48533806816 failed on native server startup (exit 1); original server log was not printed, so root cause not proven. Preserve Redis executable basename, use existing known-good comparison flags, check live AOF/maxmemory config, print bounded diagnostic tail without masking original exception. Rerun required.
