# BB10 — incremental protocol and reproducible builds

Incremental parser avoids reparsing completed arguments on fragmented TCP input. Large responses use shared Bytes segments and bounded scatter/gather writes. Unit tests cover byte-wise fragmentation, pipelining, shared pointer retention and partial writes. Request payload copying remains intentional until storage ownership accounting is designed. Cargo.lock is extracted from completed CI 48498086214 (commit b26c6b2), not manually fabricated. Docker and CI use locked dependencies. Benchmark and actual resource acceptance remain open.

Follow-up: CI executes container runtime/persistence/segmented reply test under 256 MiB configured memory and isolated 64 MiB tmpfs ENOSPC recovery. Both are mandatory workflow steps; record actual outcomes. No 20 GiB dataset or NVMe benchmark result claimed.
