# BB50 — integrated runtime hardening

V2 initialization uses owner-only permissions on Unix. V2 open rejects non-regular paths (including symlinks). Deployment paths must be trusted. INFO and Prometheus expose storage_format_version (1 or 2) and storage_chunk_bytes (0 for V1). Request lease cleanup explicitly drops reply ownership before releasing the memory slot. No hard RSS guarantee.

The scaled V2 CI harness additionally checks startup rejection on incompatible files with both new and default binaries, owner-only file permissions, concurrent grouped SET and restart, both eviction policies with quota and failed-admission preservation, and pressure hysteresis with diagnostics/deletion/recovery. These are process-level checks; no production release or NVMe/power-loss acceptance is implied.
