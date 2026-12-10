# Acceptance report

Workspace migration source is not acceptance evidence. Record CI SHA, regression results, Docker, ENOSPC, memory peak, NVMe comparison and manual review. Current final MVP acceptance remains OPEN. See [ACCEPTANCE.md](ACCEPTANCE.md).

BB10 adds locked builds, protocol regressions, Docker runtime/restart and isolated ENOSPC CI gates. Record actual results from the associated workflow before marking PASS. No final release approval yet.

## BB10 verified baseline

Commit 503e3d762d16bd2641073e0a025cf70c6234245c, CI [48498938089](https://github.com/nuoinguyen/Redis-rust/actions/runs/48498938089): locked workspace tests, smoke, differential, release, Docker build/runtime and isolated ENOSPC all success. Job log reports cgroup_memory_peak_bytes=79335424 (256 MiB configured cap), acknowledged=27, failed=27, free_bytes=0, ENOSPC os error 28 and restart acknowledged-data integrity PASS. Scoped to small CI fixtures and tmpfs, not 20 GiB stress or hardware NVMe.
