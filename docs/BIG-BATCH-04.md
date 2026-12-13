# Batch 04 — storage admission and observability

Implements opt-in atomic allkeys storage-order eviction, soft physical file high-water rejection, loopback Prometheus endpoint and an opt-in benchmark driver. Adds tests for eviction rollback, cache invalidation and metrics. Defaults preserve existing noeviction behavior. Actual hard file quota, compaction, hard RSS budget, scalable eviction and comparative NVMe benchmark remain open. CI and benchmark outcomes must be recorded against the final commit.
