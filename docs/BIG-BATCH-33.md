# BB33 — unified release evidence gate

BB32 tooling CI 48534910565 all steps passed, including native comparison regression and storage evidence. Candidate 7c5a1b2 remains unchanged; CI 48528003046 and same-SHA soak 48528003023 passed.

release_gate.py validates trusted artifacts from exact candidate, not tooling SHA. Four independent content gates: development/storage (seven raw artifacts and hashes), same-SHA soak, full-scale raw report plus wrapper digest/image ID, NVMe 12-case default matrix. Reconstructs expected deterministic read/write/hot class counts, validates latency coverage, throughput arithmetic, process counter deltas, all recovered records and RustCache write/read accounting. Rejects malformed, partial, stale and duplicate cases. Strict default full-scale peak tolerance, explicit 0–4 MiB allowed. No arbitrary performance thresholds: externally agreed policy must cover each case and define min_ops_per_sec and max_p99_ms, with candidate_sha, schema=1 and policy_id. Policy content is not approval or provenance. Hot-key/other-key latency is not cache-hit/physical disk latency. Storage amplification, dependency advisories, workflow provenance and manual approval remain separate; release_authorized is always false.

```sh
python3 tests/acceptance/release_gate.py --sha FULL_CANDIDATE_SHA \
  --development /path/to/candidate-ci-artifacts --soak /path/to/soak/mixed-stress-results.json \
  --full-scale /path/to/full-scale-evidence --nvme /path/to/nvme-matrix.json \
  --policy /path/to/agreed-targets.json --output /path/to/new-release-evidence.json
```

Omit policy to report PENDING. Exit 1 for missing/failing technical evidence, no merge or deployment side effects. CI runs synthetic contract regressions only; no hardware claim. Actual 20 GiB/NVMe not yet run. Security review still requires up-to-date dependency advisory scan and review of configuration/TLS exposure and operational limits; no vulnerability-free claim.