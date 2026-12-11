# Local adaptive acceptance — stage 1

Development only. No release authorization. This stage implements advisory preflight and strict raw content validation, not automatic workload execution. Existing full-scale and NVMe gates are unchanged.

Run on the actual local machine from develop:

```sh
python3 -E -B tests/acceptance/test_runtime_local_acceptance.py
python3 -E -B tests/acceptance/runtime_local_acceptance.py preflight --host-path /path/to/actual/backing/filesystem --output /new/preflight.json
```

Without an actual Docker volume free-space observation every profile remains BLOCKED. After measuring disposable Docker volume free space independently, supply `--observed-volume-free-bytes N`. This is an operator observation, not automated proof; Unix socket does not prove daemon locality. Verify Docker context, host backing filesystem including Docker Desktop disk image, and image architecture independently. Minimum 20 GiB reserve, 4 Docker CPUs and 4 GiB VM memory. Plans are advisory, never launch containers. Recheck resource capacity and exclusive workload ownership immediately before execution. Do not prune existing resources.

Use the frozen workload and verified physical archive per V2-PHYSICAL-HARDWARE-ACCEPTANCE.md / Codex handover. For a new local raw result:

```sh
python3 -E -B tests/acceptance/runtime_local_acceptance.py validate --level L0 --raw /path/to/dataset.raw.json --output /new/validation.json
```

Zero tolerance default; explicitly supply only approved tolerance. RAW_CONTENT_VALIDATED is not local acceptance: cleanup, live provenance, actual hardware and image loading must be separately verified. Synthetic tests exercise L0-L4 profile contracts, storage boundaries and malformed reports. No workload is executed in those tests. Future work: actual volume probe, bounded scheduler, per-case inventory and end-to-end local acceptance. RC-R01 workflow is redirected to develop for relevant changes; RC-R04 remains open pending local execution and orchestration.
