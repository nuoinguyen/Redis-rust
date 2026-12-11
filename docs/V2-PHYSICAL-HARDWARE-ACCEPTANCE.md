# Physical V2 hardware acceptance (experiment only)

Use this separate tooling branch, not the frozen server branch. The producer and
30-minute soak must first succeed in the same push workflow on
`experiment/v2-live-library-observation`. Obtain the exact source SHA and run ID
from that run. Do not use production data or a production host. Authenticate
`gh` for repository read and artifact download. Use a dedicated Linux host with
local Docker, cgroup v2, at least 4 CPUs, 4 GiB RAM and 100 GiB + 256 MiB free on
the disposable Docker volume filesystem. Native NVMe acceptance is separate.

```sh
git worktree add --detach /path/to/frozen 35d710d4a53c34646289c64409b2dcb59369ce89
python3 -B tests/acceptance/runtime_prune_full_scale.py \
  --candidate /path/to/frozen \
  --source-sha EXACT_EXPERIMENT_SHA --run-id EXACT_EXPERIMENT_RUN_ID \
  --output /path/to/new/evidence --dedicated-disposable-host
```

Default peak tolerance is zero; only use a previously approved explicit
0–4 MiB tolerance. The runner verifies the successful experiment run and both
job steps, downloads the original same-run artifacts, revalidates paired
scanner evidence, raw regression reports, retained archive and 1800-second
soak, then runs the frozen 20 GiB / 2 GiB dataset validator on that image ID.
No rebuilding. It retains raw and wrapper reports with artifact identifiers,
hashes and cleanup status. It never authorizes release. Any failure is a
blocker. Do not treat experimental data as official frozen-candidate evidence.

Closure 52 adds this manual hardware path without modifying or restarting
Closure 51's experiment workflow. No dedicated hardware run has been executed.
