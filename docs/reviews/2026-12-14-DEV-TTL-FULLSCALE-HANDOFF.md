# Dev TTL derived image full-scale handoff

The original full_scale.py audited-image path is intentionally limited to original recipe evidence by v2_release_gate.image_security. Do not fabricate summary.json or relabel a derived image as original. This isolated harness adds --dev-physical-image for the pinned TTL candidate only. Verify compressed and uncompressed archive, raw scan, producer reports, existing same-image soak, loaded image ID/layers/source and nonroot user. Probe an actual disposable Docker volume before any full-scale workload. The official release gate remains unchanged. No waiver, no new source, no release approval. 

Run from this review branch on a dedicated Linux Docker host after artifact provenance verification:
```sh
python3 -E -B tests/acceptance/full_scale.py --sha b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c --storage-format v2 --dev-physical-image /path/to/verified/runtime-artifact --output /path/to/new/full-scale-evidence
```
Default tolerance remains zero; 20 GiB dataset, 2 GiB cgroup, >=100 GiB + 256 MiB free. Native gate still separate; 8 CPUs, 30 GiB RAM, direct PCIe NVMe ext4/xfs. Hosted workflow is preflight only: no full-scale dataset, no native or release acceptance. If space is blocked, stop; do not lower limits. Existing physical image artifact expires, retain verified bytes with owner.