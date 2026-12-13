# V2 final acceptance runbook

## Freeze the candidate

Use the full 40-character SHA on acceptance/full-scale-bb30, not a moving branch name. Freeze feature changes during acceptance; fix only evidenced defects, then restart exact-SHA gates. The V1 production candidate is separate. Do not merge master or deploy production.

Functional CI and security workflow run independently. Security includes a hardened runtime scan, retained archive, and isolated 30-minute soak on that archive. REVIEW_REQUIRED remains blocking. The unified collector is diagnostic: a successful job is not a release authorization.

## Collect evidence on a dedicated Linux host

Prerequisites: Git, GitHub CLI authenticated for repository read access, Docker with cgroup v2, Python, Rust toolchain, Redis reference server. Full-scale test requires at least 100 GiB + 256 MiB free on the disposable Docker volume filesystem. Native benchmark requires >=8 available CPUs, >=30 GiB OS-reported RAM, direct PCIe NVMe with ext4/xfs, and sufficient free space. Do not use a production host or production data.

Set SHA, SECURITY_RUN and CI_RUN to verified exact candidate and run IDs from the repository. Check workflow identity, repository, head SHA and job conclusions before trusting downloads. Use a new evidence directory outside the source checkout. Download the security artifacts before expiration (retained image artifact: 14 days). Do not execute untrusted archives.

```sh
export REPO=nuoinguyen/Redis-rust
export SHA=FULL_40_CHARACTER_CANDIDATE_SHA
export SECURITY_RUN=EXACT_SECURITY_RUN_ID
export CI_RUN=EXACT_FUNCTIONAL_RUN_ID
export EVIDENCE=/path/to/new/evidence-directory

git checkout --detach "$SHA"
test "$(git rev-parse HEAD)" = "$SHA"
test -z "$(git status --porcelain)"
mkdir "$EVIDENCE"
gh run download "$SECURITY_RUN" --repo "$REPO" -n v2-image-audit-evidence -D "$EVIDENCE/image"
gh run download "$SECURITY_RUN" --repo "$REPO" -n v2-rustsec-evidence -D "$EVIDENCE/dependency"
gh run download "$SECURITY_RUN" --repo "$REPO" -n v2-soak-evidence -D "$EVIDENCE/soak"
for artifact in v2-runtime-evidence v2-hardened-runtime-evidence v2-dataset-stress-evidence v2-ambiguous-ack-evidence v2-mixed-stress-evidence; do
  gh run download "$CI_RUN" --repo "$REPO" -n "$artifact" -D "$EVIDENCE/development"
done
```

Use new output paths. Run full-scale with the exact scanned archive, not a rebuilt tag:

```sh
python3 tests/acceptance/full_scale.py --sha "$SHA" --storage-format v2 \
  --audited-image "$EVIDENCE/image" --output "$EVIDENCE/full"
python3 tests/acceptance/nvme_matrix.py --sha "$SHA" --experimental-v2 \
  --data-root /path/to/dedicated-nvme --output "$EVIDENCE/nvme"
```

The native executable is built on the native host from the same SHA, not claimed byte-identical to the Docker binary. The default full-scale peak tolerance is zero; only apply an explicitly approved 0–4 MiB tolerance consistently in both runner and gate. Never increase limits to make an observed failure pass.

## Consolidate and review

The performance policy JSON must be approved independently before hardware measurements are evaluated; do not derive thresholds from the observed results. Without policy, the gate is PENDING. With the approved policy path:

```sh
python3 tests/acceptance/v2_release_gate.py --sha "$SHA" \
  --development "$EVIDENCE/development" --dependency "$EVIDENCE/dependency" \
  --image "$EVIDENCE/image" --soak "$EVIDENCE/soak/v2-soak-results.json" \
  --full-scale "$EVIDENCE/full" --nvme "$EVIDENCE/nvme/v2-nvme-matrix.json" \
  --policy /path/to/approved-policy.json --output "$EVIDENCE/final-content.json"
```

This command validates content only. Also obtain v2-unified-acceptance from the exact security workflow and independently review functional CI, raw soak lineage, backup/ENOSPC steps, scanner findings and provenance. If collection ran before functional CI finished, run the collector locally on the frozen checkout with the original security run ID and a new output path. Do not use results from another commit. Retain the original raw reports and archive.

Stop on FAIL, REVIEW_REQUIRED, BLOCKED, NOT_RUN or PENDING. A human reviewer must approve any release decision separately. No automated release authority is granted.
