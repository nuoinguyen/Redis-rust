# Closure 44 — live library observation

Independent experiment, based on frozen 35d710d4a53c34646289c64409b2dcb59369ce89. No changes to candidate, no new image build. Verify retained audit run 48580141055, image config and layers; sample executable mappings using the actual mixed workload runner at startup, periodically, pre-kill and post-restart. Require container/process identity, mapping device and inode, exact archive ELF hash. Runs with root on isolated GitHub runner solely for proc inspection. This is finite sampling, not exhaustive tracing or proof that any advisory is irrelevant. Release remains unauthorized. No production data or endpoint.

## Closure 45 — evidence export repair

Run 48680215317: observer step succeeded, mixed workload 104265 operations in 65.01145649 seconds, 77 verified records, zero OOM kills; artifact upload failed with EACCES on the root-owned 0700 directory. Export only expected regular JSON files to a private runner-owned 0700 directory, files 0600, with byte comparison; preserve failure status and do not recursively relax privileged output permissions. Bind samples one-to-one to frozen runner accounting phases, require monotonic time and unchanged process identity until recovery, and recheck both file-backed and anonymous executable mapping counts. Unit tests cover missing checkpoints and process identity drift. No changes to frozen candidate.

## Closure 46 — live observation to package advisory correlation

Closure 45 actual retained-image workload and evidence export succeeded (run 48680594470, artifact 16471561721). Add deterministic per-file and per-advisory correlation against scanner InstalledFiles and exact package IDs, validate scan and workload digests, phase coverage, observed ELF hashes and scan counts. Keep unmapped files explicit and all findings PENDING even if no file from that package appeared in sampled mappings. Publish advisory-review.json and bind its SHA-256 in the runtime observation report. No CVE suppression, package removal or candidate change.

## Closure 47 — package-removal feasibility plan

Closure 46 full observation and functional CI passed (48680992091, 48680991970); artifact 16472224005 confirms 17 observed-package and 23 unobserved-package findings, all PENDING. Limit the next experiment to libgomp1 and libstdc++6; keep gcc-14-base (required by protected libgcc-s1), libc6 and OpenSSL pending separate analysis. New planner validates final filesystem layers, exact package status identities, retained package dependency references, complete scanner/MD5 file ownership lists, SHA-256 of payloads, aliases and safe parent paths. Produces a review-only removal manifest and estimated payload delta, not a modified image or scan result. No package metadata is removed, no CVE is suppressed. Frozen candidate unchanged.

## Closure 48 — disposable whiteout image experiment

Closure 47 planner passed on the real audited archive (run 48684038609). Plan covers 2,990,174 regular payload bytes and 14 package findings. Reconstruct plan independently, add deterministic OCI whiteouts to the original layer chain, create a distinct image config and tag, load it, verify actual image identity and exported visible filesystem (all planned paths absent; retained package files and executable hashes unchanged), then exercise hardened, scaled and mixed recovery runners on exact derived image ID. Reject errors and clean disposable resources. Lower layers retain original payload, so this experiment does NOT shrink the distributed image or prove advisory remediation. No fresh scan yet. Frozen candidate and source code unchanged.

## Closure 49 — paired whiteout security rescan

Add pinned Trivy with the same checksum as the frozen security workflow. After compatibility regression, scan parent and derived archives with one freshly downloaded DB, disable updates, validate DB freshness and unchanged DB/metadata and archive digests before/after each scan, bind both image config IDs/layers and raw reports. Compare exact package IDs and retained advisory pairs/fields; reject unexpected delta, not just total counts. Explicitly record whether DB equals original audit DB; no need to recover an expired DB for a fair paired scan. Whiteouts leave original bytes in lower layers. No release authority, no vulnerability exception or change to frozen candidate. New unit tests cover unexpected retained finding disappearance, package addition and removal mismatch.
