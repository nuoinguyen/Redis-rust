# Closure 44 — live library observation

Independent experiment, based on frozen 35d710d4a53c34646289c64409b2dcb59369ce89. No changes to candidate, no new image build. Verify retained audit run 48580141055, image config and layers; sample executable mappings using the actual mixed workload runner at startup, periodically, pre-kill and post-restart. Require container/process identity, mapping device and inode, exact archive ELF hash. Runs with root on isolated GitHub runner solely for proc inspection. This is finite sampling, not exhaustive tracing or proof that any advisory is irrelevant. Release remains unauthorized. No production data or endpoint.

## Closure 45 — evidence export repair

Run 48680215317: observer step succeeded, mixed workload 104265 operations in 65.01145649 seconds, 77 verified records, zero OOM kills; artifact upload failed with EACCES on the root-owned 0700 directory. Export only expected regular JSON files to a private runner-owned 0700 directory, files 0600, with byte comparison; preserve failure status and do not recursively relax privileged output permissions. Bind samples one-to-one to frozen runner accounting phases, require monotonic time and unchanged process identity until recovery, and recheck both file-backed and anonymous executable mapping counts. Unit tests cover missing checkpoints and process identity drift. No changes to frozen candidate.

## Closure 46 — live observation to package advisory correlation

Closure 45 actual retained-image workload and evidence export succeeded (run 48680594470, artifact 16471561721). Add deterministic per-file and per-advisory correlation against scanner InstalledFiles and exact package IDs, validate scan and workload digests, phase coverage, observed ELF hashes and scan counts. Keep unmapped files explicit and all findings PENDING even if no file from that package appeared in sampled mappings. Publish advisory-review.json and bind its SHA-256 in the runtime observation report. No CVE suppression, package removal or candidate change.
