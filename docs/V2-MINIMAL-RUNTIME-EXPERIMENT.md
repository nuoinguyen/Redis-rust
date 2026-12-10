# Experimental reduced V2 runtime

Isolated branch experiment/v2-minimal-runtime from frozen baseline 89752f59c3bf602fb11e54d528321cd54b531c2e. Do not merge or deploy based on this experiment.

The baseline archive package metadata shows util-linux, bsdutils, ncurses-bin and perl-base are Essential, login is Protected. The runtime uses a separate upstream Distroless Debian 13 C/C++ debug-nonroot image instead of forcibly purging essential packages. Reference: https://github.com/GoogleContainerTools/distroless . Debug BusyBox is retained specifically for cat/stat/df telemetry; it is not the intended final production runtime. Preserve UID/GID 10001, private volume directory, executable entrypoint, format V2, and existing hardened Compose contract. The build stage is unchanged.

CI runs the existing full regression including scaled memory and mixed crash recovery. The security workflow scans the experimental recipe, runs hardened regression, retains the archive, and executes the audited soak when eligible. The additional comparison artifact reports actual package counts and findings versus the frozen baseline; it explicitly records whether advisory DB digests match. A count reduction is not evidence of exploitability or remediation. Trivy OS-only scan is insufficient for BusyBox or other files without package metadata; require independent component inventory and vulnerability review before any promotion. Base tag remains mutable; establish digest pinning and upstream signature verification before any release. No changes to the frozen acceptance branch or V1.

If build, BusyBox telemetry semantics, volume ownership, scan, or recovery fails, reject the variant. Do not relax existing acceptance requirements to make it pass.

## Closure 32: exact archive component evidence

First experimental audit (60f22e0) successfully built and passed hardened runtime. Using the same Trivy DB SHA-256 as the frozen baseline: 14 vs 78 OS packages, 40 vs 184 findings, 0 vs 46 HIGH, 0 CRITICAL for both. Retained gzip archive 13,486,995 bytes. Static archive inspection independently verified all 24 layer digests; BusyBox embedded version 1.37.0, SHA-256 6203589853db19ddb3ee95feaa707b73e1037d022379765a6ca973fc341b4672, with cat/stat/df symlinks. This is not an advisory coverage claim. Runtime comparison now includes static archive layer verification, BusyBox hash/version and telemetry symlink inventory plus explicit non-dpkg review PENDING. The release gate is unchanged and OS findings still REVIEW_REQUIRED. No production promotion.

## Closure 33 — shell-independent telemetry, stage 1

Add Linux V2-only local `--runtime-probe` with four fixed operations (memory, disk, io, pid1-status). Runs before configuration loading or Tokio runtime startup; never opens the database or a network listener. Reads bounded fixed proc/cgroup paths, validates mandatory OOM counters, uses checked statvfs/metadata arithmetic for allocated and available bytes. V2 dataset, mixed stress and hardened Compose tests use it instead of cat/stat/df; V1 runner stays unchanged. Keep debug runtime in this batch until full regression proves the new probe. Add feature-specific unit tests; no new external crate version (existing libc workspace dependency). Next batch may remove BusyBox only after evidence passes. Probe is local diagnostic CLI, not remote API; no arbitrary path support.
