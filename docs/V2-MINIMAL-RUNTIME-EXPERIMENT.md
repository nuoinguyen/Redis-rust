# Experimental reduced V2 runtime

Isolated branch experiment/v2-minimal-runtime from frozen baseline 89752f59c3bf602fb11e54d528321cd54b531c2e. Do not merge or deploy based on this experiment.

The baseline archive package metadata shows util-linux, bsdutils, ncurses-bin and perl-base are Essential, login is Protected. The runtime uses a separate upstream Distroless Debian 13 C/C++ debug-nonroot image instead of forcibly purging essential packages. Reference: https://github.com/GoogleContainerTools/distroless . Debug BusyBox is retained specifically for cat/stat/df telemetry; it is not the intended final production runtime. Preserve UID/GID 10001, private volume directory, executable entrypoint, format V2, and existing hardened Compose contract. The build stage is unchanged.

CI runs the existing full regression including scaled memory and mixed crash recovery. The security workflow scans the experimental recipe, runs hardened regression, retains the archive, and executes the audited soak when eligible. The additional comparison artifact reports actual package counts and findings versus the frozen baseline; it explicitly records whether advisory DB digests match. A count reduction is not evidence of exploitability or remediation. Trivy OS-only scan is insufficient for BusyBox or other files without package metadata; require independent component inventory and vulnerability review before any promotion. Base tag remains mutable; establish digest pinning and upstream signature verification before any release. No changes to the frozen acceptance branch or V1.

If build, BusyBox telemetry semantics, volume ownership, scan, or recovery fails, reject the variant. Do not relax existing acceptance requirements to make it pass.
