# Final closure — V2 security evidence

Use the actual experimental Dockerfile.v2, never the V1 image scan as proof of V2. The existing image audit runner now supports --storage-format v2, binds the archive environment and exact image identity, and exercises the same built image through hardened Compose before scanning. The separate scaled V2 gate now requires hardened runtime evidence (UID 10001, read-only root, secret mount, loopback, 2 GiB/no swap configuration and restart). The V1 path stays default.

On a trusted clean checkout and with verified scanner binaries installed:

```sh
python3 tests/acceptance/dependency_audit.py --candidate . --sha FULL_SHA --output /new/rustsec
python3 tests/acceptance/image_audit.py --candidate . --sha FULL_SHA --storage-format v2 --scanner /trusted/trivy --output /new/v2-image-audit
```

Use the original candidate image, not a patched variant, for candidate evidence. Any findings need independent review. Scan scope is OS packages and RustSec separately; neither proves absence of vulnerabilities. No release authorization; hardware, soak and approval remain separate.
