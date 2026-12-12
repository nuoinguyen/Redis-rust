# BB36 — hardened deployment profile

Candidate 7c5a1b2 unchanged. BB35 unit/regression passed at observation; full CI 48540588228 and actual RustSec audit 48540588399 in progress. No audit finding claimed until scanner completes.

Separate opt-in deploy/docker-compose.hardened.yml uses a trusted prebuilt image, UID 10001, read-only root filesystem, writable named data volume, read-only password-file bind (no password value in env), no new privileges, ALL capabilities dropped, loopback port, 2 GiB cgroup memory/no swap, 4 CPUs, 128 PIDs. 32 connections, 8 active slots, 8 workers, 64 MiB page cache, 128 MiB L1, 544 MiB estimated application reservation; group commit disabled, 20 GiB logical quota including overhead, default 1 GiB free-space reserve. Reserve is not a hard physical quota. Original compose and candidate untouched.

On a trusted Linux Docker host provision a strong password file readable by container UID 10001, ideally owned by that UID mode 0400, parent directory access restricted. Account for user-namespace mapping. No world-readable production secret. Never commit the secret. Use an image digest from the verified build. Example:

```sh
export RUSTCACHE_IMAGE='your-trusted-image@sha256:<digest>'
export RUSTCACHE_SECRET_FILE='/absolute/protected/password'
docker compose -f deploy/docker-compose.hardened.yml up -d --pull never
```

Do not expose RESP to untrusted networks; plaintext protocol requires external TLS/private transport and trusted container network peers. Docker administrators can read mounted secrets. Reserve and quota must be selected for actual filesystem capacity; 20 GiB payload needs extra logical overhead. No automatic restart policy or deployment executed. CI uses isolated Compose project, test-only secret, ephemeral host port, temporary volume and reduced logical quota, verifies live process UID/capabilities, mount flags, cgroup config, authentication, effective memory plan and recovery of binary and TTL data. Deletes only its isolated project volume. This is a scaled profile regression, not OS/image vulnerability scan or production acceptance. Actual hardware and storage amplification gates remain open.
Audit follow-up: BB35 full CI 48540588228 completed success. Actual audit 48540588399 failed before scanning: scanner installed successfully, cargo audit --version printed cargo-audit-audit 0.23.0, rejected by exact string check. Accept only the two known command names with exact pinned version; test wrong name/version/suffix, rerun audit via path trigger. No advisory scan result from failed run and no dependency update.
