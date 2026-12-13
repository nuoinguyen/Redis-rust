# BB54 — V2 reliability and recovery

Offline backup and restore explicitly bind storage format, trusted matching binary hash, candidate SHA and verified integrity. Legacy V1 manifests remain readable only as V1. No replacement of existing database, no automatic activation. Backup is not encrypted; protected storage and stopped writers are mandatory.

V2 CI exercises backup/restore (binary values, TTL, expired entries, corruption rejection and wrong-format rejection), ambiguous MSET ACK after process SIGKILL (old/old or new/new only, prior ACK preserved), ENOSPC on an empty isolated tmpfs (acknowledged values retained; ambiguous write absent or complete), and bounded four-client mixed workloads under a 256 MiB cgroup with restart verification. Default V1 tests and evidence filenames remain intact. These are scaled tests, not power-loss proof, physical NVMe failure, or long-running soak. Do not promote to release until independent full-scale and reliability evidence is validated.
