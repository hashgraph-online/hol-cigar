# Deployment assets

Development services are available under `compose`. The WP14 deployment base
also includes a multi-stage, non-root container and a hardened systemd unit.

- `docker/Dockerfile` builds only `cigard`, runs it as numeric user/group
  `65532` with no shell in the final image, and starts the real `serve` command.
  The executable and bundled example configuration remain root-owned and
  read-only inside the image.
  The image pre-creates `/var/lib/cigar`, `/var/lib/cigar/project`, blob/key
  storage, and `/run/cigar` as `65532:65532`; it deliberately declares no
  implicit volumes. Before attaching a named volume, bind mount, tmpfs, or CSI
  volume at either writable path, the operator must provision its root as
  writable by `65532:65532` (normally mode `0750`). Bind mounts do not inherit
  ownership from the image, and the daemon must not be started as root to repair
  them.
  Trusted policy, authority, source/effect registries, the encrypted keystore
  passphrase handle, and persistent state must be mounted before startup.
- `docker/cigard.example.toml` is loopback-only. It is not a shared-production
  configuration and contains no credential material.
- `systemd/cigard.service` runs the real daemon and restarts only after failure.
  It drops all Linux capabilities, makes the host
  filesystem read-only outside CIGAR-owned state/runtime/cache directories,
  and limits address families to Unix and IP sockets. It permits only the user,
  mount, PID, network, IPC, and UTS namespaces and mount-related syscalls needed
  by rootless bubblewrap; cgroup namespaces remain denied.
- `systemd/cigar.sysusers` and `systemd/cigar.tmpfiles` provision the dedicated
  service identity and permission-restricted directories.
  Apply these definitions before starting the unit. The effect checkpoint lives
  separately from mutable repository state at `/var/lib/cigar-effect-checkpoints`,
  owned by `cigar:cigar` with mode `0700`, and the unit permits writes there.
  Keep its checkpoint and lock files when upgrading or recovering the service;
  a nonempty effect store cannot initialize a new empty checkpoint safely.

The Dockerfile and PostgreSQL services use pinned image digests. Update the
PostgreSQL digest in all Compose profiles and the TLS migration harness together.
The release pipeline still signs and qualifies the built image and attaches
its SBOM and provenance.

Before using `compose/development.yaml` or `compose/shared.yaml`, export
`CIGAR_MINIO_SHA256` for the reviewed MinIO server image. The shared profile also
requires `CIGAR_MC_SHA256` for the client. Use the 64 lowercase hexadecimal digits
from each approved manifest digest, without the `sha256:` prefix. For an internal
registry, set `CIGAR_MINIO_REPOSITORY` and `CIGAR_MC_REPOSITORY` to the repository
paths without tags or digests. Compose refuses to start with absent digests.
Check the resolved images with `docker compose -f compose/shared.yaml config --images`.

The WP18 shared profile is under `shared`, `compose/shared.yaml`, and
`kubernetes/shared`. It uses separate PostgreSQL migrator/runtime/backup/GC credentials, forced RLS,
an encrypted S3-compatible CAS, TLS/OIDC, a one-shot migration Job, non-root replicas,
bounded resources, disruption/autoscaling controls, default-deny networking, and OTLP/alert
examples. The Kubernetes base contains intentionally invalid external endpoints and a local image
name. The local placeholder disables pulls. Operators must replace the endpoints, pin the
release image by digest and set its pull policy to `IfNotPresent` before applying it. The runtime
pod never mounts the migrator credential.

The development Compose profile generates a fresh, short-lived PostgreSQL CA and server key inside
its disposable owner-only volume, starts PostgreSQL with TLS enabled, and exposes only the CA
certificate to the live qualification harness. These development credentials are never production
trust material; managed deployments must supply their own private CA and secret-mounted identities.
After running the embedded migrations, apply
`compose/postgres-shared-post-migration.sql` to the disposable development database before opening
runtime, backup, or GC stores. It gives backup only the database-identity function and GC only the
revision guard; broad default function execution is intentionally disabled. From `deploy/compose`,
run `docker compose -f shared.yaml exec -T postgres psql -X --username cigar_migrator --dbname cigar
--file /cigar/postgres-shared-post-migration.sql`.

Before enabling an extension-capable release unit, operators must verify that
unprivileged user namespaces are enabled and that the packaged bubblewrap probe
succeeds for the `cigar` account. Readiness fails closed when that sandbox
precondition is unavailable; broadening capabilities or namespace access is not
a supported fallback.
