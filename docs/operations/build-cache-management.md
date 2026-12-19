# Operations: Build & Cache Management Policy

Implements mandatory disk monitoring, evidence preservation, and allowlisted build-cache reclamation across all CI and development batches.

## 1. Configured Thresholds ([check-disk-and-cache.sh](/scripts/maintenance/check-disk-and-cache.sh))

| Metric | Default Threshold | Env Override | Behavior |
|---|---|---|---|
| Warning free space | `< 25 GiB` | `SENSIFAI_WARN_FREE_GIB` | Emits `WARN` status before builds |
| Minimum desired free space | `>= 20 GiB` | `SENSIFAI_MIN_FREE_GIB` | Emits `LOW` status before builds |
| Critical free space | `< 12 GiB` | `SENSIFAI_CRIT_FREE_GIB` | Aborts pre-build check (`exit 2`) |
| Aggregate Cargo target budget | `<= 8 GiB` | `SENSIFAI_MAX_CARGO_TARGET_GIB` | Tracked across workspace, `ee/`, and `sil/` |
| Docker build-cache budget | `<= 3 GiB` | `SENSIFAI_MAX_DOCKER_CACHE_GIB` | Reported via `docker system df` |

## 2. Standard CI / Build Batch Workflow

1. **Monitor Pre-Build:** Run `./scripts/maintenance/check-disk-and-cache.sh` before compiling or running Docker builds.
2. **Preserve Evidence First:** Persist SBOMs, Trivy tables, benchmark JSONs, simulator `/audit` JSON, and verification logs under `evidence/<stage>/` (outside volatile `target/` directories!).
3. **Clean Allowlisted Targets After Completion:** Run `./scripts/maintenance/cleanup-build-artifacts.sh --with-docker-cache` (preview first with `--dry-run` when needed).

## 3. Allowlisted vs. Prohibited Targets

- **Allowed ONLY:** `target/`, `ee/target/`, `sil/sim-ot/target/`, `sil/fixtures/target/`, `sil/go-connector/target/`, and unused Docker build cache via `docker builder prune -f`.
- **Never Deleted Automatically:** Source files, Git history, `Cargo.lock`, `~/.cargo/registry`, `~/.cache/trivy`, `~/go/pkg`, Docker images/volumes, running containers, `evidence/`, `docs/`, credentials, or `poc/`.
- **Prohibited Commands:** `docker system prune`, `docker system prune -a`, `docker image prune -a`, `docker volume prune`, and broad unvalidated `rm -rf` globs.
