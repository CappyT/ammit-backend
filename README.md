# ammit-backend 🐊

Community report API for [Ammit](https://github.com/CappyT/ammit) — the
extension that devours AI-generated music. Receives anonymous artist reports,
aggregates them with abuse-resistant promotion rules, and publishes the
community blocklist artifact the extension syncs.

Go, zero frameworks, two dependencies (`modernc.org/sqlite`, `pgx`). CGO-free
static binary in a distroless image. Design rationale lives in the extension
repo: `docs/crowdsourcing-v2.md`.

## Run

```sh
go run ./cmd/ammit-backend                       # sqlite at /data/ammit.db
DB_DRIVER=postgres DB_DSN=postgres://… go run ./cmd/ammit-backend
go test ./...                                    # sqlite suite
AMMIT_TEST_DRIVER=postgres TEST_PG_DSN=… go test ./internal/api/... -p 1
docker build -t ammit-backend:local .
```

## Endpoints

| method | path | notes |
|---|---|---|
| POST | `/v1/reports` | report ingestion (see below); always `202` once well-formed — dropped or stored, no oracle |
| GET | `/v1/blocklist.json` | seed + promoted crowd artifact; `ETag`/`304`, `max-age=3600` |
| GET | `/v1/config` | client dials: PoW bits/ttl, sampling, caps; `max-age=300` |
| GET | `/healthz`, `/metrics` | liveness, Prometheus text (`ammit_*`) |
| GET | `/admin/queue` | pending/community artists with counts (Bearer `ADMIN_TOKEN`) |
| POST | `/admin/decide` | `{artistKey, status: confirmed\|rejected\|protected\|queued}` |
| POST | `/admin/aggregate` | run aggregation now |

Report body:

```json
{
  "platform": "yt|sp", "artistId": "UC…|base62", "name": "…",
  "action": "report|not_ai",
  "evidence": { "fv": 2, "features": { …extension feature snapshot… } },
  "installId": "uuid-v4", "extVersion": "0.5.0"
}
```

## Anti-abuse / anti-DoS ladder (in request order)

1. **Connection cap** (`MAX_CONNS`) + tight server timeouts (slowloris).
2. **Global ceiling** (`GLOBAL_RPS`): past it, requests are answered `202`
   from memory without touching the parser or the DB — shed, don't crash.
3. **Per-IP-bucket token bucket** (`RATE_IP_PER_MIN`/`RATE_IP_BURST`); the
   bucket key is an HMAC of the /24 (weekly-rotating salt), raw IPs are never
   stored. Bounded memory with stale-entry eviction under key floods.
4. **Body cap** 64 KiB, strict validation (`400` only for malformed input).
5. **Proof-of-work** (mandatory — `POW_BITS` defaults to 16 and is clamped to
   ≥ 8, it cannot be turned off): header `X-Ammit-Pow: <unix-ts>:<nonce>` such
   that `sha256(installId|artistId|ts|nonce)` has ≥ `POW_BITS` leading zero
   bits and `ts` is within `POW_TTL_SEC`. Stateless, one hash to verify,
   ~2^bits to mint. Clients read the difficulty from `/v1/config`.
6. **Daily caps** per install (`CAP_INSTALL_DAY`) and per IP bucket (`CAP_IP_DAY`).
7. **Evidence gate**: a report can only ever auto-promote if its feature
   snapshot itself scores `ai` (and shows no MusicBrainz presence, big
   audience, or real-world footprint) — the anti-brigading core.
8. **`not_ai` tightening**: counted only against artists with existing report
   activity; there is no global whitelist of humanity.
9. **Spike tripwire** (`SPIKE_PER_HOUR`): too many reports on one artist in an
   hour freezes it to `needs_review='spike'` — coordinated campaigns become
   self-defeating signals.

### Policy is self-tuning, not tuned

One load signal — an EWMA of received reports/minute — drives the defenses
automatically; nobody has to watch a dashboard and turn knobs:

- **PoW difficulty** = floor + `log2(load/target)`, capped at floor+8: a 100×
  flood makes every submission ~128× more expensive to mint, then decays back
  on its own. Verification allows a 2-bit grace band so honest clients on a
  cached `/v1/config` never get dropped mid-ramp.
- **Sampling** served via `/v1/config` shrinks as `target/load` (floor 5%) —
  fleet-wide volume control without a release.
- **Promotion quorums** scale with the contributing population (√ of distinct
  installs over 30 days, floor 3, cap 50) — 3 friends can seed the list, 30M
  Redditors can't game it with 3 accounts.
- **Spike tripwire** freezes any artist absorbing ≥ 5% of the hour's reports
  (floor 10) — relative, so it needs no tuning at any scale.

Env values for these exist only as emergency overrides (`0` = auto). The
remaining knobs (`GLOBAL_RPS`, `MAX_CONNS`, rate buckets, caps) describe the
box, not the policy. Cloudflare (tunnel + WAF + one rate-limit rule on the
POST + cache on the artifact) remains the outer shell; this ladder is the
service defending itself.

## Configuration

| env | default | |
|---|---|---|
| `PORT` | `8080` | |
| `DB_DRIVER` | `sqlite` | `sqlite` \| `postgres` |
| `DB_DSN` | `/data/ammit.db` | file path or `postgres://…` (secret) |
| `ADMIN_TOKEN` | — | Bearer for `/admin/*` (secret; empty disables admin) |
| `HMAC_SALT` | `dev-salt` | IP-bucket hashing (secret) |
| `IP_HEADER` | `Cf-Connecting-Ip,X-Real-Ip,X-Forwarded-For` | ordered proxy-header chain for the real client IP (XFF uses the first hop); fallback to RemoteAddr is counted as `ammit_ip_fallback_total` — behind the tunnel it means misconfiguration. These headers are trusted because the origin is only reachable through the proxy: never expose the pod directly |
| `MIN_INSTALLS` / `MIN_IP_BUCKETS` | `0` (auto) | promotion quorums; `0` = population-scaled |
| `MIN_AGE_HOURS` / `NOT_AI_RATIO` | `48`/`0.34` | promotion window / contest ratio |
| `AGGREGATE_INTERVAL_MIN` | `60` | `0` disables the ticker |
| `CAP_INSTALL_DAY` / `CAP_IP_DAY` | `30`/`60` | daily caps |
| `RATE_IP_PER_MIN` / `RATE_IP_BURST` | `10`/`20` | per-IP-bucket token bucket |
| `GLOBAL_RPS` | `100` | whole-service ceiling (shed) |
| `MAX_CONNS` | `512` | concurrent connections |
| `POW_BITS` / `POW_TTL_SEC` | `16`/`300` | difficulty FLOOR (mandatory, clamped ≥ 8); adaptive above it |
| `SPIKE_PER_HOUR` | `0` (auto) | per-artist hourly freeze; `0` = relative (≥5% of traffic, floor 10) |
| `SAMPLING` | `0` (auto) | `0` = load-driven; explicit value pins it |
| `MIGRATE_FROM_SQLITE` | — | path to an old sqlite DB: one-shot import when running on postgres (empty target only) |
| `SEED_PATH` / `SEED_URL` | — | base blocklist (file or URL); empty = crowd-only |
| `GIT_API_BASE` / `GIT_REPO` / `GIT_BRANCH` / `GIT_FILEPATH` / `GIT_TOKEN` | — | optional artifact push via git contents API (Gitea/GitHub) |

## Database

**Schema migrations** are versioned, embedded and applied transactionally at
startup (`schema_migrations` table); databases created before the machinery
existed are baselined automatically. To evolve the schema, append a new entry
to `migrations` in `internal/store/migrate.go` — never edit an applied one.
`common` SQL runs on both dialects; per-dialect variants exist for when they
must diverge.

**sqlite → postgres**: start the service with `DB_DRIVER=postgres`,
`DB_DSN=postgres://…` and `MIGRATE_FROM_SQLITE=/data/ammit.db`. On boot the
import copies reports/artists/kv into the (empty) postgres schema and logs the
counts; a non-empty target is skipped, so leaving the variable set is harmless.
Remove it once migrated.

## Deploy

Image: `ghcr.io/cappyt/ammit-backend` (CI pushes on `v*` tags). See
[`deploy/`](deploy/): kustomize base for Kubernetes (cloudflared tunnel, PVC,
ExternalSecret, ServiceMonitor) and a `docker-compose.yml` (with optional
postgres profile) for everything else.

## License

[AGPL-3.0](LICENSE) — run a modified instance, publish the source.
