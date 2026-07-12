# Deploying ammit-backend

Two supported paths: Kubernetes (`k8s/`, kustomize) or plain Docker
(`docker-compose.yml`). Either way put Cloudflare in front (below) — the
service speaks plain HTTP on `:8080` and defends itself with the in-app
anti-DoS ladder (see the root README), but the tunnel hides your origin and
the edge rules absorb the cheap noise.

## Docker Compose (no Kubernetes required)

```sh
cd deploy
cp .env.example .env   # or export ADMIN_TOKEN / HMAC_SALT
docker compose up -d                      # sqlite on the ammit-data volume
docker compose --profile postgres up -d   # + postgres (set DB_DRIVER/DB_DSN)
```

Moving an existing sqlite deployment to postgres: run once with
`DB_DRIVER=postgres`, `DB_DSN=postgres://ammit:…@postgres/ammit` and
`MIGRATE_FROM_SQLITE=/data/ammit.db`, then drop the migrate variable.

## Kubernetes (kustomize base in `k8s/`)

Placeholders to change: `pvc.yaml` storageClass, `configmap.yaml` `SEED_URL` +
`GIT_*` block (or delete it), image tag in `deployment.yaml` (pin a version).
Secrets come from **External Secrets Operator**: `ADMIN_TOKEN`, `HMAC_SALT`,
`GIT_TOKEN` (and `DB_DSN` if you point it at postgres) in the
`ammit-report-api` Secret; `TUNNEL_TOKEN` in `cloudflared-tunnel`.

The pod runs the distroless image as uid **65532** with a read-only root
filesystem; the PVC is made writable via `fsGroup: 65532`. Single replica +
`Recreate` while on sqlite (one writer); on postgres you may scale out, but
remember the rate limiters and the spike tripwire are per-pod (memory) — front
consistency at the edge, or keep one replica.

The `ServiceMonitor` carries no `release:` label (Prometheus selects all).

## Cloudflare (free tier)

1. **Tunnel.** Zero Trust → Networks → Tunnels → create; token into the
   `cloudflared` Deployment (2 replicas) or into `TUNNEL_TOKEN` env for the
   compose setup (add a cloudflared service or run it beside). Public
   hostname: `ammit.example.com` → `http://ammit-report-api.ammit.svc:8080`
   (or `http://ammit-backend:8080` in compose).
2. **Bot Fight Mode** (Security → Bots): on.
3. **Rate-limiting rule** (the one free rule): `POST /v1/reports`,
   10 req/min per IP, Block.
4. **Cache rule**: `GET /v1/blocklist.json` (or the published git raw URL) —
   eligible for cache, Edge TTL 1h. `/v1/config` already ships `max-age=300`.
5. **Turnstile intentionally absent**: it can't run on `chrome-extension://`
   origins; PoW + the rules above carry the write path.

## Reads: prefer the published git raw URL

`GET /v1/blocklist.json` exists, but clients should preferably sync from the
git artifact written by the `GIT_*` publishing flow (raw URL behind the cache
rule). That keeps read load entirely off the pod and the DB.
