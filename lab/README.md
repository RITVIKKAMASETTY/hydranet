# HydraNet lab application

A small, realistic three-tier app used to collect **benign** runtime telemetry
for HydraNet's detection model (roadmap step 2 in `detection/README.md`).

| Tier | Implementation | Behaviour it contributes |
| --- | --- | --- |
| Frontend | React (Vite) served by nginx, proxies `/api` | Static file serving, reverse-proxy connections to the backend |
| Backend | FastAPI + SQLAlchemy, 2 uvicorn workers | Reads `/app/.env` at startup, Postgres queries, outbound HTTPS to a public API, child process (`file`) on upload |
| Worker | Same image, `python -m app.worker` | Periodic DB updates, file cleanup, exec liveness probe |
| Database | PostgreSQL 16 | Inbound connections from backend/worker, exec readiness probes |
| Migrations | Alembic init container | DDL at startup |
| Backup | CronJob running `pg_dump` every 30 min | Legitimate bulk read of the whole database |

The app contains no deliberately vulnerable code. It exists to produce the
normal baseline, including the **hard negatives**: legitimate actions that look
suspicious out of context.

| Hard negative | Where |
| --- | --- |
| `.env` read by the app process at startup and on restart | backend, worker |
| API server spawning a child process | `file --mime-type` in `routers/uploads.py` |
| Processes outside the entrypoint tree | exec probes (`pg_isready`, `python -m app.healthcheck`) |
| Outbound connection to the internet | `/api/rates` → frankfurter.dev |
| Bulk database read | `postgres-backup` CronJob |
| Schema changes | Alembic migrations on every backend start |
| Admin shells | `kubectl exec` sessions run by the operations generator (step 3) |

## API

| Method | Path | Auth |
| --- | --- | --- |
| POST | `/api/auth/register`, `/api/auth/login` | – |
| GET | `/api/products?q=&limit=&offset=`, `/api/products/{id}` | – |
| POST/PUT/DELETE | `/api/products`, `/api/products/{id}` | Bearer |
| GET/POST | `/api/orders` | Bearer |
| POST | `/api/uploads` (multipart `file`, ≤5 MiB, png/jpeg/gif/pdf/txt) | Bearer |
| GET | `/api/uploads/{id}` | Bearer (owner only) |
| GET | `/api/rates?base=EUR` | – |
| GET | `/healthz`, `/readyz` | – |

## Run locally (smoke test)

```bash
cd lab
docker compose up -d --build
open http://localhost:8080
docker compose down
```

## Deploy to the cluster

```bash
cd lab
./build.sh                  # builds and loads images into minikube / k3d / kind
kubectl apply -f k8s/
kubectl -n hydranet-lab rollout status deploy/backend
kubectl -n hydranet-lab get pods
```

The frontend is exposed on NodePort `30080` (`minikube service -n hydranet-lab frontend`).

The `hydranet-lab` namespace is not in HydraNet's webhook exclusions, so its
Pods receive `hydranet.io/pod-id` labels. Credentials in `lab.env` and
`k8s/00-namespace-secrets.yaml` are throwaway lab values.

To record telemetry, apply `k8s/tetragon/hydranet-tracing-policies.yaml` and set
`EXPORT_DIR` on the HydraNet DaemonSet (see `detection/README.md`).
