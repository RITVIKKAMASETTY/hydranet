# HydraNet behavioural detection

Detection decides when a workload is compromised and calls `Isolator.Isolate()`.
It targets FastAPI backends, static React frontends served by nginx, and
PostgreSQL, using Tetragon runtime telemetry.

## Core problem

The same action can be legitimate or malicious. A backend reading `.env` at
startup is normal; a shell spawned by the backend reading `.env` and then
connecting to an external address is not. Detection therefore classifies
sequences of events in context, not individual syscalls. The main signals are:

| Signal | Field(s) |
| --- | --- |
| Process lineage | `binary`, `parent_binary`, `exec_id`, `parent_exec_id` |
| Entrypoint tree vs `kubectl exec` / probes | `in_init_tree`, `maybe_exec_probe` |
| Time since container start | `ts`, `container_start` |
| Sensitive file access | `file_path`, `file_access` |
| Network destination | `dst_ip`, `dst_port`, `dest_class` |
| Privilege and namespace changes | `event_type=priv_change`, `function` |
| Novelty vs per-workload baseline | derived in the feature pipeline |

## Classes

`benign` plus 11 attack classes, mapped to MITRE ATT&CK for Containers:
`rce_shell`, `secret_access`, `file_read_traversal`, `ssrf`, `discovery`,
`reverse_shell_c2`, `lateral_movement`, `exfiltration`, `persistence`,
`privesc_escape`, `resource_hijack`. Windows are multi-label with a primary class.

## Acceptance criteria

| Goal | Target |
| --- | --- |
| False isolations | At most about 1 per cluster per week |
| False alerts (alert only) | Under 0.1% of benign events |
| Known attack classes detected | At least 95% of attack runs, at any stage |
| Held-out attack variants detected | At least 80% |
| Time to alert | Within 1–2 s of the first malicious event |
| Explanation | Every decision lists its contributing signals |
| Cost | Under 1 ms per decision inside the Go agent |

Isolation follows from severity, not duration: it needs a high severity, built up
from unusual events and rule hits, with at least one rule hit. Everything else
only alerts.

The sequence model trains on benign data only, so it does not name an attack
class; only rules do. The earlier macro-F1 target for class correctness was
dropped with the LightGBM classifier.

### Out of scope

Attacks with no behavioural footprint at the kernel level, such as API abuse
with stolen credentials or SQL injection that reads only data the backend
already reads, need application-layer signals (request logs, WAF, database
audit logs).

## Roadmap

1. **Telemetry** (done): extended `Event`, Tetragon exec/exit/kprobe conversion,
   TracingPolicies in `k8s/tetragon/`, JSONL export via `EXPORT_DIR`.
2. **Lab application** (done): FastAPI + React/nginx + PostgreSQL in `lab/`, with
   Kubernetes manifests and built-in hard negatives.
3. **Benign generator** (done): Locust user traffic and an operations generator
   in `lab/traffic/`, writing a ground-truth run log per run.
4. **Recorder and labeller** (done): `detection/dataset/collect.py` pulls agent
   exports; `label.py` labels events from the run log and writes Parquet.
5. **Event streams and windowed features** (done): `detection/dataset/build_dataset.py`
   writes each Pod's events in order, and 5 s windows with baseline-novelty
   features, labels and per-run splits.
6. **Quality checks** (done): `detection/dataset/quality.py` reports consistency,
   balance, hard-negative coverage and leakage; `pipeline.sh` runs steps 4–6.
7. **Public dataset importers** (done): `detection/dataset/importers/` converts
   LID-DS 2021 into the labelled-event schema (time-based labels) and ADFA-LD
   into a syscall-sequence table; both are secondary data.
8. **Baseline detector** (done): `detection/model/` combines deterministic rules,
   a GRU that predicts the next event and a per-workload benign envelope.
   `evaluate.py` reports against the acceptance criteria with 95%
   confidence bounds.

Next, outside this roadmap:
- record authorised attacks inside the application Pods themselves (see
  `detection/model/README.md`, known limits);
- ~~port the scoring to Go~~ done: `core/detection`, wired into the agent
  (`DETECTION_MODE=observe|enforce`).

## Recording events

```bash
kubectl apply -f k8s/tetragon/hydranet-tracing-policies.yaml
# In 02-daemonset-service.yaml set EXPORT_DIR=/var/lib/hydranet/export and
# CLUSTER_CIDRS to your Pod and Service CIDRs, then apply it.
```

Each node writes `events-<node>-<timestamp>.jsonl` files (rotated at 256 MiB)
under `/var/lib/hydranet/export`. One JSON object per line follows the
`telemetry.Event` schema in `core/telemetry/collector.go`.

### Local lab cluster (verified on macOS, Docker Desktop, minikube)

Run these from the repository root. They were tested with Cilium 1.20.5 and
Tetragon 1.8.0, the versions in `go.mod`.

```bash
minikube start -p hydranet --driver=docker --cpus=6 --memory=6144 --network-plugin=cni --cni=false
helm repo add cilium https://helm.cilium.io && helm repo add jetstack https://charts.jetstack.io
helm install cilium cilium/cilium --version 1.20.5 -n kube-system \
  --set ipam.mode=kubernetes --set envoyConfig.enabled=true --set operator.replicas=1 --wait
kubectl -n kube-system rollout restart deploy/coredns
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait
helm install cert-manager jetstack/cert-manager -n cert-manager --create-namespace --set crds.enabled=true --wait
kubectl apply -f k8s/tetragon/hydranet-tracing-policies.yaml   # all four show "enabled" in `tetra tracingpolicy list`

docker build -t hydranet:dev . && minikube -p hydranet image load hydranet:dev
MINIKUBE_PROFILE=hydranet lab/build.sh minikube

kubectl apply -f k8s/hydranet-webhook/00-namespace-rbac.yaml -f k8s/hydranet-webhook/01-certificate-issuer.yaml
kubectl apply -f k8s/hydranet-webhook/02-daemonset-service.yaml
kubectl -n hydranet-system set image ds/hydranet-agent hydranet=hydranet:dev
kubectl -n hydranet-system set env ds/hydranet-agent \
  CLUSTER_CIDRS=10.244.0.0/16,10.96.0.0/12 EXPORT_DIR=/var/lib/hydranet/export
kubectl -n hydranet-system rollout status ds/hydranet-agent
kubectl apply -f k8s/hydranet-webhook/03-mutating-webhook.yaml   # after the agent is ready
kubectl apply -f lab/k8s/                                         # Pods get hydranet.io/pod-id labels

cd lab/traffic && .venv/bin/python run.py --duration 480 --ops-speedup 6 --fresh-start
```

This needs about 4 GB of free disk for images. Docker Desktop's build cache
can fill a small disk; `docker builder prune` frees it.
