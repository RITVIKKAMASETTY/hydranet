#!/usr/bin/env bash
# Build the lab images and load them into the local cluster.
# Usage: ./build.sh [minikube|k3d|kind|none]   (default: detect; MINIKUBE_PROFILE picks the profile)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

TAG=1.0
IMAGES=("hydranet-lab/backend:${TAG}" "hydranet-lab/frontend:${TAG}")

docker build -t "hydranet-lab/backend:${TAG}" backend
docker build -t "hydranet-lab/frontend:${TAG}" frontend

target="${1:-}"
if [[ -z "$target" ]]; then
	if command -v k3d >/dev/null && k3d cluster list 2>/dev/null | tail -n +2 | grep -q .; then
		target=k3d
	elif command -v minikube >/dev/null && minikube -p "${MINIKUBE_PROFILE:-minikube}" status >/dev/null 2>&1; then
		target=minikube
	elif command -v kind >/dev/null && kind get clusters 2>/dev/null | grep -q .; then
		target=kind
	else
		target=none
	fi
fi

case "$target" in
minikube) for image in "${IMAGES[@]}"; do minikube -p "${MINIKUBE_PROFILE:-minikube}" image load "$image"; done ;;
k3d) k3d image import "${IMAGES[@]}" ;;
kind) for image in "${IMAGES[@]}"; do kind load docker-image "$image"; done ;;
none) echo "No local cluster detected; push the images to a registry your cluster can pull from." ;;
*) echo "Unknown target: $target" >&2; exit 1 ;;
esac

echo "Images ready: ${IMAGES[*]} (loaded into: $target)"
