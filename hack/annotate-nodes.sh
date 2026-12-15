#!/usr/bin/env bash
# Adds the vitistack.io/{country,region,az} annotations to every Node in the current
# kubectl context. The auto-created EdgePolicy datacenter is built from these as
# <country>-<region>-<az> (e.g. no-central-az1).
#
# Usage: COUNTRY=no REGION=central AZ=az1 ./hack/annotate-nodes.sh [--dry-run]
set -euo pipefail

COUNTRY="${COUNTRY:-no}"
REGION="${REGION:-east}"
AZ="${AZ:-az1}"

DRY_RUN=()
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=(--dry-run=server)
fi

PATCH=$(printf '{"metadata":{"annotations":{"vitistack.io/az":"%s","vitistack.io/country":"%s","vitistack.io/region":"%s"}}}' \
  "$AZ" "$COUNTRY" "$REGION")

nodes=$(kubectl get nodes -o jsonpath='{.items[*].metadata.name}')
if [[ -z "$nodes" ]]; then
  echo "No nodes found in context $(kubectl config current-context)" >&2
  exit 1
fi

echo "Annotating nodes in context $(kubectl config current-context) with datacenter ${COUNTRY}-${REGION}-${AZ}"
for node in $nodes; do
  kubectl patch node "$node" --type=merge -p "$PATCH" ${DRY_RUN[@]+"${DRY_RUN[@]}"}
done
