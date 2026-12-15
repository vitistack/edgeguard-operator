#!/usr/bin/env bash
# Creates a test Deployment + LoadBalancer Service annotated with
# ipam.vitistack.io/zone: inet, so the operator auto-creates an EdgePolicy for it.
# The Deployment's Pod gives the Service an EndpointSlice endpoint with a nodeName.
#
# A fake load balancer IP is then set on the Service status via set-lb-status.sh
# (override the addresses with LB_IPS="203.0.113.10 2001:db8::10").
#
# Usage: NAME=my-service NAMESPACE=default ./hack/create-test-service.sh
# Clean up with delete-test-service.sh.
set -euo pipefail

NAME="${NAME:-my-service}"
NAMESPACE="${NAMESPACE:-default}"
IMAGE="${IMAGE:-nginx}"
LB_IPS="${LB_IPS:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Creating test Service ${NAMESPACE}/${NAME} in context $(kubectl config current-context)"

kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

kubectl -n "$NAMESPACE" create deployment "$NAME" --image="$IMAGE" --port=80 \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NAMESPACE" expose deployment "$NAME" --type=LoadBalancer --port=80 \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NAMESPACE" annotate service "$NAME" ipam.vitistack.io/zone=inet --overwrite

# shellcheck disable=SC2086 # LB_IPS is intentionally word-split into separate IPs
"$SCRIPT_DIR/set-lb-status.sh" -n "$NAMESPACE" -s "$NAME" $LB_IPS

kubectl -n "$NAMESPACE" rollout status deployment "$NAME" --timeout=120s

echo "EndpointSlice nodeName(s):"
kubectl -n "$NAMESPACE" get endpointslice -l kubernetes.io/service-name="$NAME" \
  -o jsonpath='{.items[*].endpoints[*].nodeName}'
echo

echo "EdgePolicy:"
kubectl -n "$NAMESPACE" get edgepolicy "$NAME" -o wide 2>/dev/null \
  || echo "EdgePolicy ${NAMESPACE}/${NAME} not created yet (check node annotations and operator logs)"
