#!/usr/bin/env bash
# Deletes the test Service and Deployment created by create-test-service.sh, then
# waits for the auto-created EdgePolicy (owned by the Service) to be garbage
# collected after its upstream report is withdrawn.
#
# Usage: NAME=my-service NAMESPACE=default ./hack/delete-test-service.sh
#        DELETE_NAMESPACE=true NAMESPACE=demo ./hack/delete-test-service.sh
set -euo pipefail

NAME="${NAME:-my-service}"
NAMESPACE="${NAMESPACE:-default}"
DELETE_NAMESPACE="${DELETE_NAMESPACE:-false}"

echo "Deleting test Service ${NAMESPACE}/${NAME} in context $(kubectl config current-context)"

kubectl -n "$NAMESPACE" delete service "$NAME" --ignore-not-found --wait=true --timeout=120s
kubectl -n "$NAMESPACE" delete deployment "$NAME" --ignore-not-found

if kubectl -n "$NAMESPACE" get edgepolicy "$NAME" >/dev/null 2>&1; then
  echo "Waiting for EdgePolicy ${NAMESPACE}/${NAME} to be deleted"
  kubectl -n "$NAMESPACE" wait edgepolicy "$NAME" --for=delete --timeout=120s \
    || echo "EdgePolicy ${NAMESPACE}/${NAME} still exists (not owned by the Service, or withdrawal pending)"
fi

if [[ "$DELETE_NAMESPACE" == "true" && "$NAMESPACE" != "default" ]]; then
  kubectl delete namespace "$NAMESPACE" --ignore-not-found
fi
