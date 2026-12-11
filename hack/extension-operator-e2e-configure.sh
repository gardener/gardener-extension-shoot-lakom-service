#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

# Reconfigures the lakom Extension deployed by `make extension-operator-up` for the signature-verification
# e2e tests: lakom rejects untrusted images, the seed-bootstrap controller is disabled, and the garden-virtual
# lakom pods may reach the local registry. Run against the runtime cluster.
#
# Usage: extension-operator-e2e-configure.sh up|down

set -o nounset
set -o pipefail
set -o errexit

REPO_ROOT="$(readlink -f "$(dirname "${0}")/..")"
EXTENSION="extensions.operator.gardener.cloud/extension-shoot-lakom-service"
# TODO(h-mavrodiev): Remove NETWORK_POLICY and its apply/delete once https://github.com/gardener/gardener-extension-shoot-lakom-service/pull/369 is merged.
NETWORK_POLICY="$REPO_ROOT/local-setup/e2e/allow-lakom-registry-egress.yaml"

case "${1:-}" in
up)
  kubectl patch "$EXTENSION" --type json -p '[
    {"op": "replace", "path": "/spec/deployment/extension/values/controllers/allowUntrustedImages", "value": false},
    {"op": "add", "path": "/spec/deployment/extension/values/controllers/seedBootstrap", "value": {"disabled": true}},
    {"op": "replace", "path": "/spec/deployment/extension/runtimeClusterValues/controllers/allowUntrustedImages", "value": false}
  ]'
  kubectl apply -f "$NETWORK_POLICY"

  generation="$(kubectl get "$EXTENSION" -o jsonpath='{.metadata.generation}')"
  kubectl wait "$EXTENSION" --for=jsonpath='{.status.observedGeneration}'="$generation" --timeout=5m
  kubectl wait "$EXTENSION" --for=condition=Installed --timeout=5m
  ;;
down)
  kubectl delete -f "$NETWORK_POLICY" --ignore-not-found
  ;;
*)
  echo "Usage: $0 up|down" >&2
  exit 1
  ;;
esac
