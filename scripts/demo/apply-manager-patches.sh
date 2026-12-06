#!/usr/bin/env bash
# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0
#
# Apply one reviewed plan printed by companion_managers.py: drop the
# kubectl-client-side-apply entry from metadata.managedFields of the adopted
# companions and remove the fields that only it owned (#228). Every patch tests
# the object's UID and resourceVersion, so a stale plan fails without a write.
# Stops at the first failure; a fresh plan then covers what is left.
#
# Usage: apply-manager-patches.sh PLAN.json KUBECONFIG CONTEXT

set -euo pipefail

if [[ $# -ne 3 || -z "$3" ]]; then
  echo "Usage: $0 PLAN.json KUBECONFIG CONTEXT" >&2
  exit 2
fi
plan=$1
kubeconfig=$2
context=$3

# Refuse anything but the guarded managedFields replacement and the removal of a data key,
# label or annotation, on the four allowlisted kinds.
if ! jq -e '
    type == "array" and all(.[];
      (.namespace | type == "string") and (.name | type == "string") and
      (.kind | IN("ConfigMap", "Service", "Deployment", "Ingress")) and
      (.patch | type == "array") and
      all(.patch[];
        (.op == "test" and (.path | test("^/metadata/(uid|resourceVersion)$|^/data/[^/]+$|^/metadata/(labels|annotations)/[^/]+$"))) or
        (.op == "replace" and .path == "/metadata/managedFields" and (.value | type == "array" and length > 0) and
          all(.value[]; .manager != "kubectl-client-side-apply")) or
        (.op == "remove" and (.path | test("^/data/[^/]+$|^/metadata/(labels|annotations)/[^/]+$")))) and
      ((.patch | length) == 0 or
       ((.patch[0:3] | map(.op + " " + .path)) ==
        ["test /metadata/uid", "test /metadata/resourceVersion", "replace /metadata/managedFields"])))
  ' "$plan" >/dev/null; then
  echo "Unexpected patch plan: only guarded managedFields patches on allowlisted kinds are applied" >&2
  exit 1
fi

count=0
while IFS= read -r item; do
  kubectl --kubeconfig "$kubeconfig" --context "$context" \
    --namespace "$(jq -r .namespace <<<"$item")" \
    patch "$(jq -r .kind <<<"$item")" "$(jq -r .name <<<"$item")" \
    --type=json --patch "$(jq -c .patch <<<"$item")" >/dev/null
  count=$((count + 1))
done < <(jq -c '.[] | select(.patch | length > 0)' "$plan")
echo "Applied ${count} managedFields patches."
