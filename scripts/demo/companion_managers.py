#!/usr/bin/env python3
# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""Plan the removal of the kubectl-client-side-apply field manager from the adopted companions.

The deploy scripts created the twelve allowlisted companion objects with `kubectl apply`, so the
field manager kubectl-client-side-apply owns the fields that apply set. A companion release is
stored with server-side apply, and a field that a manifest later drops stays on the object while
another manager still owns it (#228). This plan drops that manager's entry from
`metadata.managedFields` and, in the same patch, removes each field that only it owns: such a
field is no longer in any rendered manifest, so nothing else would ever remove it. Every other
manager, Helm's and the other kubectl entries (ownership patches, rollout restarts), is kept.

The plan only reads named objects and prints guarded JSON Patch documents for review;
apply-manager-patches.sh applies them. Each patch tests the object's UID and resourceVersion,
so a stale plan fails without a write.
"""

import argparse
import json
import subprocess

import yaml

from companion_ownership import ALLOWLIST, API


MANAGER = "kubectl-client-side-apply"
# A field that only the removed manager owns is removed with it, but only where removing it
# cannot change a running workload: a ConfigMap data key, a label or an annotation of the object
# itself. Any other such field stops the plan for review.
REMOVABLE = (("f:data",), ("f:metadata", "f:labels"), ("f:metadata", "f:annotations"))


def read_live(kubeconfig, context, namespace, kind, name):
    """One named object with its managed fields, which kubectl leaves out unless asked."""
    cmd = ["kubectl", "--kubeconfig", kubeconfig, "--context", context, "--namespace", namespace,
           "get", kind, name, "--show-managed-fields", "--output=json"]
    return json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)


def leaves(fields, prefix=()):
    """The owned paths of a fieldsV1 set: each "." marks the node itself, and an empty set a leaf."""
    found = set()
    for key, child in (fields or {}).items():
        if key == ".":
            found.add(prefix)
        elif child:
            found |= leaves(child, prefix + (key,))
        else:
            found.add(prefix + (key,))
    return found


def pointer(path):
    """The JSON Pointer of a removable fieldsV1 path."""
    parts = []
    for key in path:
        if not key.startswith("f:"):
            raise ValueError(f"Unexpected field key {key}")
        parts.append(key[2:].replace("~", "~0").replace("/", "~1"))
    return "/" + "/".join(parts)


def manager_patch(namespace, kind, name, live):
    meta = live["metadata"]
    if (live["apiVersion"], live["kind"], meta["namespace"], meta["name"]) != (API[kind], kind, namespace, name):
        raise ValueError("Live resource identity does not match the requested resource")
    if not meta.get("uid") or not meta.get("resourceVersion") or meta.get("deletionTimestamp") or meta.get("ownerReferences"):
        raise ValueError(f"{namespace}/{kind}/{name} must have a stable, independently owned identity")
    entries = meta.get("managedFields")
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{namespace}/{kind}/{name} has no managed fields; read it with --show-managed-fields")
    removed = [entry for entry in entries if entry.get("manager") == MANAGER]
    kept = [entry for entry in entries if entry.get("manager") != MANAGER]
    if not removed:
        return []
    if not kept:
        raise ValueError(f"{namespace}/{kind}/{name} has no manager left once {MANAGER} is removed")
    owned_elsewhere = set().union(*(leaves(entry.get("fieldsV1")) for entry in kept))
    only = sorted(set().union(*(leaves(entry.get("fieldsV1")) for entry in removed)) - owned_elsewhere)
    removals = []
    for path in only:
        if path in REMOVABLE or path == ("f:metadata",):
            continue  # The map itself; it stays while any of its keys does.
        if path[:-1] not in REMOVABLE:
            raise ValueError(f"{namespace}/{kind}/{name}: {'.'.join(path)} is owned only by {MANAGER}; review it")
        value = live
        for key in path:
            value = value.get(key[2:]) if isinstance(value, dict) else None
        if value is None:
            continue
        target = pointer(path)
        removals += [{"op": "test", "path": target, "value": value}, {"op": "remove", "path": target}]
    return [
        {"op": "test", "path": "/metadata/uid", "value": meta["uid"]},
        {"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]},
        # Replacing the list is how a client drops one manager's entry; the server keeps the rest.
        {"op": "replace", "path": "/metadata/managedFields", "value": kept},
        *removals,
    ]


def plan(kubeconfig, context, namespace=None, read=read_live):
    allowlist = yaml.safe_load(ALLOWLIST.read_text())
    result = []
    for ns in ([namespace] if namespace else allowlist):
        for kind, names in allowlist[ns].items():
            for name in names:
                live = read(kubeconfig, context, ns, kind, name)
                result.append({"namespace": ns, "kind": kind, "name": name,
                               "patch": manager_patch(ns, kind, name, live)})
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", choices=yaml.safe_load(ALLOWLIST.read_text()))
    args = parser.parse_args()
    print(json.dumps(plan(args.kubeconfig, args.context, args.namespace), indent=2))
