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

A field only that manager owns outside a ConfigMap's data, the labels and the annotations, such
as a Deployment setting the server filled in with its default, keeps its value and is listed as
left unowned for review: dropping its ownership changes nothing on the object. If the reviewed
render sets such a value, a client-side update took it from Helm, and the plan stops for review.
A data key, label or annotation is removed only if the reviewed companion render does not set
it, and only once
the object carries the demo-resources ownership metadata and Helm has applied it. The plan only
reads named objects and prints guarded JSON Patch documents for review; apply-manager-patches.sh
applies a snapshot of one only after `--verify` has planned that snapshot again from the same live
objects and found the same patches. Each patch tests the object's UID and resourceVersion, so a
stale plan fails without a write.
"""

import argparse
import json
from pathlib import Path
import subprocess

import yaml

from companion_ownership import ALLOWLIST, API, RELEASE
from companion_values import source_values


MANAGER = "kubectl-client-side-apply"
HELM = "helm"
# Helm's ownership metadata: never removed, whatever a managedFields entry says.
PROTECTED = {("f:metadata", "f:labels", "f:app.kubernetes.io/managed-by"),
             ("f:metadata", "f:annotations", "f:meta.helm.sh/release-name"),
             ("f:metadata", "f:annotations", "f:meta.helm.sh/release-namespace"),
             ("f:metadata", "f:annotations", "f:helm.sh/resource-policy")}
# A field that only the removed manager owns is removed with it, but only where removing it
# cannot change a running workload: a ConfigMap data key, a label or an annotation of the object
# itself. Any other such field stops the plan for review.
REMOVABLE = (("f:data",), ("f:metadata", "f:labels"), ("f:metadata", "f:annotations"))
# The server records a keyed-list element under its key fields after defaulting them, so a Service
# or container port is keyed with its protocol even where the render leaves it out.
KEY_DEFAULTS = {"protocol": "TCP"}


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


def structure(entries, path):
    """Whether some manager owns a field inside the node at a fieldsV1 path: a map or list element.

    An atomic map or list, such as an Ingress's rules, is owned whole and has nothing inside it in
    any entry. A node alone is not enough: a map a manager created shows as an empty set in its
    entry once other managers own every key in it.
    """
    for entry in entries:
        fields = entry.get("fieldsV1")
        for key in path:
            fields = fields.get(key) if isinstance(fields, dict) else None
        if isinstance(fields, dict) and set(fields) - {"."}:
            return True
    return False


def pointer(path):
    """The JSON Pointer of a removable fieldsV1 path."""
    parts = []
    for key in path:
        if not key.startswith("f:"):
            raise ValueError(f"Unexpected field key {key}")
        parts.append(key[2:].replace("~", "~0").replace("/", "~1"))
    return "/" + "/".join(parts)


def rendered(namespace, kind, name, values=None):
    """The reviewed companion manifest of one object, as companion_values.py renders it."""
    objects = (values or source_values())["companions"][namespace]["objects"]
    matches = [obj for obj in objects if obj["kind"] == kind and obj["metadata"]["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"The companion render holds {len(matches)} {namespace}/{kind}/{name}")
    return matches[0]


def lookup(manifest, path):
    """(found, value): whether a manifest sets the field at a fieldsV1 path, and its value there.

    An "f:" key names a map field, a "k:" key the list element whose fields match it and a "v:" key
    a set element. Any other key ("i:" positions) is taken as set to an unknown value, so that the
    plan stops for review.
    """
    value = manifest
    for key in path:
        kind, _, name = key.partition(":")
        if kind == "f" and isinstance(value, dict) and name in value:
            value = value[name]
        elif kind == "k" and isinstance(value, list):
            wanted = json.loads(name)
            matches = [item for item in value
                       if isinstance(item, dict) and all(item.get(field, KEY_DEFAULTS.get(field)) == want
                                                         for field, want in wanted.items())]
            if not matches:
                return False, None
            value = matches[0]
        elif kind == "v" and isinstance(value, list):
            element = json.loads(name)
            return element in value, element
        elif kind in ("f", "k", "v"):
            return False, None
        else:
            return True, None
    return True, value


def sets(manifest, path):
    """Whether a manifest sets the field at a fieldsV1 path, including an element of a keyed list."""
    return lookup(manifest, path)[0]


def analyse(namespace, kind, name, live, values=None):
    """(patch, unowned): the guarded patch for one object, and the fields left without a manager."""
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
        return [], []
    # A Helm apply entry outlives de-adoption, which removes only the ownership metadata; both must hold.
    labels, annotations = meta.get("labels") or {}, meta.get("annotations") or {}
    owner = (labels.get("app.kubernetes.io/managed-by"), annotations.get("meta.helm.sh/release-name"),
             annotations.get("meta.helm.sh/release-namespace"), annotations.get("helm.sh/resource-policy"))
    if owner != ("Helm", RELEASE, namespace, "keep"):
        raise ValueError(f"{namespace}/{kind}/{name} is not adopted by the {RELEASE} release of {namespace}; "
                         "adopt and apply it first")
    if not any(entry.get("manager") == HELM and entry.get("operation") == "Apply" for entry in kept):
        raise ValueError(f"{namespace}/{kind}/{name} has no server-side apply by Helm yet; adopt and apply it first")
    manifest = rendered(namespace, kind, name, values)
    owned_elsewhere = set().union(*(leaves(entry.get("fieldsV1")) for entry in kept))
    only = sorted(set().union(*(leaves(entry.get("fieldsV1")) for entry in removed)) - owned_elsewhere)
    removals, unowned = [], []
    for path in only:
        if path in REMOVABLE or path == ("f:metadata",):
            continue  # The map itself; it stays while any of its keys does.
        if path[:-1] not in REMOVABLE:
            # A value the render sets is Helm's unless a client-side update took it, and the value
            # that update wrote would stay, unowned, until Helm applies again; stop for review as for
            # a data key. A map or list element is only structure: each value in it is checked on
            # its own path. An atomic map or list is one value.
            if not structure(entries, path) and sets(manifest, path):
                raise ValueError(f"{namespace}/{kind}/{name}: {'.'.join(path)} is set by the reviewed render, "
                                 f"yet only {MANAGER} owns it; review it before dropping the manager")
            # Its value stays; only its ownership goes. Listed for review.
            unowned.append(".".join(key.split(":", 1)[1] if ":" in key else key for key in path))
            continue
        if path in PROTECTED or sets(manifest, path):
            raise ValueError(f"{namespace}/{kind}/{name}: {'.'.join(path)} is set by the reviewed render, "
                             f"yet only {MANAGER} owns it; review it before removing anything")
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
    ], unowned


def manager_patch(namespace, kind, name, live, values=None):
    return analyse(namespace, kind, name, live, values)[0]


def plan(kubeconfig, context, namespace=None, read=read_live, values=None):
    allowlist = yaml.safe_load(ALLOWLIST.read_text())
    values = values or source_values()
    result = []
    for ns in ([namespace] if namespace else allowlist):
        for kind, names in allowlist[ns].items():
            for name in names:
                patch, unowned = analyse(ns, kind, name, read(kubeconfig, context, ns, kind, name), values)
                result.append({"namespace": ns, "kind": kind, "name": name, "patch": patch, "unowned": unowned})
    return result


def verify(kubeconfig, context, items, read=read_live, values=None):
    """Refuse a plan unless each item is an allowlisted object, once, whose patch is planned again the same."""
    allowlist = yaml.safe_load(ALLOWLIST.read_text())
    values = values or source_values()
    if not isinstance(items, list) or not items:
        raise ValueError("The plan is not a non-empty list")
    seen = set()
    for item in items:
        if not isinstance(item, dict) or set(item) - {"namespace", "kind", "name", "patch", "unowned"}:
            raise ValueError("Unexpected plan entry")
        key = (item.get("namespace"), item.get("kind"), item.get("name"))
        if key[0] not in allowlist or key[2] not in allowlist[key[0]].get(key[1], []) or key in seen:
            raise ValueError("The plan names an object outside the allowlist, or one twice: %s/%s/%s" % key)
        seen.add(key)
        if item["patch"] != manager_patch(*key, read(kubeconfig, context, *key), values):
            raise ValueError("The plan for %s/%s/%s differs from a plan of the live object; plan again" % key)
    return len(items)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", choices=yaml.safe_load(ALLOWLIST.read_text()))
    parser.add_argument("--verify", type=Path, metavar="PLAN",
                        help="Plan again from the live objects and refuse PLAN unless it holds the same patches")
    args = parser.parse_args()
    if args.verify:
        print(f"Verified {verify(args.kubeconfig, args.context, json.loads(args.verify.read_text()))} plan entries.")
    else:
        print(json.dumps(plan(args.kubeconfig, args.context, args.namespace), indent=2))
