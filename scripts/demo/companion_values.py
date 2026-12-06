#!/usr/bin/env python3
# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""Render inputs for the supplemental chart from the original deploy script sources.

Run with `checksums` to print the value each generator Deployment commits in its pod template.
"""

import hashlib
import json
from pathlib import Path
import sys

import yaml


ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = {
    "default": ("oci/ingress.yaml", "oci/prometheus-svc.yaml", "oci/load-generator/load-generator.yaml"),
    "jaeger": ("otel-demo/jaeger-query-service.yaml", "otel-demo/load-generator.yaml", "otel-demo/ingress/ingress-jaeger.yaml"),
    "opensearch": ("otel-demo/ingress/ingress-opensearch.yaml",),
    "otel-demo": ("otel-demo/ingress/ingress-otel-demo.yaml",),
}
# Both hosted demos load the same parameterized standard-library generator; each stack's
# Deployment sets its own TARGET_URL and SLEEP_SECONDS.
GENERATORS = {
    "default": ("trace-generator/generate_traces.py",),
    "jaeger": ("trace-generator/generate_traces.py",),
}
# Each generator reads its script from the trace-script ConfigMap, which rolls no Pod when it
# changes. The Deployment therefore commits the SHA-256 of that ConfigMap's data in its pod
# template: a changed script is a changed template, and nothing else restarts the generator.
CHECKSUM = "checksum/trace-script"


def generator_data(namespace, root=ROOT):
    # kubectl create configmap --from-file uses the basename and the full file.
    return {Path(path).name: (root / "examples" / path).read_bytes().decode("utf-8") for path in GENERATORS[namespace]}


def data_checksum(data):
    """The SHA-256 of a trace-script ConfigMap's data, as a pod template commits it."""
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def script_checksum(namespace, root=ROOT):
    return data_checksum(generator_data(namespace, root))


def source_values(root=ROOT):
    examples = root / "examples"
    companions = {}
    for namespace, paths in MANIFESTS.items():
        objects = []
        for path in paths:
            objects.extend(yaml.safe_load_all((examples / path).read_text()))
        if namespace in GENERATORS:
            objects.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "trace-script"},
                            "data": generator_data(namespace, root)})
        companions[namespace] = {"objects": objects}
    return {"companions": companions}


if __name__ == "__main__":
    if sys.argv[1:] == ["checksums"]:
        for generator in GENERATORS:
            print(f"{generator} {CHECKSUM}: {script_checksum(generator)}")
    else:
        print(json.dumps(source_values(), indent=2))
