#!/usr/bin/env python3
# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""The configuration checksums each Jaeger all-in-one pod template commits.

The pinned Jaeger chart mounts the `user-config` and `ui-config` ConfigMaps into the
all-in-one Pod and puts no checksum of them in its pod template, so a changed
configuration changes only the ConfigMaps and Jaeger keeps running the old one. Each
stack's `jaeger-values.yaml` therefore commits a checksum of both files as
`allInOne.podLabels`, the only pod template field the chart lets a value set. A changed
file is then a changed pod template, and the Deployment rolls once when it is deployed.

Run with `checksums` to print the labels each stack's `jaeger-values.yaml` commits.
"""

import hashlib
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
UI_CONFIG = "examples/shared/ui-config.json"
# The files each stack passes as the chart's `userconfig` and `uiconfig` values, and the
# values file that commits their checksums. Both engines pass all three.
STACKS = {
    "oci": {"namespace": "default", "values": "examples/oci/jaeger-values.yaml",
            "userconfig": "examples/oci/config.yaml", "uiconfig": UI_CONFIG},
    "otel": {"namespace": "jaeger", "values": "examples/otel-demo/jaeger-values.yaml",
             "userconfig": "examples/otel-demo/jaeger-config.yaml", "uiconfig": UI_CONFIG},
}
# Named like the annotations the chart's main line adds (jaegertracing/helm-charts#765).
LABELS = {"userconfig": "checksum/user-config", "uiconfig": "checksum/ui-config"}
# A label value holds at most 63 characters, so a label carries the first 128 bits of the
# SHA-256. It detects a changed file; it is not a security control.
DIGITS = 32


def file_checksum(path):
    """The first DIGITS hexadecimal digits of the SHA-256 of the bytes Helm reads with --set-file."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:DIGITS]


def checksums(stack, root=ROOT):
    """{label: checksum} that the stack's all-in-one pod template must carry."""
    files = STACKS[stack]
    return {label: file_checksum(root / files[value]) for value, label in LABELS.items()}


if __name__ == "__main__":
    if sys.argv[1:] != ["checksums"]:
        sys.exit(f"usage: {sys.argv[0]} checksums")
    for stack, files in STACKS.items():
        print(f"{files['values']}:")
        print("  allInOne.podLabels:")
        for label, value in checksums(stack).items():
            print(f"    {label}: {value}")
