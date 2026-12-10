# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""The hosted Jaeger configs set their telemetry resource as an attributes list.

The inline map form (`resource: {service.name: jaeger}`) makes every start log
"Using legacy service.telemetry.resource inline map format". Core's
cmd/jaeger/internal/telemetry_resource_test.go guarded these files until core
removed its copies (jaegertracing/jaeger#10420); core moved them to the
attributes form in jaegertracing/jaeger#10244.
"""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
CONFIGS = {"OCI": ROOT / "examples/oci/config.yaml", "otel-demo": ROOT / "examples/otel-demo/jaeger-config.yaml"}


def telemetry_resource(path):
    return (yaml.safe_load(path.read_text())["service"].get("telemetry") or {}).get("resource")


class TelemetryResourceTest(unittest.TestCase):
    def test_no_hosted_config_uses_the_inline_map_form(self):
        for stack, path in CONFIGS.items():
            with self.subTest(stack):
                resource = telemetry_resource(path)
                if resource is not None:
                    self.assertEqual(["attributes"], list(resource))
                    for attribute in resource["attributes"]:
                        self.assertEqual({"name", "value"}, set(attribute))

    def test_oci_jaeger_names_its_own_telemetry_service(self):
        self.assertEqual({"attributes": [{"name": "service.name", "value": "jaeger"}]},
                         telemetry_resource(CONFIGS["OCI"]))


if __name__ == "__main__":
    unittest.main()
