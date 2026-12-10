# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""The hosted Collector pipelines batch in exporter queues, not in the deprecated batch processor.

Core's cmd/jaeger/internal/batching_config_test.go guarded these files until core
removed its copies (jaegertracing/jaeger#10420). The settings are the ones core
migrated them to in jaegertracing/jaeger#10155.
"""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
OTEL_JAEGER = ROOT / "examples/otel-demo/jaeger-config.yaml"
OCI_JAEGER = ROOT / "examples/oci/config.yaml"
OTEL_DEMO_VALUES = ROOT / "examples/otel-demo/otel-demo-values.yaml"

# A batch flushes at 8192 spans or after 200ms and has no upper size bound.
SPAN_BATCH = {"enabled": True, "sizer": "items", "min_size": 8192, "max_size": 0, "flush_timeout": "200ms"}
# Jaeger's single batching stage: one consumer over 8192 request slots, blocking when
# full and acknowledging on enqueue. A slot is held until its export completes, so
# 8192 one-span requests can still fill a batch.
JAEGER_QUEUE = {"sizer": "requests", "num_consumers": 1, "queue_size": 8192, "block_on_overflow": True,
                "wait_for_result": False, "batch": SPAN_BATCH}


def load(path):
    return yaml.safe_load(path.read_text())


def demo_collector():
    return load(OTEL_DEMO_VALUES)["opentelemetry-collector"]["alternateConfig"]


def batch_processors(names):
    # A component ID is type[/name].
    return [name for name in names or [] if name.split("/", 1)[0] == "batch"]


class BatchingConfigTest(unittest.TestCase):
    def test_no_hosted_collector_uses_the_batch_processor(self):
        configs = {"otel-demo Jaeger": load(OTEL_JAEGER), "OCI Jaeger": load(OCI_JAEGER),
                   "otel-demo Collector": demo_collector()}
        for label, config in configs.items():
            with self.subTest(label):
                self.assertEqual([], batch_processors(config.get("processors")))
                for pipeline, spec in config["service"]["pipelines"].items():
                    self.assertEqual([], batch_processors(spec.get("processors")), pipeline)

    def test_otel_demo_jaeger_batches_in_its_storage_exporter_queue(self):
        config = load(OTEL_JAEGER)
        self.assertEqual({"receivers": ["otlp"], "exporters": ["jaeger_storage_exporter"]},
                         config["service"]["pipelines"]["traces"])
        self.assertEqual({"enabled": True, **JAEGER_QUEUE}, config["exporters"]["jaeger_storage_exporter"]["queue"])

    def test_oci_jaeger_batches_once_before_the_spanmetrics_fanout(self):
        config = load(OCI_JAEGER)
        traces = config["service"]["pipelines"]["traces"]
        self.assertEqual(["queue_batch"], traces["processors"])
        self.assertEqual(["jaeger_storage_exporter", "spanmetrics"], traces["exporters"])
        self.assertEqual(JAEGER_QUEUE, config["processors"]["queue_batch"])
        # With its own queue off, the storage exporter adds no second batching stage.
        self.assertEqual({"enabled": False}, config["exporters"]["jaeger_storage_exporter"]["queue"])

    def test_demo_collector_batches_in_its_jaeger_exporter_queue(self):
        config = demo_collector()
        self.assertEqual(["otlp/jaeger"], config["service"]["pipelines"]["traces"]["exporters"])
        # Only the batch is set: the queue keeps the OTLP exporter's defaults.
        self.assertEqual({"batch": SPAN_BATCH}, config["exporters"]["otlp/jaeger"]["sending_queue"])


if __name__ == "__main__":
    unittest.main()
