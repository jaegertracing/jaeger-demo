# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path
import re
import unittest

import yaml

import deploy

ROOT = Path(__file__).resolve().parents[2]
SHARED = "examples/shared/ui-config.json"


class SharedUIConfigTest(unittest.TestCase):
    def test_the_examples_hold_one_ui_configuration(self):
        found = sorted(str(path.relative_to(ROOT)) for path in (ROOT / "examples").rglob("ui-config*.json")
                       if "helm-charts" not in path.parts)
        self.assertEqual([SHARED], found)
        self.assertIn("tracking", json.loads((ROOT / SHARED).read_text()))

    def test_both_helmfile_jaeger_releases_set_the_shared_file(self):
        state = yaml.safe_load((ROOT / "helmfile.yaml").read_text())
        files = {release["namespace"]: [entry["file"] for entry in release["set"] if entry["name"] == "uiconfig"]
                 for release in state["releases"] if release["name"] == "jaeger"}
        self.assertEqual({"default": [SHARED], "jaeger": [SHARED]}, files)

    def test_both_deploy_scripts_pass_the_shared_file(self):
        oci = (ROOT / "examples/oci/deploy-all.sh").read_text()
        # The script runs from its own directory; the local and the hosted install both pass the file.
        self.assertEqual(['"../shared/ui-config.json"'] * 2, re.findall(r"--set-file uiconfig=(\S+)", oci))
        otel = (ROOT / "examples/otel-demo/deploy-all.sh").read_text()
        self.assertEqual(['"$SCRIPT_DIR/../shared/ui-config.json"'], re.findall(r"^UI_CONFIG_FILE=(.+)$", otel, re.M))
        self.assertEqual(['"$UI_CONFIG_FILE"'], re.findall(r"--set-file uiconfig=(\S+)", otel))
        for directory, script in (("oci", oci), ("otel-demo", otel)):
            self.assertTrue((ROOT / "examples" / directory / "../shared/ui-config.json").samefile(ROOT / SHARED))
            self.assertNotIn("oci/ui-config.json", script)

    def test_the_health_check_reads_the_shared_file(self):
        # No engine fingerprints component inputs any more (#204), so the health check is the
        # only reader besides the two deploy scripts and the two Helmfile releases above.
        self.assertIn(f'ROOT / "{SHARED}"', (ROOT / "scripts/demo/stack_health.py").read_text())



class BaseRenderUiConfigTest(unittest.TestCase):
    def test_a_base_render_of_an_older_checkout_reads_the_ui_config_where_that_checkout_keeps_it(self):
        import sys
        import tempfile
        sys.path.insert(0, str(Path(__file__).resolve().parent / "rehearsals/helmfile-applications"))
        try:
            import equivalence
        finally:
            sys.path.pop(0)
        self.assertEqual(deploy.ROOT / equivalence.UI_CONFIG, equivalence.ui_config())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "examples/oci").mkdir(parents=True)
            (root / equivalence.LEGACY_UI_CONFIG).write_text("{}")
            # A checkout from before the shared path renders from its own file.
            self.assertEqual(root / equivalence.LEGACY_UI_CONFIG, equivalence.ui_config(root))
            for stack in ("oci", "otel"):
                self.assertIn(f"uiconfig={root / equivalence.LEGACY_UI_CONFIG}", equivalence.legacy_jaeger(stack, root))
            (root / "examples/shared").mkdir()
            (root / equivalence.UI_CONFIG).write_text("{}")
            # Once the shared file exists, it is the one rendered.
            self.assertEqual(root / equivalence.UI_CONFIG, equivalence.ui_config(root))


if __name__ == "__main__":
    unittest.main()
