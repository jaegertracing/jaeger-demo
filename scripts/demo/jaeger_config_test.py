# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import re
import shutil
import tempfile
import unittest

import yaml

from jaeger_config import DIGITS, LABELS, ROOT, STACKS, checksums, file_checksum

# A label key's optional prefix is a DNS subdomain; its name and every value are at most
# 63 alphanumerics, '-', '_' or '.', beginning and ending with an alphanumeric.
LABEL_NAME = re.compile(r"[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?")
LABEL_PREFIX = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")


def pod_labels(stack, root=ROOT):
    values = yaml.safe_load((root / STACKS[stack]["values"]).read_text())
    return values.get("allInOne", {}).get("podLabels", {})


class JaegerConfigChecksumTest(unittest.TestCase):
    def test_each_stack_commits_the_checksums_of_its_configuration(self):
        # Nothing else rolls the all-in-one Pod when only its configuration changes.
        for stack, files in STACKS.items():
            with self.subTest(stack=stack):
                labels = pod_labels(stack)
                for label, value in checksums(stack).items():
                    self.assertEqual(
                        value, labels.get(label),
                        f"{files['values']} has a stale allInOne.podLabels {label}. Set it to the value that "
                        "`python3 scripts/demo/jaeger_config.py checksums` prints for this file.")

    def test_the_labels_are_strings_that_kubernetes_accepts(self):
        for stack in STACKS:
            for key, value in pod_labels(stack).items():
                with self.subTest(stack=stack, label=key):
                    # Unquoted, a value such as 1234e567 would load as a number.
                    self.assertIsInstance(value, str)
                    self.assertRegex(value, rf"^[0-9a-f]{{{DIGITS}}}$")
                    self.assertTrue(LABEL_NAME.fullmatch(value))
                    prefix, name = key.split("/")
                    self.assertTrue(LABEL_PREFIX.fullmatch(prefix) and len(prefix) <= 253)
                    self.assertTrue(LABEL_NAME.fullmatch(name))

    def test_the_labels_leave_the_selector_alone(self):
        # The chart selects the all-in-one Pod by these; the checksums only add to them.
        selector = {"app.kubernetes.io/name", "app.kubernetes.io/instance", "app.kubernetes.io/component"}
        for stack in STACKS:
            with self.subTest(stack=stack):
                self.assertEqual(set(LABELS.values()), set(pod_labels(stack)))
                self.assertFalse(selector & set(pod_labels(stack)))

    def test_helmfile_passes_the_files_that_are_checksummed(self):
        state = yaml.safe_load((ROOT / "helmfile.yaml").read_text())
        releases = {release["namespace"]: release for release in state["releases"] if release["name"] == "jaeger"}
        self.assertEqual({files["namespace"] for files in STACKS.values()}, set(releases))
        for stack, files in STACKS.items():
            with self.subTest(stack=stack):
                release = releases[files["namespace"]]
                self.assertEqual({value: files[value] for value in LABELS},
                                 {entry["name"]: entry["file"] for entry in release["set"]})
                self.assertIn(files["values"], release["values"])

    def test_both_deploy_scripts_pass_the_files_that_are_checksummed(self):
        # Each script runs helm from its own directory or names it through SCRIPT_DIR.
        for stack, script, directory in (("oci", "examples/oci/deploy-all.sh", "."),
                                         ("otel", "examples/otel-demo/deploy-all.sh", "$SCRIPT_DIR")):
            with self.subTest(stack=stack):
                source = (ROOT / script).read_text()
                userconfig = Path(STACKS[stack]["userconfig"]).name
                passed = re.findall(r"--set-file userconfig=\"([^\"]+)\"", source)
                self.assertTrue(passed)
                self.assertEqual({f"{directory}/{userconfig}"}, set(passed))
                values = re.findall(r"-f \"?([^\"\s]+jaeger-values\.yaml)\"?", source)
                self.assertEqual({f"{directory}/jaeger-values.yaml"}, set(values))
                # ui_config_test.py checks that both scripts pass the shared UI configuration.

    def test_each_checksum_follows_its_own_file_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shutil.copytree(ROOT / "examples", root / "examples", ignore=shutil.ignore_patterns("helm-charts"))
            for stack, files in STACKS.items():
                with self.subTest(stack=stack):
                    before = checksums(stack, root)
                    self.assertEqual(checksums(stack), before)
                    # The values file is not part of the checksum, or committing it would change it.
                    with (root / files["values"]).open("a") as handle:
                        handle.write("# trailing comment\n")
                    self.assertEqual(before, checksums(stack, root))
            for value, label in LABELS.items():
                with self.subTest(file=value):
                    before = {stack: checksums(stack, root) for stack in STACKS}
                    changed = {STACKS[stack][value] for stack in STACKS}
                    for path in changed:
                        with (root / path).open("a") as handle:
                            handle.write("\n")
                    for stack in STACKS:
                        after = checksums(stack, root)
                        self.assertNotEqual(before[stack][label], after[label])
                        # The other file's label stays, so an apply restarts nothing it does not have to.
                        for other in set(LABELS.values()) - {label}:
                            self.assertEqual(before[stack][other], after[other])

    def test_the_checksum_is_the_sha256_prefix_of_the_file_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.yaml"
            path.write_bytes(b"")
            self.assertEqual("e3b0c44298fc1c149afbf4c8996fb924", file_checksum(path))


if __name__ == "__main__":
    unittest.main()
