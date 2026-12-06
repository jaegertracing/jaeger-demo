#!/usr/bin/env python3
# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

import companion_managers as managers
from companion_values import ROOT


SCRIPT = ROOT / "scripts/demo/apply-manager-patches.sh"
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"


def entry(manager, fields, operation="Update"):
    return {"manager": manager, "operation": operation, "apiVersion": "v1", "fieldsType": "FieldsV1",
            "fieldsV1": fields}


def config_map():
    """A trace-script ConfigMap as the scripts created it, adopted, and since upgraded by Helm."""
    csa = {"f:data": {".": {}, "f:generate_traces.py": {}, "f:requirements.txt": {}},
           "f:metadata": {"f:annotations": {".": {}, "f:" + LAST_APPLIED: {}}}}
    helm = {"f:data": {"f:generate_traces.py": {}},
            "f:metadata": {"f:annotations": {"f:meta.helm.sh/release-name": {}},
                           "f:labels": {"f:app.kubernetes.io/managed-by": {}}}}
    patch = {"f:metadata": {"f:annotations": {"f:helm.sh/resource-policy": {}}}}
    return {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "trace-script", "namespace": "default", "uid": "u-1", "resourceVersion": "42",
                         "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {LAST_APPLIED: "{}", "meta.helm.sh/release-name": "demo-resources",
                                         "helm.sh/resource-policy": "keep"},
                         "managedFields": [entry(managers.MANAGER, csa), entry("helm", helm, "Apply"),
                                           entry("kubectl-patch", patch)]},
            "data": {"generate_traces.py": "print()\n", "requirements.txt": "requests\n"}}


class LeavesTest(unittest.TestCase):
    def test_a_dot_owns_the_node_and_an_empty_set_is_a_leaf(self):
        fields = {"f:data": {".": {}, "f:a": {}}, "f:spec": {"f:containers": {'k:{"name":"x"}': {".": {}, "f:image": {}}}}}
        self.assertEqual({("f:data",), ("f:data", "f:a"), ("f:spec", "f:containers", 'k:{"name":"x"}'),
                          ("f:spec", "f:containers", 'k:{"name":"x"}', "f:image")}, managers.leaves(fields))


class ManagerPatchTest(unittest.TestCase):
    def test_drops_the_manager_and_removes_only_the_fields_it_alone_owns(self):
        live = config_map()
        patch = managers.manager_patch("default", "ConfigMap", "trace-script", live)
        self.assertEqual([{"op": "test", "path": "/metadata/uid", "value": "u-1"},
                          {"op": "test", "path": "/metadata/resourceVersion", "value": "42"}], patch[:2])
        replace = patch[2]
        self.assertEqual(("replace", "/metadata/managedFields"), (replace["op"], replace["path"]))
        self.assertEqual(["helm", "kubectl-patch"], [e["manager"] for e in replace["value"]])
        # generate_traces.py is also Helm's and stays; the stale key and the kubectl annotation go.
        self.assertEqual([
            {"op": "test", "path": "/data/requirements.txt", "value": "requests\n"},
            {"op": "remove", "path": "/data/requirements.txt"},
            {"op": "test", "path": "/metadata/annotations/" + LAST_APPLIED.replace("/", "~1"), "value": "{}"},
            {"op": "remove", "path": "/metadata/annotations/" + LAST_APPLIED.replace("/", "~1")},
        ], patch[3:])

    def test_an_object_without_the_manager_needs_no_patch(self):
        live = config_map()
        live["metadata"]["managedFields"] = live["metadata"]["managedFields"][1:]
        self.assertEqual([], managers.manager_patch("default", "ConfigMap", "trace-script", live))

    def test_a_field_already_gone_is_not_removed_again(self):
        live = config_map()
        del live["data"]["requirements.txt"]
        patch = managers.manager_patch("default", "ConfigMap", "trace-script", live)
        self.assertNotIn("/data/requirements.txt", [op["path"] for op in patch])

    def test_refuses_what_it_cannot_patch_safely(self):
        cases = {}
        spec_only = config_map()
        spec_only["metadata"]["managedFields"][0]["fieldsV1"]["f:spec"] = {"f:replicas": {}}
        cases["a spec field only the manager owns"] = spec_only
        alone = config_map()
        alone["metadata"]["managedFields"] = alone["metadata"]["managedFields"][:1]
        cases["no other manager"] = alone
        unread = config_map()
        del unread["metadata"]["managedFields"]
        cases["managed fields not read"] = unread
        owned = config_map()
        owned["metadata"]["ownerReferences"] = [{"uid": "x"}]
        cases["an owned object"] = owned
        renamed = config_map()
        renamed["metadata"]["name"] = "other"
        cases["another object"] = renamed
        for name, live in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                managers.manager_patch("default", "ConfigMap", "trace-script", live)

    def test_the_plan_reads_every_allowlisted_object_with_its_managed_fields(self):
        allowlist = yaml.safe_load(managers.ALLOWLIST.read_text())
        expected = [(ns, kind, name) for ns, kinds in allowlist.items() for kind, names in kinds.items() for name in names]
        self.assertEqual(12, len(expected))
        read = []

        def fake_read(kubeconfig, context, ns, kind, name):
            read.append((ns, kind, name))
            live = config_map()
            live["kind"], live["apiVersion"] = kind, managers.API[kind]
            live["metadata"].update(namespace=ns, name=name)
            return live

        result = managers.plan("cfg", "ctx", read=fake_read)
        self.assertEqual(expected, read)
        self.assertEqual(expected, [(item["namespace"], item["kind"], item["name"]) for item in result])
        source = Path(managers.__file__).read_text()
        self.assertIn('"--show-managed-fields"', source)


class ApplyScriptTest(unittest.TestCase):
    def run_script(self, plan):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            (temp / "plan.json").write_text(json.dumps(plan))
            stub = temp / "bin" / "kubectl"
            stub.parent.mkdir()
            stub.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$CALLS"\n')
            stub.chmod(0o755)
            env = dict(os.environ, PATH=f"{stub.parent}:{os.environ['PATH']}", CALLS=str(temp / "calls"))
            result = subprocess.run(["bash", str(SCRIPT), str(temp / "plan.json"), "cfg", "ctx"], env=env,
                                    capture_output=True, text=True)
            calls = (temp / "calls").read_text().splitlines() if (temp / "calls").exists() else []
            return result, calls

    def planned(self):
        live = config_map()
        return [{"namespace": "default", "kind": "ConfigMap", "name": "trace-script",
                 "patch": managers.manager_patch("default", "ConfigMap", "trace-script", live)},
                {"namespace": "jaeger", "kind": "Service", "name": "jaeger-query-clusterip", "patch": []}]

    def test_applies_each_nonempty_patch_once(self):
        result, calls = self.run_script(self.planned())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, len(calls))
        self.assertIn("--namespace default patch ConfigMap trace-script --type=json --patch", calls[0])
        self.assertIn("Applied 1 managedFields patches.", result.stdout)

    def test_refuses_any_other_operation_before_a_write(self):
        def mutate(change):
            plan = copy.deepcopy(self.planned())
            change(plan[0]["patch"])
            return plan

        cases = {
            "a spec change": lambda p: p.append({"op": "replace", "path": "/spec/replicas", "value": 0}),
            "no resourceVersion test": lambda p: p.pop(1),
            "keeps the manager": lambda p: p[2]["value"].append({"manager": managers.MANAGER}),
            "an empty manager list": lambda p: p[2].update(value=[]),
            "a nested data path": lambda p: p.append({"op": "remove", "path": "/data/a/b"}),
            "the replace out of order": lambda p: p.insert(0, p.pop(2)),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                result, calls = self.run_script(mutate(change))
                self.assertEqual(1, result.returncode)
                self.assertEqual([], calls)
                self.assertIn("Unexpected patch plan", result.stderr)
        result, calls = self.run_script([{"namespace": "default", "kind": "Secret", "name": "x", "patch": []}])
        self.assertEqual((1, []), (result.returncode, calls))


if __name__ == "__main__":
    unittest.main()
