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
                                         "meta.helm.sh/release-namespace": "default",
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

    def test_a_field_outside_data_labels_and_annotations_keeps_its_value_and_is_listed(self):
        live = config_map()
        live["metadata"]["managedFields"][0]["fieldsV1"]["f:spec"] = {"f:progressDeadlineSeconds": {}}
        patch, unowned = managers.analyse("default", "ConfigMap", "trace-script", live)
        self.assertEqual(["spec.progressDeadlineSeconds"], unowned)
        self.assertNotIn("/spec/progressDeadlineSeconds", [op["path"] for op in patch])
        self.assertEqual(managers.manager_patch("default", "ConfigMap", "trace-script", config_map()), patch)

    def test_a_rendered_field_outside_data_labels_and_annotations_stops_the_plan(self):
        container = 'k:{"name":"trace-generator"}'
        env = 'k:{"name":"SLEEP_SECONDS"}'
        rendered = {"f:spec": {"f:template": {"f:spec": {"f:containers": {container: {"f:env": {env: {"f:value": {}}}}}}}}}
        absent = {"f:spec": {"f:template": {"f:spec": {"f:containers": {container: {
            "f:env": {'k:{"name":"NOT_RENDERED"}': {".": {}, "f:value": {}}}, "f:resources": {}}}}}}}
        # Rendered structure alone: the container element and its env list, whose values Helm owns.
        containers = {container: {".": {}, "f:env": {".": {}}}}
        # The manager created the pod template's annotations; Helm since took the one key in them,
        # which leaves the map an empty set in the manager's entry.
        structure = {"f:spec": {"f:template": {"f:spec": {"f:containers": containers},
                                               "f:metadata": {"f:labels": {".": {}}, "f:annotations": {}}}}}
        helm_keys = {"f:spec": {"f:template": {"f:metadata": {"f:annotations": {"f:checksum/trace-script": {}},
                                                              "f:labels": {"f:app": {}}},
                                               "f:spec": {"f:containers": {container: {"f:env": {env: {
                                                   "f:value": {}}}}}}}}}

        def deployment(fields, helm=None):
            live = config_map()
            live.update(apiVersion="apps/v1", kind="Deployment")
            live["metadata"]["name"] = "trace-generator"
            del live["data"]
            live["metadata"]["managedFields"][0]["fieldsV1"] = dict(fields, **{"f:metadata": {
                "f:annotations": {"f:" + LAST_APPLIED: {}}}})
            live["metadata"]["managedFields"][1]["fieldsV1"] = dict(helm or {}, **{"f:metadata": {
                "f:labels": {"f:app.kubernetes.io/managed-by": {}}}})
            return live

        # A client-side update took a rendered environment value from Helm: stop for review.
        with self.assertRaisesRegex(ValueError, "set by the reviewed render"):
            managers.analyse("default", "Deployment", "trace-generator", deployment(rendered))
        _, unowned = managers.analyse("default", "Deployment", "trace-generator", deployment(structure, helm_keys))
        self.assertEqual(['spec.template.metadata.annotations', 'spec.template.metadata.labels',
                          'spec.template.spec.containers.{"name":"trace-generator"}',
                          'spec.template.spec.containers.{"name":"trace-generator"}.env'], unowned)
        # Without Helm's keys inside it, the same empty set is an atomic value the render sets.
        with self.assertRaisesRegex(ValueError, "set by the reviewed render"):
            managers.analyse("default", "Deployment", "trace-generator", deployment(structure))
        # Fields the render does not set keep their values and are listed.
        _, unowned = managers.analyse("default", "Deployment", "trace-generator", deployment(absent))
        self.assertEqual(sorted(unowned), unowned)
        self.assertEqual(3, len(unowned), unowned)
        self.assertTrue(all("NOT_RENDERED" in path or path.endswith("resources") for path in unowned), unowned)

    def test_rendered_port_and_atomic_values_stop_the_plan_against_the_real_render(self):
        def adopted(kind, name, fields):
            live = config_map()
            live.update(apiVersion=managers.API[kind], kind=kind)
            live["metadata"]["name"] = name
            del live["data"]
            live["metadata"]["managedFields"][0]["fieldsV1"] = fields
            live["metadata"]["managedFields"][1]["fieldsV1"] = {"f:metadata": {
                "f:labels": {"f:app.kubernetes.io/managed-by": {}}}}
            return live

        # The render leaves out the port's protocol; the server keys the element with TCP.
        port = {"f:spec": {"f:ports": {'k:{"port":9090,"protocol":"TCP"}': {"f:targetPort": {}}}}}
        # An Ingress's rules are atomic: one value, owned whole as an empty set.
        rules = {"f:spec": {"f:rules": {}}}
        for kind, name, fields in (("Service", "prometheus", port), ("Ingress", "jaeger-demo-ingress", rules)):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "set by the reviewed render"):
                managers.analyse("default", kind, name, adopted(kind, name, fields))
        # A port the render does not have keeps its value and is listed.
        other = {"f:spec": {"f:ports": {'k:{"port":9091,"protocol":"TCP"}': {".": {}, "f:targetPort": {}}}}}
        _, unowned = managers.analyse("default", "Service", "prometheus", adopted("Service", "prometheus", other))
        self.assertEqual(2, len(unowned), unowned)

    def test_sets_follows_maps_keyed_lists_and_sets(self):
        manifest = {"spec": {"ports": [{"port": 80, "protocol": "TCP", "name": "http"}], "finalizers": ["a"]}}
        self.assertTrue(managers.sets(manifest, ("f:spec", "f:ports", 'k:{"port":80,"protocol":"TCP"}', "f:name")))
        self.assertFalse(managers.sets(manifest, ("f:spec", "f:ports", 'k:{"port":81,"protocol":"TCP"}')))
        self.assertFalse(managers.sets(manifest, ("f:spec", "f:ports", 'k:{"port":80,"protocol":"TCP"}', "f:targetPort")))
        self.assertTrue(managers.sets(manifest, ("f:spec", "f:finalizers", 'v:"a"')))
        self.assertFalse(managers.sets(manifest, ("f:spec", "f:finalizers", 'v:"b"')))
        self.assertTrue(managers.sets(manifest, ("f:spec", "f:ports", "i:0")))
        self.assertEqual((True, "http"), managers.lookup(manifest, ("f:spec", "f:ports", 'k:{"port":80,"protocol":"TCP"}',
                                                                     "f:name")))
        self.assertFalse(managers.sets(manifest, ("f:status",)))
        # A key field the server defaulted matches the render that leaves it out.
        self.assertTrue(managers.sets({"ports": [{"port": 80}]}, ("f:ports", 'k:{"port":80,"protocol":"TCP"}')))
        self.assertFalse(managers.sets({"ports": [{"port": 80}]}, ("f:ports", 'k:{"port":80,"protocol":"UDP"}')))

    def test_refuses_what_it_cannot_patch_safely(self):
        cases = {}
        rendered_key = config_map()
        # A client-side update took the rendered key from Helm: never remove what the render sets.
        rendered_key["metadata"]["managedFields"][1]["fieldsV1"]["f:data"] = {}
        cases["a key the reviewed render sets"] = rendered_key
        protected = config_map()
        protected["metadata"]["managedFields"][2]["fieldsV1"] = {}
        protected["metadata"]["managedFields"][0]["fieldsV1"]["f:metadata"]["f:annotations"]["f:helm.sh/resource-policy"] = {}
        cases["Helm's ownership metadata"] = protected
        unapplied = config_map()
        unapplied["metadata"]["managedFields"][1]["operation"] = "Update"
        cases["no server-side apply by Helm"] = unapplied
        # De-adoption removes the ownership metadata but leaves Helm's old apply entry behind.
        for label, (field, key, value) in {
                "de-adopted": ("labels", "app.kubernetes.io/managed-by", None),
                "another release": ("annotations", "meta.helm.sh/release-name", "foreign"),
                "another release namespace": ("annotations", "meta.helm.sh/release-namespace", "jaeger"),
                "no release name": ("annotations", "meta.helm.sh/release-name", None),
                "a delete policy": ("annotations", "helm.sh/resource-policy", "delete"),
                "no keep policy": ("annotations", "helm.sh/resource-policy", None)}.items():
            changed = config_map()
            if value is None:
                del changed["metadata"][field][key]
            else:
                changed["metadata"][field][key] = value
            cases[label] = changed
        bare = config_map()
        del bare["metadata"]["labels"]
        cases["no labels at all"] = bare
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
        # Twelve adopted objects and opensearch-demo-refused-routes, which Helm created (#220).
        self.assertEqual(13, len(expected))
        read = []

        def fake_read(kubeconfig, context, ns, kind, name):
            read.append((ns, kind, name))
            live = config_map()
            live["kind"], live["apiVersion"] = kind, managers.API[kind]
            live["metadata"].update(namespace=ns, name=name)
            live["metadata"]["annotations"]["meta.helm.sh/release-namespace"] = ns
            return live

        result = managers.plan("cfg", "ctx", read=fake_read)
        self.assertEqual(expected, read)
        self.assertEqual(expected, [(item["namespace"], item["kind"], item["name"]) for item in result])
        source = Path(managers.__file__).read_text()
        self.assertIn('"--show-managed-fields"', source)


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.live = config_map()
        self.read = lambda kubeconfig, context, ns, kind, name: copy.deepcopy(self.live)
        self.item = {"namespace": "default", "kind": "ConfigMap", "name": "trace-script",
                     "patch": managers.manager_patch("default", "ConfigMap", "trace-script", self.live), "unowned": []}

    def test_accepts_the_plan_it_would_make_again(self):
        self.assertEqual(1, managers.verify("cfg", "ctx", [self.item], read=self.read))

    def test_refuses_any_plan_it_would_not_make_from_the_live_object(self):
        def item(change):
            changed = copy.deepcopy(self.item)
            change(changed)
            return [changed]

        cases = {
            "an extra operation": item(lambda i: i["patch"].append({"op": "remove", "path": "/spec/replicas"})),
            "Helm dropped from the managers": item(lambda i: i["patch"][2].update(value=i["patch"][2]["value"][1:])),
            "a second replacement": item(lambda i: i["patch"].append(dict(i["patch"][2], value=[]))),
            "an object outside the allowlist": item(lambda i: i.update(name="jaeger-demo-deployment-revisions")),
            "an unknown key": item(lambda i: i.update(command="rm")),
            "the same object twice": [self.item, self.item],
            "nothing": [],
        }
        for name, plan in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                managers.verify("cfg", "ctx", plan, read=self.read)
        # A plan made before another write differs from a plan of the live object now.
        self.live["metadata"]["resourceVersion"] = "43"
        with self.assertRaisesRegex(ValueError, "plan again"):
            managers.verify("cfg", "ctx", [self.item], read=self.read)


class ApplyScriptTest(unittest.TestCase):
    def run_script(self, plan, raw=None, swap=None):
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            (temp / "plan.json").write_text(raw if raw is not None else json.dumps(plan))
            (temp / "live.json").write_text(json.dumps(config_map()))
            (temp / "swap.json").write_text(json.dumps(swap) if swap is not None else "")
            stub = temp / "bin" / "kubectl"
            stub.parent.mkdir()
            # Reads answer with the live ConfigMap and, given a swap, then replace the plan file as
            # another session would; every other call is a write, recorded.
            stub.write_text('#!/usr/bin/env bash\ncase " $* " in *" get "*) cat "$LIVE"; '
                            '[[ -s "$SWAP" ]] && cp "$SWAP" "$PLAN"; exit 0 ;; esac\n'
                            'printf "%s\\n" "$*" >> "$CALLS"\n')
            stub.chmod(0o755)
            env = dict(os.environ, PATH=f"{stub.parent}:{os.environ['PATH']}", CALLS=str(temp / "calls"),
                       LIVE=str(temp / "live.json"), SWAP=str(temp / "swap.json"), PLAN=str(temp / "plan.json"))
            result = subprocess.run(["bash", str(SCRIPT), str(temp / "plan.json"), "cfg", "ctx"], env=env,
                                    capture_output=True, text=True)
            calls = (temp / "calls").read_text().splitlines() if (temp / "calls").exists() else []
            return result, calls

    def planned(self):
        live = config_map()
        return [{"namespace": "default", "kind": "ConfigMap", "name": "trace-script",
                 "patch": managers.manager_patch("default", "ConfigMap", "trace-script", live)}]

    def test_applies_each_nonempty_patch_once(self):
        result, calls = self.run_script(self.planned())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, len(calls))
        self.assertIn("--namespace default patch ConfigMap trace-script --type=json --patch", calls[0])
        self.assertIn("Applied 1 managedFields patches.", result.stdout)

    def test_applies_the_verified_snapshot_when_the_plan_file_changes_after_verification(self):
        planned = self.planned()
        swapped = copy.deepcopy(planned)
        swapped[0]["patch"].append({"op": "replace", "path": "/spec/replicas", "value": 0})
        result, calls = self.run_script(planned, swap=swapped)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, len(calls))
        self.assertIn(json.dumps(planned[0]["patch"], separators=(",", ":")), calls[0])
        self.assertNotIn("/spec/replicas", calls[0])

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
            "a second replacement": lambda p: p.append(dict(p[2])),
            # Passes the shape check; only planning again from the live object refuses it.
            "Helm dropped from the managers": lambda p: p[2].update(value=p[2]["value"][1:]),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                result, calls = self.run_script(mutate(change))
                self.assertEqual(1, result.returncode)
                self.assertEqual([], calls)
                self.assertTrue("Unexpected patch plan" in result.stderr or "nothing was changed" in result.stderr)
        result, calls = self.run_script([{"namespace": "default", "kind": "Secret", "name": "x", "patch": []}])
        self.assertEqual((1, []), (result.returncode, calls))
        # A file with a second document is refused although the second one would pass alone.
        result, calls = self.run_script(None, raw='[{"namespace":"default","kind":"ConfigMap","name":"trace-script",'
                                                  '"patch":[{"op":"replace","path":"/spec","value":{}}]}]\n[]\n')
        self.assertEqual((1, []), (result.returncode, calls))
        # An allowlisted kind, but not an allowlisted object.
        stray = copy.deepcopy(self.planned())
        stray[0]["name"] = "jaeger-demo-deployment-revisions"
        result, calls = self.run_script(stray)
        self.assertEqual((1, []), (result.returncode, calls))


if __name__ == "__main__":
    unittest.main()
