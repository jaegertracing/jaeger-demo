# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

import itertools
import json
import os
from pathlib import Path
import re
from urllib.parse import unquote_to_bytes, urlsplit
import shutil
import subprocess
import tempfile
import unittest
from copy import deepcopy
from unittest.mock import patch

import yaml

import companion_ownership as ownership
import stack_health
from companion_values import CHECKSUM, GENERATORS, MANIFESTS, ROOT, script_checksum, source_values


def nginx_normalized(path):
    """The path as nginx matches it: percent-decoded once, repeated slashes merged, dot segments resolved."""
    path = unquote_to_bytes(path.split("?", 1)[0]).decode("latin-1")
    path = re.sub("/+", "/", path)
    segments = []
    for segment in path.split("/"):
        if segment == ".":
            continue
        if segment == "..":
            if len(segments) > 1:
                segments.pop()
            continue
        segments.append(segment)
    normalized = "/".join(segments)
    if path.endswith(("/.", "/..")) and not normalized.endswith("/"):
        normalized += "/"
    return normalized


# Bytes nginx percent-encodes when it forwards a rewritten URI (NGX_ESCAPE_URI, the uri[] table of
# src/core/ngx_string.c, the same in nginx 1.21.6 and 1.27.1).
NGX_ESCAPE_URI = frozenset(range(0x21)) | frozenset(b'"#%<>?\\^`{|}') | frozenset(range(0x7F, 0x100))


def nginx_forwarded(path):
    """What opensearch-demo-ingress forwards with rewrite-target /$1: nginx's normalized path, escaped
    again, and the original query string."""
    escaped = "".join(chr(b) if b not in NGX_ESCAPE_URI else "%%%02X" % b
                      for b in nginx_normalized(path).encode("latin-1"))
    return escaped + ("?" + path.split("?", 1)[1] if "?" in path else "")


def hapi_normalize(path):
    """@hapi/call 9.0.1 Router.normalize, which Hapi 21 applies to every path it routes. Unlike
    nginx it merges no slashes, so ".." removes the empty segment between two of them."""
    if "%" in path:
        path = re.sub("%[0-9a-fA-F]{2}", lambda m: m.group(0).upper(), path)
        path = re.sub("%(?:2[146-9A-E]|3[0-9ABD]|4[0-9A-F]|5[0-9AF]|6[1-9A-F]|7[0-9AE])",
                      lambda m: chr(int(m.group(0)[1:], 16)), path)
    if "/." in path or path.startswith("."):
        segments, normalized = path.split("/"), []
        for segment in segments:
            if segment == "..":
                normalized = normalized[:-1]
            elif segment != ".":
                normalized.append(segment)
        if segments[-1] in (".", ".."):
            normalized.append("")
        lead, path = path.startswith("/"), "/".join(normalized)
        if lead and not path.startswith("/"):
            path = "/" + path
    return path


def whatwg_pathname(target):
    """The pathname of http://host<target> as a WHATWG URL parser (Node's URL) gives it: a backslash
    separates segments, "%2e" is a dot, and dot segments are resolved, but nothing is decoded."""
    path = re.sub("[\t\n\r]", "", re.split("[?#]", target, maxsplit=1)[0])
    parts, segments = re.split(r"[/\\]", path)[1:], []
    for last, part in ((i == len(parts) - 1, part) for i, part in enumerate(parts)):
        if part.lower() in ("..", ".%2e", "%2e.", "%2e%2e"):
            segments = segments[:-1] + ([""] if last else [])
        elif part.lower() in (".", "%2e"):
            segments += [""] if last else []
        else:
            segments.append("".join("%%%02X" % b if b <= 0x20 or b >= 0x7F or b in b'"<>`{}' else chr(b)
                                    for b in part.encode()))
    return "/" + "/".join(segments)


def dashboards_route(target):
    """The path OpenSearch Dashboards 3.10.0 routes a request target to. Hapi routes its normalized
    path, unless the workspace hook (plugin.ts) finds /w/<id> in the WHATWG form of the URL, removes
    it and has Hapi route what is left (#259)."""
    routed = hapi_normalize(re.split("[?#]", target, maxsplit=1)[0])
    seen = hapi_normalize(whatwg_pathname(target))
    workspace = re.match("/w/([^/]*)", seen)
    if workspace and workspace.group(1):
        routed = hapi_normalize(whatwg_pathname(seen[workspace.end():] or "/"))
    return routed


def reaches_usage_route(target):
    """Whether Dashboards would route the target to POST /api/ui_metric/report. Case and a trailing
    slash are ignored, so the check errs towards reaching it."""
    return dashboards_route(target).lower().rstrip("/") == "/api/ui_metric/report"


def ingress_refuses(rule, path):
    """Whether a path of the refusal Ingress matches the request, as ingress-nginx would."""
    normalized = nginx_normalized(path)
    return any(re.match(p["path"], normalized, re.IGNORECASE) for p in rule["http"]["paths"])


# Request targets that reach the usage-counter route when the original request URI is forwarded,
# although the refusal Ingress is in place: nginx matches a path without the route's segments
# (#259). The first three and the first backslash form answered 200 in production on December 9,
# both backslash forms reached the backend on kind with ingress-nginx v1.15.1, and the models
# above route the rest to it.
DETOURS = ("/api/ui_metric//../report", "/w/observability/api/ui_metric//../report",
           "/api/ui_metric//%2e%2e/report", "/w/observability/api/ui_metric//%2E%2E/report",
           "/api/ui_metric///../../report", "/api/ui_metric/x//../../report",
           "/w/observability/api\\ui_metric/../ui_metric/report", "/w/observability/api\\ui_metric\\report\\x/..")


class CompanionTest(unittest.TestCase):
    @staticmethod
    def render(namespace, values):
        return subprocess.run(
            ["helm", "template", "demo-resources", str(ROOT / "charts/demo-resources"),
             "--namespace", namespace, "--values", "-"],
            input=json.dumps(values), text=True, capture_output=True,
        )

    def test_all_named_resources_render_legacy_inputs_with_keep(self):
        inputs = source_values()
        # opensearch holds the adopted Ingress and the one that refuses the usage-counter route (#220).
        expected_counts = {"default": 6, "jaeger": 4, "opensearch": 2, "otel-demo": 1}
        self.assertEqual(expected_counts.keys(), inputs["companions"].keys())
        for ns, values in inputs["companions"].items():
            with self.subTest(namespace=ns):
                result = self.render(ns, values)
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs = list(yaml.safe_load_all(result.stdout))
                self.assertEqual(len(outputs), expected_counts[ns])
                wanted = {(o["kind"], o["metadata"]["name"]): deepcopy(o) for o in values["objects"]}
                for obj in outputs:
                    meta = obj["metadata"]
                    self.assertEqual(meta.pop("namespace"), ns)
                    self.assertEqual(meta["annotations"].pop("helm.sh/resource-policy"), "keep")
                    if not meta["annotations"]:
                        del meta["annotations"]
                    original = wanted.pop((obj["kind"], meta["name"]))
                    original["metadata"].pop("namespace", None)
                    self.assertEqual(obj, original)
                    if obj["kind"] == "ConfigMap":
                        for path in GENERATORS[ns]:
                            self.assertEqual(obj["data"][path.split("/")[-1]].encode(), (ROOT / "examples" / path).read_bytes())
                self.assertFalse(wanted)

    def test_every_supplemental_image_names_its_registry(self):
        # The OKE 1.37 node's container runtime enforces short-name mode and refused the short
        # name postgres:18.4 (#85). A full name does not depend on how a node resolves a short
        # one (#224).
        images = []
        for ns, values in source_values()["companions"].items():
            for obj in values["objects"]:
                pod = obj.get("spec", {}).get("template", {}).get("spec", {})
                for container in pod.get("initContainers", []) + pod.get("containers", []):
                    images.append((ns, obj["metadata"]["name"], container["image"]))
        # Both generators are checked; a new workload in these manifests is checked with them.
        self.assertLessEqual({("default", "trace-generator"), ("jaeger", "trace-generator")},
                             {(ns, name) for ns, name, _ in images})
        for ns, name, image in images:
            with self.subTest(namespace=ns, workload=name):
                registry, _, repository = image.partition("/")
                self.assertTrue(repository and ("." in registry or ":" in registry or registry == "localhost"),
                                f"{image} names no registry; write it in full, for example docker.io/library/python")

    @staticmethod
    def generator(objects):
        generator, = (obj for obj in objects if obj["kind"] == "Deployment" and any(
            volume.get("configMap", {}).get("name") == "trace-script"
            for volume in obj["spec"]["template"]["spec"]["volumes"]))
        return generator

    def test_each_generator_pod_template_commits_its_script_checksum(self):
        # Nothing restarts a generator, so its pod template must change whenever its script does.
        companions = source_values()["companions"]
        self.assertEqual(set(GENERATORS), {ns for ns, values in companions.items()
                                           if any(obj["metadata"]["name"] == "trace-script" for obj in values["objects"])})
        for ns in GENERATORS:
            with self.subTest(namespace=ns):
                manifest, = (path for path in MANIFESTS[ns] if "load-generator" in path)
                annotations = self.generator(companions[ns]["objects"])["spec"]["template"]["metadata"].get("annotations", {})
                self.assertEqual(
                    script_checksum(ns), annotations.get(CHECKSUM),
                    f"examples/{manifest} has a stale {CHECKSUM}. Set it to the value that "
                    "`python3 scripts/demo/companion_values.py checksums` prints for this namespace.")
                # The rendered release carries the script and the checksum of that same script.
                result = self.render(ns, companions[ns])
                self.assertEqual(result.returncode, 0, result.stderr)
                rendered = list(yaml.safe_load_all(result.stdout))
                script, = (obj for obj in rendered if obj["kind"] == "ConfigMap" and obj["metadata"]["name"] == "trace-script")
                digest = self.generator(rendered)["spec"]["template"]["metadata"]["annotations"][CHECKSUM]
                self.assertEqual(digest, script_checksum(ns))
                self.assertEqual(script["data"], {Path(path).name: (ROOT / "examples" / path).read_text()
                                                  for path in GENERATORS[ns]})

    def test_the_script_checksum_follows_every_file_of_the_configmap_and_nothing_else(self):
        # Both generators read the same shared script, so each namespace gets a fresh copy.
        for ns, paths in GENERATORS.items():
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                shutil.copytree(ROOT / "examples", root / "examples", ignore=shutil.ignore_patterns("helm-charts"))
                unchanged = script_checksum(ns, root)
                self.assertEqual(script_checksum(ns), unchanged)
                self.assertRegex(unchanged, r"^[0-9a-f]{64}$")
                # The Deployment manifest is not part of the checksum, or committing it would change it.
                manifest, = (path for path in MANIFESTS[ns] if "load-generator" in path)
                with (root / "examples" / manifest).open("a") as handle:
                    handle.write("# trailing comment\n")
                self.assertEqual(unchanged, script_checksum(ns, root))
                seen = {unchanged}
                for path in paths:
                    with (root / "examples" / path).open("a") as handle:
                        handle.write("# changed\n")
                    seen.add(script_checksum(ns, root))
                self.assertEqual(len(paths) + 1, len(seen), f"A changed file of {ns} left the checksum unchanged")

    def test_chart_fails_closed_on_unknown_missing_duplicate_and_foreign_objects(self):
        objects = source_values()["companions"]["opensearch"]["objects"]
        mutations = [
            ([], "missing resource"),
            (objects + objects, "duplicate resource"),
            ([dict(objects[0], kind="ClusterIssuer")], "unexpected resource"),
            ([dict(objects[0], metadata={"name": "unknown"})], "unexpected resource"),
            ([dict(objects[0], metadata=dict(objects[0]["metadata"], namespace="default"))], "foreign namespace"),
            ([dict(objects[0], apiVersion="v1")], "unexpected API version"),
            ([dict(objects[0], metadata=dict(objects[0]["metadata"], annotations={"helm.sh/hook": "pre-upgrade"}))],
             "hook annotation"),
            ([dict(objects[0], metadata=dict(objects[0]["metadata"],
                   annotations={"helm.sh/hook-delete-policy": "before-hook-creation"}))], "hook annotation"),
        ]
        for changed, error in mutations:
            with self.subTest(error=error):
                result = self.render("opensearch", {"objects": changed})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
        self.assertIn("unsupported demo namespace", self.render("kube-system", {"objects": []}).stderr)

    def test_ownership_plan_uses_named_reads_and_only_changes_metadata(self):
        seen = []
        def read(cmd, **kwargs):
            ns, kind, name = cmd[cmd.index("--namespace")+1], cmd[-3], cmd[-2]
            self.assertEqual(cmd, ["kubectl", "--kubeconfig", "fixture", "--context", "fixture",
                                   "--namespace", ns, "get", kind, name, "--output=json"])
            seen.append((ns, kind, name))
            value = {"apiVersion": ownership.API[kind], "kind": kind, "metadata": {
                "namespace": ns, "name": name, "uid": "known-uid", "resourceVersion": "9",
                "labels": {"existing": "retain"}, "annotations": {"custom": "retain"}}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(value))
        with patch.object(ownership.subprocess, "run", side_effect=read):
            plans = ownership.plan("fixture", "fixture")
        # The twelve adopted objects and opensearch-demo-refused-routes (#220), which Helm creates
        # with this metadata already, so its plan is empty once it exists.
        self.assertEqual(len(set(seen)), 13)
        for item in plans:
            commands = item["patch"]
            self.assertEqual(commands[:2], [
                {"op": "test", "path": "/metadata/uid", "value": "known-uid"},
                {"op": "test", "path": "/metadata/resourceVersion", "value": "9"},
            ])
            self.assertEqual({op["path"] for op in commands[2:]}, {
                "/metadata/labels/app.kubernetes.io~1managed-by", "/metadata/annotations/meta.helm.sh~1release-name",
                "/metadata/annotations/meta.helm.sh~1release-namespace", "/metadata/annotations/helm.sh~1resource-policy"})
            self.assertTrue(all(op["op"] == "add" for op in commands[2:]))

    def test_owned_object_is_idempotent_and_conflicts_abort(self):
        meta = {"name": "prometheus", "namespace": "default", "uid": "id", "resourceVersion": "7"}
        obj = {"kind": "Service", "apiVersion": "v1", "metadata": meta}
        def check():
            return ownership.ownership_patch("default", "Service", "prometheus", obj)
        for element in check()[2:]:
            meta[element["path"].split("/")[-1]] = element["value"]
        self.assertEqual(check(), [])
        for key, update in [
                ("labels", {"app.kubernetes.io/managed-by": "other"}),
                ("annotations", {"meta.helm.sh/release-name": "foreign"}),
                ("annotations", {"meta.helm.sh/release-name": "demo-resources"}),
                ("annotations", {**meta["annotations"], "helm.sh/resource-policy": "delete"}),
                ("annotations", {**meta["annotations"], "meta.helm.sh/release-namespace": "jaeger"}),
                ("ownerReferences", [{"name": "some-controller"}]), ("deletionTimestamp", "2026-11-18"),
                ("uid", ""), ("resourceVersion", ""), ("namespace", "other"), ("name", "unknown")]:
            with self.subTest(key=key, update=update), patch.dict(meta, {key: update}), self.assertRaises(ValueError):
                check()

    @staticmethod
    def apply_patch(obj, operations):
        """Apply the metadata-only JSON Patch subset these plans use."""
        for operation in operations:
            parts = [part.replace("~1", "/").replace("~0", "~") for part in operation["path"].split("/")[1:]]
            parent = obj
            for part in parts[:-1]:
                parent = parent[part]
            if operation["op"] == "test":
                assert parent[parts[-1]] == operation["value"], operation
            elif operation["op"] == "add":
                parent[parts[-1]] = deepcopy(operation["value"])
            else:
                del parent[parts[-1]]

    def test_de_adoption_removes_exactly_the_recorded_metadata(self):
        for original in ({}, {"labels": {"existing": "retain"}, "annotations": {"custom": "retain"}},
                         {"labels": {"existing": "retain"}}, {"annotations": {"helm.sh/resource-policy": "keep"}}):
            with self.subTest(original=original):
                meta = {"name": "prometheus", "namespace": "default", "uid": "id", "resourceVersion": "7", **deepcopy(original)}
                obj = {"kind": "Service", "apiVersion": "v1", "metadata": meta, "spec": {"clusterIP": "10.0.0.7"}}
                before = deepcopy(obj)
                recorded = ownership.ownership_patch("default", "Service", "prometheus", obj)
                self.apply_patch(obj, recorded)
                meta["resourceVersion"] = "8"
                meta["labels"]["added-later"] = "retain"
                release = ownership.release_patch("default", "Service", "prometheus", obj, recorded)
                self.assertEqual(release[:2], [{"op": "test", "path": "/metadata/uid", "value": "id"},
                                               {"op": "test", "path": "/metadata/resourceVersion", "value": "8"}])
                self.assertEqual({op["op"] for op in release[2:]}, {"test", "remove"})
                self.apply_patch(obj, release)
                # Only what adoption added is gone. Later and earlier metadata, the spec and the UID stay.
                expected = deepcopy(before)
                expected["metadata"]["resourceVersion"] = "8"
                expected["metadata"].setdefault("labels", {})["added-later"] = "retain"
                expected["metadata"].setdefault("annotations", {})
                self.assertEqual(expected, obj)
                self.assertEqual([], ownership.release_patch("default", "Service", "prometheus", obj, recorded))

    def test_de_adoption_refuses_another_object_changed_metadata_and_foreign_records(self):
        meta = {"name": "prometheus", "namespace": "default", "uid": "id", "resourceVersion": "7"}
        obj = {"kind": "Service", "apiVersion": "v1", "metadata": meta}
        recorded = ownership.ownership_patch("default", "Service", "prometheus", obj)
        self.apply_patch(obj, recorded)
        def release(record=recorded):
            return ownership.release_patch("default", "Service", "prometheus", obj, record)
        self.assertTrue(release())
        for key, update in [("uid", "replacement"), ("ownerReferences", [{"name": "controller"}]),
                            ("deletionTimestamp", "2026-11-21"), ("namespace", "other"),
                            ("annotations", {**meta["annotations"], "meta.helm.sh/release-name": "another"}),
                            ("labels", {"app.kubernetes.io/managed-by": "kubectl"})]:
            with self.subTest(key=key), patch.dict(meta, {key: update}), self.assertRaises(ValueError):
                release()
        for foreign in ([{"op": "remove", "path": "/metadata/labels/team"}],
                        [{"op": "add", "path": "/spec/type", "value": "LoadBalancer"}],
                        [{"op": "add", "path": "/metadata/labels/team", "value": "demo"}],
                        [{"op": "add", "path": "/metadata/annotations", "value": {"meta.helm.sh/release-name": "another"}}],
                        [{"op": "add", "path": "/metadata/finalizers", "value": []}]):
            with self.subTest(record=foreign), self.assertRaisesRegex(ValueError, "Unexpected recorded"):
                release(recorded[:2] + foreign)

    def test_the_served_ingress_forwards_the_path_the_refusal_ingress_checks(self):
        # #259: without rewrite-target ingress-nginx forwards the original request URI, which
        # Dashboards normalizes differently from the path nginx matched.
        result = self.render("opensearch", source_values()["companions"]["opensearch"])
        self.assertEqual(result.returncode, 0, result.stderr)
        rendered = {obj["metadata"]["name"]: obj for obj in yaml.safe_load_all(result.stdout)}
        served, refusal = rendered["opensearch-demo-ingress"], rendered["opensearch-demo-refused-routes"]
        self.assertEqual({"cert-manager.io/cluster-issuer": "letsencrypt-prod",
                          "nginx.ingress.kubernetes.io/use-regex": "true",
                          "nginx.ingress.kubernetes.io/rewrite-target": "/$1",
                          "nginx.ingress.kubernetes.io/upstream-vhost": "opensearch.demo.jaegertracing.io",
                          "helm.sh/resource-policy": "keep"}, served["metadata"]["annotations"])
        rule, = served["spec"]["rules"]
        # Dashboards builds the URL its workspace hook reads from the Host header, so the ingress
        # sends the rule's own host rather than the client's, which may carry a path after the port.
        self.assertEqual(rule["host"], served["metadata"]["annotations"]["nginx.ingress.kubernetes.io/upstream-vhost"])
        self.assertEqual(urlsplit(stack_health.DASHBOARDS).netloc, rule["host"])
        path, = rule["http"]["paths"]
        self.assertEqual(("/((?s:.*))", "ImplementationSpecific"), (path["path"], path["pathType"]))
        self.assertEqual({"name": "opensearch-dashboards", "port": {"number": 5601}}, path["backend"]["service"])
        # ingress-nginx orders a host's regular-expression locations longest path first and uses the
        # first that matches, so both refusal paths must be longer than this one, which matches all.
        refused = [p["path"] for p in refusal["spec"]["rules"][0]["http"]["paths"]]
        self.assertTrue(all(len(p) > len(path["path"]) for p in refused))
        self.assertTrue(all(re.match(path["path"], nginx_normalized(p), re.IGNORECASE | re.DOTALL)
                            for p in ("/", "/app/home", "/w/observability/app/explore", "/x%0Ay")))
        self.assertEqual("/app/home?x=1%2F2", nginx_forwarded("/app/home?x=1%2F2"))
        refusal_rule = refusal["spec"]["rules"][0]
        # Every target built from up to five of these segments is refused by nginx or routed by
        # Dashboards to something other than the usage-counter route. The same targets forwarded
        # unchanged, as before #259, include ones that reach it.
        tokens = ("api", "ui_metric", "report", "w", "", "..", "%2e%2e", ".", "api\\ui_metric", "x\\..",
                  "observability", "%2F")
        reached = []
        for size in range(1, 6):
            for segments in itertools.product(tokens, repeat=size):
                target = "/" + "/".join(segments)
                if ingress_refuses(refusal_rule, target):
                    continue
                self.assertFalse(reaches_usage_route(nginx_forwarded(target)), target)
                if reaches_usage_route(target):
                    reached.append(target)
        self.assertIn("/api/ui_metric//../report", reached)
        self.assertIn("/api//../ui_metric/report", reached)

    def test_the_rendered_refusal_ingress_denies_every_client_every_route_form_and_backslash_paths(self):
        # #220: losing the deny list, the regex switch or a path would reopen the usage-counter
        # route, and the probes in stack_health.py would only notice after a deployment.
        result = self.render("opensearch", source_values()["companions"]["opensearch"])
        self.assertEqual(result.returncode, 0, result.stderr)
        rendered = {obj["metadata"]["name"]: obj for obj in yaml.safe_load_all(result.stdout)}
        refusal, served = rendered["opensearch-demo-refused-routes"], rendered["opensearch-demo-ingress"]
        self.assertEqual({"nginx.ingress.kubernetes.io/use-regex": "true",
                          "nginx.ingress.kubernetes.io/denylist-source-range": "0.0.0.0/0,::/0",
                          "helm.sh/resource-policy": "keep"}, refusal["metadata"]["annotations"])
        self.assertEqual("nginx", refusal["spec"]["ingressClassName"])
        rule, = refusal["spec"]["rules"]
        self.assertEqual(served["spec"]["rules"][0]["host"], rule["host"])
        self.assertEqual([("/(?s:.*/)?api/ui_metric", "ImplementationSpecific"),
                          ("/(?s:.*)\\x5c", "ImplementationSpecific")],
                         [(path["path"], path["pathType"]) for path in rule["http"]["paths"]])
        self.assertEqual(served["spec"]["tls"], refusal["spec"]["tls"])
        # The certificate is requested by the served Ingress only; this one has no issuer annotation.
        self.assertFalse([key for key in refusal["metadata"]["annotations"] if key.startswith("cert-manager.io/")])
        # The ingress matches the regular expressions case-insensitively, anchored at the start.
        for path in ("/api/ui_metric/report", "/w/observability/api/ui_metric/report", "/w/x/api/ui_metric",
                     "/API/UI_METRIC/report",
                     # Copilot on #256: an encoded slash in the workspace ID is decoded before the ingress
                     # matches, so the workspace prefix has several segments; Dashboards still strips
                     # /w/<id%2Fx>/ as one segment and routes the request to the usage-counter route.
                     "/w/observability%2Fx/api/ui_metric/report", "/w/observability%2fx/api/ui_metric/report",
                     "/w/observability%2Fx%2Fy/api/ui_metric/report", "/%77/observability%2Fx/api/ui_metric/report",
                     # Double-encoded slash: decoded once, so the workspace ID keeps a literal %2F.
                     "/w/observability%252Fx/api/ui_metric/report",
                     # Empty workspace segment, literal or encoded, which slash merging collapses.
                     "/w//api/ui_metric/report", "/w/%2F/api/ui_metric/report", "//api/ui_metric/report",
                     # Dot segments, trailing slash and encoded letters.
                     "/w/x/./api/ui_metric/report", "/w/observability/api/ui_metric/report/",
                     "/w/x/%61pi/ui_metric/report", "/w/x/api%2Fui_metric/report",
                     # Copilot again on #256: "..%2F" decodes to "../", and nginx resolves it, which removes
                     # the /w segment, so the normalized path no longer starts with /w/. Dashboards keeps
                     # "..%2Fx" as the workspace ID and still routes to the usage-counter route.
                     "/w/..%2Fx/api/ui_metric/report", "/w/%2e%2e%2Fx/api/ui_metric/report",
                     "/w/.%2e%2fx/api/ui_metric/report", "/w/x/..%2F..%2Fy/api/ui_metric/report",
                     # Copilot a third time on #256: nginx decodes %0A to a line feed, which "." skips
                     # unless the regular expression is in single-line mode, the scoped (?s:...).
                     "/w/observability%0Ax/api/ui_metric/report", "/w/observability%0ax/api/ui_metric/report",
                     "/w/observability%0Dx/api/ui_metric/report", "/w/observability%09x/api/ui_metric/report",
                     # Copilot a fourth time on #256: Dashboards' workspace hook parses the URL as a WHATWG
                     # URL, which turns a backslash into a slash and then resolves dot segments; nginx keeps
                     # it as an ordinary character. Every path with a backslash, raw or encoded, is refused,
                     # the dot-segment forms included, which no route-shaped expression could follow.
                     "/w/x\\api\\ui_metric/report", "/api\\ui_metric/report", "/api/ui_metric\\report",
                     "/w/observability/api/x\\..\\ui_metric/report", "/api/x\\..\\ui_metric/report",
                     "/w/observability\\..\\api/ui_metric/report", "/w/x/api%5Cui_metric/report",
                     "/w/x/api%5cui_metric/report", "/app/home\\x"):
            with self.subTest(path=path):
                self.assertTrue(ingress_refuses(rule, path))
        # #259: forms whose route segment nginx removes before it matches, by resolving ".." against
        # a segment that holds a backslash or after merging "//". No path here can refuse them; the
        # served Ingress forwards nginx's normalized path, so Dashboards does not route them to the
        # usage-counter route (test_the_served_ingress_forwards_the_path_the_refusal_ingress_checks).
        for path in DETOURS:
            with self.subTest(detour=path):
                self.assertFalse(ingress_refuses(rule, path))
                self.assertTrue(reaches_usage_route(path))
                self.assertFalse(reaches_usage_route(nginx_forwarded(path)))
        # The smoke check's probes cover both paths: the first two the route, the third only the
        # refusal of every backslash path, so losing that path fails the live check too. The
        # detour probe is refused by neither and needs the served Ingress's rewrite.
        route, backslash = ({"http": {"paths": [path]}} for path in rule["http"]["paths"])
        probes = [urlsplit(probe).path for probe in stack_health.USAGE_PROBES]
        self.assertEqual([True, True, False], [ingress_refuses(route, probe) for probe in probes])
        self.assertTrue(ingress_refuses(backslash, probes[2]))
        detour = urlsplit(stack_health.DETOUR_PROBE).path
        self.assertIn(detour, DETOURS)
        self.assertEqual("/api/report", dashboards_route(nginx_forwarded(detour)))
        for path in ("/", "/app/home", "/w/observability/app/explore", "/api/status",
                     "/w/observability/api/saved_objects/x", "/api/saved_objects/index-pattern/x"):
            with self.subTest(path=path):
                self.assertFalse(ingress_refuses(rule, path))

    def test_de_adoption_reads_only_the_recorded_objects_when_helm_created_one(self):
        # Production's adoption record names the twelve adopted objects; Helm created the
        # refusal Ingress later (#220), and de-adoption leaves it to the runbook's own step.
        seen = []
        def read(cmd, **kwargs):
            ns, kind, name = cmd[cmd.index("--namespace")+1], cmd[-3], cmd[-2]
            seen.append((ns, kind, name))
            meta = {"namespace": ns, "name": name, "uid": "known-uid", "resourceVersion": "9"}
            obj = {"apiVersion": ownership.API[kind], "kind": kind, "metadata": meta}
            self.apply_patch(obj, ownership.ownership_patch(ns, kind, name, deepcopy(obj)))
            return subprocess.CompletedProcess(cmd, 0, json.dumps(obj))
        allowlist = yaml.safe_load(ownership.ALLOWLIST.read_text())
        recorded = [{"namespace": ns, "kind": kind, "name": name,
                     "patch": ownership.ownership_patch(ns, kind, name, {
                         "apiVersion": ownership.API[kind], "kind": kind,
                         "metadata": {"namespace": ns, "name": name, "uid": "known-uid", "resourceVersion": "9"}})}
                    for ns, kinds in allowlist.items() for kind, names in kinds.items() for name in names
                    if name != "opensearch-demo-refused-routes"]
        self.assertEqual(12, len(recorded))
        with tempfile.TemporaryDirectory() as temp, patch.object(ownership.subprocess, "run", side_effect=read):
            record = Path(temp) / "adopted.json"
            record.write_text(json.dumps(recorded))
            release = ownership.release_plan("fixture", "fixture", record)
        self.assertEqual(12, len(release))
        self.assertNotIn(("opensearch", "Ingress", "opensearch-demo-refused-routes"), seen)
        runbook = (ROOT / "docs/cutover.md").read_text()
        self.assertIn("meta.helm.sh/release-name- meta.helm.sh/release-namespace-", runbook)

    def test_de_adoption_plan_uses_named_reads_within_the_allowlist(self):
        def live(ns, kind, name, owned):
            meta = {"namespace": ns, "name": name, "uid": "known-uid", "resourceVersion": "9"}
            obj = {"apiVersion": ownership.API[kind], "kind": kind, "metadata": meta}
            if owned:
                self.apply_patch(obj, ownership.ownership_patch(ns, kind, name, deepcopy(obj)))
            return obj
        owned, seen = False, []
        def read(cmd, **kwargs):
            ns, kind, name = cmd[cmd.index("--namespace")+1], cmd[-3], cmd[-2]
            self.assertEqual(cmd, ["kubectl", "--kubeconfig", "fixture", "--context", "fixture",
                                   "--namespace", ns, "get", kind, name, "--output=json"])
            seen.append((ns, kind, name))
            return subprocess.CompletedProcess(cmd, 0, json.dumps(live(ns, kind, name, owned)))
        with tempfile.TemporaryDirectory() as temp, patch.object(ownership.subprocess, "run", side_effect=read):
            record = Path(temp) / "ownership.json"
            plans = ownership.plan("fixture", "fixture")
            record.write_text(json.dumps(plans))
            owned = True
            seen.clear()
            release = ownership.release_plan("fixture", "fixture", record)
            self.assertEqual((13, 13), (len(release), len(set(seen))))
            self.assertTrue(all(item["patch"] for item in release))
            seen.clear()
            scoped = ownership.release_plan("fixture", "fixture", record, "opensearch")
            self.assertEqual([("opensearch", "Ingress", "opensearch-demo-ingress"),
                              ("opensearch", "Ingress", "opensearch-demo-refused-routes")], seen)
            self.assertEqual(2, len(scoped))
            seen.clear()
            for changed in (plans + plans[:1], plans + [dict(plans[0], name="kubernetes")],
                            [dict(plans[0], namespace="kube-system")], [dict(plans[0], kind="Secret")]):
                record.write_text(json.dumps(changed))
                with self.assertRaisesRegex(ValueError, "allowlist"):
                    ownership.release_plan("fixture", "fixture", record, "kube-node-lease")
            self.assertEqual([], seen)

    def run_apply_script(self, plan, kubectl_exit=0, record=None, fail_on=""):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            calls = root / "calls"
            (root / "bin").mkdir()
            fake = root / "bin" / "kubectl"
            # FAIL_ON names an object whose patch fails, like a stale resourceVersion test.
            fake.write_text('#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$CALLS"\n'
                            'case " $* " in *" $FAIL_ON "*) exit 1 ;; esac\nexit "$KUBECTL_EXIT"\n')
            fake.chmod(0o755)
            (root / "plan.json").write_text(json.dumps(plan))
            command = ["bash", str(ROOT / "scripts/demo/apply-ownership-patches.sh"), str(root / "plan.json"),
                       "kubeconfig.yaml", "fixture"] + ([str(record)] if record else [])
            result = subprocess.run(command, capture_output=True, text=True,
                                    env=dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                                             CALLS=str(calls), KUBECTL_EXIT=str(kubectl_exit), FAIL_ON=fail_on or "no-such-object"))
            return result, calls.read_text().splitlines() if calls.exists() else []

    def test_apply_script_records_each_adopted_object_once_across_a_retry(self):
        def item(name, version):
            return {"namespace": "default", "kind": "Service", "name": name, "patch": [
                {"op": "test", "path": "/metadata/uid", "value": "uid-" + name},
                {"op": "test", "path": "/metadata/resourceVersion", "value": version},
                {"op": "add", "path": "/metadata/labels", "value": {"app.kubernetes.io/managed-by": "Helm"}}]}
        first, second, third = item("prometheus", "7"), item("jaeger-collector-prometheus", "7"), item("another", "7")
        with tempfile.TemporaryDirectory() as temp:
            record = Path(temp) / "adopted.json"
            # The second object changed after planning. Its patch fails and nothing after it runs.
            result, calls = self.run_apply_script([first, second, third], record=record, fail_on="jaeger-collector-prometheus")
            self.assertNotEqual(0, result.returncode)
            self.assertEqual(2, len(calls))
            self.assertEqual([first], json.loads(record.read_text()))
            # A fresh plan has an empty patch for the adopted object and new guards for the others.
            retry = [dict(first, patch=[]), item("jaeger-collector-prometheus", "9"), item("another", "8")]
            result, calls = self.run_apply_script(retry, record=record)
            self.assertEqual((0, 2), (result.returncode, len(calls)))
            self.assertEqual([first, retry[1], retry[2]], json.loads(record.read_text()))
            # Replaying a plan for a recorded object would hide what its first entry added.
            for replay in ([first], [item("another", "9")]):
                result, calls = self.run_apply_script(replay, record=record)
                self.assertEqual((1, []), (result.returncode, calls))
                self.assertIn("already holds", result.stderr)
            self.assertEqual(3, len(json.loads(record.read_text())))
            record.write_text('{"not": "a list"}')
            result, calls = self.run_apply_script([item("fresh", "1")], record=record)
            self.assertEqual((1, []), (result.returncode, calls))
            # Without a record argument nothing is written, as for a de-adoption plan.
            result, calls = self.run_apply_script([first])
            self.assertEqual((0, 1), (result.returncode, len(calls)))
            self.assertEqual(["adopted.json"], sorted(p.name for p in Path(temp).iterdir()))

    def test_apply_script_patches_only_guarded_metadata_and_stops_on_failure(self):
        guards = [{"op": "test", "path": "/metadata/uid", "value": "id"}, {"op": "test", "path": "/metadata/resourceVersion", "value": "7"}]
        add = {"op": "add", "path": "/metadata/annotations/helm.sh~1resource-policy", "value": "keep"}
        item = {"namespace": "default", "kind": "Service", "name": "prometheus", "patch": guards + [add]}
        other = {"namespace": "jaeger", "kind": "Ingress", "name": "jaeger-demo-ingress", "patch": guards + [
            {"op": "test", "path": "/metadata/labels/app.kubernetes.io~1managed-by", "value": "Helm"},
            {"op": "remove", "path": "/metadata/labels/app.kubernetes.io~1managed-by"}]}
        unchanged = {"namespace": "default", "kind": "ConfigMap", "name": "trace-script", "patch": []}
        result, calls = self.run_apply_script([item, unchanged, other])
        self.assertEqual((0, "Applied 2 metadata patches."), (result.returncode, result.stdout.strip()))
        self.assertEqual(2, len(calls))
        self.assertTrue(calls[0].startswith("--kubeconfig kubeconfig.yaml --context fixture --namespace default patch Service prometheus --type=json --patch "))
        self.assertEqual(guards + [add], json.loads(calls[0].split("--patch ", 1)[1]))
        self.assertIn("--namespace jaeger patch Ingress jaeger-demo-ingress", calls[1])
        result, calls = self.run_apply_script([item, other], kubectl_exit=1)
        self.assertNotEqual(0, result.returncode)
        self.assertEqual(1, len(calls))
        for bad in ([dict(item, patch=guards + [{"op": "add", "path": "/spec/type", "value": "LoadBalancer"}])],
                    [dict(item, patch=guards + [{"op": "replace", "path": "/metadata/labels/team", "value": "x"}])],
                    [dict(item, patch=guards + [{"op": "remove", "path": "/metadata/finalizers"}])],
                    [dict(item, patch=guards + [{"op": "add", "path": "/metadata/labels/a/b", "value": "x"}])],
                    [dict(item, patch=[add])], [dict(item, patch=guards[:1] + [add])],
                    [dict(item, kind="Secret")], [dict(item, kind="Namespace")], {"not": "a list"}):
            with self.subTest(plan=bad):
                result, calls = self.run_apply_script(bad)
                self.assertEqual((1, []), (result.returncode, calls))
                self.assertIn("Unexpected patch plan", result.stderr)
