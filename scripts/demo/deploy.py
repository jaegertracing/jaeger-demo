#!/usr/bin/env python3

# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""Deploy the demo components a manual run names, with the stack scripts.

This is the scripts engine: the fallback for a manual dispatch or an operator shell after
de-adoption. Scheduled runs use the Helmfile engine (scripts/demo/helmfile_deploy.py). Once
that engine owns a namespace's supplemental objects through a demo-resources companion
release, this engine refuses to run (docs/releases.md, "The engine switch").

It keeps no state and never writes the retained
default/jaeger-demo-deployment-revisions ConfigMap, which the removed fingerprint
reconciler used to select components. Only the reviewed handover (handover.py) reads
it, to check that it exists.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import handover
import release_phases


ROOT = Path(__file__).resolve().parents[2]
# Each component's stack and the deploy scope its stack script takes, in deployment order.
COMPONENTS = {
    "opensearch": ("otel", "opensearch"),
    "otel-jaeger": ("otel", "jaeger"),
    "otel-demo": ("otel", "otel-demo"),
    "oci-jaeger": ("oci", "jaeger"),
    "oci-monitoring": ("oci", "monitoring"),
}
PIN_LINE = re.compile(r'^([A-Z][A-Z0-9_]*_CHART_VERSION|HOTROD_IMAGE_TAG)="([^"\n]+)"$', re.MULTILINE)


def run(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def selected_components(stack, scope, mode):
    """The components a manual run names: every component of the stack, or the one with that scope."""
    return [name for name, (target, part) in COMPONENTS.items()
            if stack in (target, "all") and (mode == "clean" or scope == "all" or scope == part)]


def resolve_snapshots(env):
    # The resolver exports through GITHUB_ENV, which a child cannot apply to us.
    with tempfile.NamedTemporaryFile(mode="r+") as output:
        resolver_env = dict(env, GITHUB_ENV=output.name)
        run(["bash", str(ROOT / "scripts/utils/resolve-demo-snapshot-tags.sh")], env=resolver_env)
        for line in output:
            key, value = line.strip().split("=", 1)
            if key in ("JAEGER_DEMO_JAEGER_IMAGE_TAG", "JAEGER_DEMO_HOTROD_IMAGE_TAG", "JAEGER_DEMO_IMAGE_TAG"):
                env[key] = value


class ScheduledReleaseError(RuntimeError):
    """The OpenSearch data claim cannot be identified or is not bound, which the Helmfile checks require."""


class CompanionReleaseError(ValueError):
    """A demo-resources companion release owns the supplemental objects, so the scripts must not run."""


def companion_releases(env):
    """Return {namespace: status} for each release namespace whose demo-resources release Helm holds.

    A companion release owns the supplemental ingresses, Services and trace generators of its
    namespace. The stack scripts `kubectl apply` those objects, so
    they must not run while one exists in any status. Each namespace is listed on its own, which
    is all the deployer role allows. A listing can omit a release, so a companion it omits is
    read by name, and only Helm's own "not found" counts as absent. Any other failed read raises.
    """
    # Read the cluster that kubectl writes to, and the Secret storage that holds the records:
    # Helm's own connection and storage settings must not point this check somewhere else.
    helm_env = {key: value for key, value in env.items()
                if key not in ("HELM_DRIVER", "HELM_NAMESPACE") and not key.startswith("HELM_KUBE")}

    def read(args):
        try:
            return run(["helm", *args], capture_output=True, env=helm_env)
        except subprocess.CalledProcessError as error:
            if args[0] != "history" or "release: not found" not in (error.stderr or ""):
                # Say why: a denied or failed read must stop the run, not pass as an absent release.
                print((error.stderr or "").strip()[-500:], flush=True)
                raise
            return None

    def read_status(key):
        namespace, name = key.split("/")
        result = read(["history", name, "-n", namespace, "--max", "1", "-o", "json"])
        return None if result is None else json.loads(result.stdout)[0]["status"]

    listings = {ns: json.loads(read(release_phases.list_args(ns)).stdout or "[]") for ns in release_phases.NAMESPACES}
    rows = [{"id": ns + "/" + release_phases.COMPANION} for ns in release_phases.NAMESPACES]
    statuses = release_phases.selected_statuses(rows, listings, read_status)
    return {key.split("/")[0]: status for key, status in statuses.items() if status != release_phases.ABSENT}


def refuse_companion_releases(env):
    """Stop, before any write, while a companion release exists. De-adoption removes its records."""
    found = companion_releases(env)
    if found:
        where = ", ".join(f"{namespace} ({status})" for namespace, status in found.items())
        message = (f"The scripts engine is refused: Helm holds a {release_phases.COMPANION} companion release in "
                   f"{where}. The Helmfile engine is required (engine=helmfile). The scripts can run again only "
                   "after de-adoption removes the companion release records (docs/cutover.md)")
        print(f"::error::{message}", flush=True)
        raise CompanionReleaseError(message)


def opensearch_data_binding(get=None):
    def read_object(kind, name):
        return json.loads(run(["kubectl", "-n", "opensearch", "get", kind, name, "-o", "json"],
                              capture_output=True).stdout)

    get = get or read_object
    pod = get("pod", "opensearch-cluster-single-0")
    spec = pod.get("spec", {})
    mounts = {mount["name"] for container in spec.get("containers", []) if container["name"] == "opensearch"
              for mount in container.get("volumeMounts", []) if mount["mountPath"] == "/usr/share/opensearch/data"}
    claims = [v.get("persistentVolumeClaim", {}).get("claimName") for v in spec.get("volumes", [])
              if v["name"] in mounts]
    if len(claims) != 1 or not claims[0]:
        raise ScheduledReleaseError("Cannot identify the existing OpenSearch data PVC")
    claim = get("pvc", claims[0])
    metadata = claim.get("metadata", {})
    uid, pv = metadata.get("uid"), claim.get("spec", {}).get("volumeName")
    if not uid or not pv or claim.get("status", {}).get("phase") != "Bound" or metadata.get("deletionTimestamp"):
        raise ScheduledReleaseError("Scheduled OpenSearch updates require a bound, active data PVC")
    return claims[0], uid, pv


def component_env(component, env):
    stack, scope = COMPONENTS[component]
    return dict(env, JAEGER_DEMO_STACK=stack, JAEGER_DEMO_DEPLOY_SCOPE=scope, JAEGER_OTEL_DEMO_DEPLOY_SCOPE=scope)


def verify_opensearch(env):
    """The engine version over TLS, the Dashboards version and a fresh trace (verify_trace.py)."""
    pins = dict(PIN_LINE.findall((ROOT / "examples/otel-demo/deploy-all.sh").read_text()))
    run(["python3", str(ROOT / "scripts/demo/verify_trace.py"), pins["OPENSEARCH_CHART_VERSION"],
         pins["OPENSEARCH_DASHBOARDS_CHART_VERSION"]], env=component_env("opensearch", env))


def deploy_component(component, env, verify=True):
    stack, scope = COMPONENTS[component]
    directory = ROOT / "examples" / ("otel-demo" if stack == "otel" else "oci")
    mode = env.get("JAEGER_DEMO_DEPLOY_MODE", "upgrade")
    child_env = component_env(component, env)
    if not verify:
        # The public smoke checks read Jaeger through OpenSearch, so a deferred OpenSearch upgrade
        # leaves them to the Jaeger deployment that follows it.
        child_env["RUN_PUBLIC_SMOKE_TESTS"] = "false"
    run(["bash", str(directory / "deploy-all.sh"), mode], env=child_env)
    if scope == "opensearch" and verify:
        verify_opensearch(env)


def reconcile(env, root=ROOT):
    event = env.get("GITHUB_EVENT_NAME", "workflow_dispatch")
    if event != "workflow_dispatch":
        # No fingerprint selects components any more, so nothing here can decide what an
        # unattended run deploys. The workflow gives a scheduled run the Helmfile engine.
        raise ValueError("The scripts engine runs only as a manual dispatch or from a shell; "
                         "scheduled runs use the Helmfile engine")
    mode = env.get("JAEGER_DEMO_DEPLOY_MODE", "upgrade")
    stack = env.get("JAEGER_DEMO_STACK", "oci")
    scope = env.get("JAEGER_OTEL_DEMO_DEPLOY_SCOPE", "jaeger")
    reviewed_handover = handover.validate_inputs(env, stack, mode, scope)
    if stack not in ("oci", "otel", "all") or mode not in ("upgrade", "clean"):
        raise ValueError("Invalid demo stack or mode")
    if mode == "clean" and env.get("GITHUB_ACTIONS") == "true":
        # The workflow identities cannot create or delete namespaces, so a clean run
        # would uninstall what they can delete and then fail to reinstall. A clean
        # reinstall is an administrator action from a shell (docs/deployer-access.md).
        raise ValueError("A clean reinstall cannot run in GitHub Actions; an administrator runs it from a shell")
    # Every route below writes: the clean reinstall and each stack script.
    refuse_companion_releases(env)
    if mode == "clean":
        # Clean is an explicit whole-stack operation, not a per-component loop.
        resolve_snapshots(env)
        for target in ("oci", "otel"):
            if stack in (target, "all"):
                child = dict(env, JAEGER_DEMO_STACK=target, JAEGER_DEMO_DEPLOY_SCOPE="all")
                directory = root / "examples" / ("otel-demo" if target == "otel" else "oci")
                run(["bash", str(directory / "deploy-all.sh"), "clean"], env=child)
        return 0

    selected = selected_components(stack, scope, mode)
    if not selected:
        raise ValueError("Invalid scope for selected demo stack")
    if reviewed_handover:
        if selected != [stack + "-jaeger"]:
            raise ValueError("Handover selected components differ from the reviewed single Jaeger release")
        handover.preflight(env, stack, mode, scope)
    failures = []
    snapshots_resolved = False
    # An OpenSearch change can leave the running Jaeger unable to write until Jaeger is upgraded
    # too, as turning on TLS for the REST port does (#219). When a run selects both, OpenSearch's
    # fresh-trace check runs after the OTel Jaeger upgrade.
    deferred = "opensearch" in selected and "otel-jaeger" in selected
    for name in selected:
        if name.startswith("otel-") and "opensearch" in failures:
            print(f"::error::{name}: blocked by failed OpenSearch deployment", flush=True)
            failures.append(name)
            continue
        try:
            if COMPONENTS[name][1] == "jaeger" and not snapshots_resolved:
                image_inputs = {key: env.get(key) for key in (
                    "JAEGER_DEMO_JAEGER_IMAGE_TAG", "JAEGER_DEMO_HOTROD_IMAGE_TAG")}
                resolve_snapshots(env)
                if reviewed_handover:
                    handover.validate_inputs(env, stack, mode, scope)
                    if any(env.get(key) != value for key, value in image_inputs.items()):
                        raise ValueError("Handover image resolution changed the reviewed commit tags")
                snapshots_resolved = True
            print(f"::group::Deploy {name}", flush=True)
            if name == "opensearch" and deferred:
                deploy_component(name, env, verify=False)
                print("opensearch: upgraded; its verification runs after otel-jaeger", flush=True)
                continue
            deploy_component(name, env)
            if name == "otel-jaeger" and deferred:
                try:
                    verify_opensearch(env)
                except subprocess.CalledProcessError as error:
                    print(f"::error::opensearch: {error}", flush=True)
                    failures.append("opensearch")
            print(f"{name}: deployed successfully", flush=True)
        except subprocess.CalledProcessError as error:
            print(f"::error::{name}: {error}", flush=True)
            failures.append(name)
            if name == "otel-jaeger" and deferred and "opensearch" not in failures:
                # Its fresh-trace check needs the upgraded Jaeger, so OpenSearch stays unverified.
                print("::error::opensearch: not verified, because otel-jaeger failed", flush=True)
                failures.append("opensearch")
        finally:
            print("::endgroup::", flush=True)
    summary = "\n".join(f"- {name}: {'FAILED' if name in failures else 'deployed'}" for name in selected)
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write("## Demo deployments\n\n" + summary + "\n")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(reconcile(dict(os.environ)))
