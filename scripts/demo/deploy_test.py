# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import deploy
import handover

# The fingerprint reconciler's record. It stays in the cluster until its separately approved
# retirement, and the scripts engine neither reads nor writes it.
RETAINED_STATE = "jaeger-demo-deployment-revisions"


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.env = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main"}
        # These tests model a cluster without a companion release, where the scripts engine runs.
        # CompanionGuardTests below covers the reads of the guard and its refusal.
        guard = patch("deploy.companion_releases", return_value={})
        self.guard = guard.start()
        self.addCleanup(guard.stop)

    def test_command_failures_propagate(self):
        result = deploy.run([sys.executable, "-c", "print('ready')"], capture_output=True)
        self.assertEqual("ready\n", result.stdout)
        with self.assertRaises(subprocess.CalledProcessError) as error:
            deploy.run([sys.executable, "-c", "raise SystemExit(3)"])
        self.assertEqual(3, error.exception.returncode)

    @patch("deploy.resolve_snapshots")
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_only_a_manual_run_is_accepted_and_any_other_event_stops_before_any_read(self, run, component, resolve):
        # Nothing selects components for an unattended run any more: the workflow gives a
        # scheduled run the Helmfile engine, and this engine refuses one that reaches it.
        for event in ("schedule", "push", "pull_request", ""):
            for overrides in ({}, {"JAEGER_DEMO_STACK": "all", "JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "all"}):
                with self.subTest(event=event, overrides=overrides):
                    with self.assertRaisesRegex(ValueError, "only as a manual dispatch or from a shell"):
                        deploy.reconcile(dict(self.env, GITHUB_EVENT_NAME=event, **overrides))
        run.assert_not_called()
        component.assert_not_called()
        resolve.assert_not_called()
        self.guard.assert_not_called()
        # A shell run sets no event at all.
        self.assertEqual(0, deploy.reconcile({"JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "monitoring"}))
        component.assert_called_once()

    def test_manual_routing_and_clean(self):
        for name, (stack, scope) in deploy.COMPONENTS.items():
            self.assertEqual([name], deploy.selected_components(stack, scope, "upgrade"))
        self.assertEqual(["oci-jaeger", "oci-monitoring"], deploy.selected_components("oci", "all", "upgrade"))
        self.assertEqual(["opensearch", "otel-jaeger", "otel-demo"], deploy.selected_components("otel", "all", "upgrade"))
        self.assertEqual(["otel-jaeger", "oci-jaeger"], deploy.selected_components("all", "jaeger", "upgrade"))
        self.assertEqual(list(deploy.COMPONENTS), deploy.selected_components("all", "all", "upgrade"))
        self.assertEqual(list(deploy.COMPONENTS), deploy.selected_components("all", "jaeger", "clean"))
        self.assertEqual([], deploy.selected_components("oci", "opensearch", "upgrade"))

    @patch("deploy.resolve_snapshots")
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_a_manual_update_deploys_its_component_and_keeps_no_record(self, run, component, snapshots):
        env = dict(self.env, JAEGER_DEMO_STACK="oci", JAEGER_OTEL_DEMO_DEPLOY_SCOPE="monitoring")
        with tempfile.NamedTemporaryFile() as summary:
            env["GITHUB_STEP_SUMMARY"] = summary.name
            self.assertEqual(0, deploy.reconcile(env))
            self.assertEqual("## Demo deployments\n\n- oci-monitoring: deployed\n", Path(summary.name).read_text())
        component.assert_called_once_with("oci-monitoring", env)
        snapshots.assert_not_called()
        # No state is read before the component and none is written after it.
        run.assert_not_called()
        self.assertNotIn("JAEGER_DEMO_LOCK_HELD", (deploy.ROOT / "scripts/demo/deploy.py").read_text())

    @patch("deploy.resolve_snapshots")
    @patch("deploy.run")
    def test_no_route_reads_or_writes_the_retained_revision_configmap(self, run, resolve):
        # The stack scripts and the trace verifier are the only commands of any route without a
        # reviewed SHA. Neither they nor this module issue a command against the retained
        # ConfigMap. The reviewed handover only checks that it exists (handover_test).
        routes = ({}, {"JAEGER_DEMO_STACK": "all", "JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "all"},
                  {"JAEGER_DEMO_STACK": "otel", "JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "opensearch"},
                  {"JAEGER_DEMO_STACK": "all", "JAEGER_DEMO_DEPLOY_MODE": "clean"})
        for route in routes:
            with self.subTest(route=route):
                run.reset_mock()
                self.assertEqual(0, deploy.reconcile(dict(self.env, **route)))
                self.assertTrue(run.call_args_list)
                for call in run.call_args_list:
                    args = [str(arg) for arg in call.args[0]]
                    self.assertIn((args[0], Path(args[1]).name), (("bash", "deploy-all.sh"), ("python3", "verify_trace.py")))
                    self.assertNotIn("kubectl", args)
        self.assertEqual(RETAINED_STATE, handover.STATE)
        for script in ("examples/oci/deploy-all.sh", "examples/otel-demo/deploy-all.sh", "scripts/demo/verify_trace.py"):
            self.assertNotIn(RETAINED_STATE, (deploy.ROOT / script).read_text(), script)
        # This module names the ConfigMap only where its docstring says that it is left alone.
        source = (deploy.ROOT / "scripts/demo/deploy.py").read_text()
        self.assertEqual(1, source.count(RETAINED_STATE))
        self.assertNotIn("configmap", source.split('"""', 2)[2])

    @patch("deploy.run")
    def test_the_data_binding_needs_a_unique_persistent_claim_mounted_by_the_database(self, run):
        for volumes in ([], [{"name": "sidecar", "persistentVolumeClaim": {"claimName": "wrong"}}],
                        [{"name": "data", "emptyDir": {}}]):
            with self.subTest(volumes=volumes):
                run.return_value.stdout = json.dumps({"spec": {"containers": [{"name": "opensearch",
                    "volumeMounts": [{"name": "data", "mountPath": "/usr/share/opensearch/data"}]}], "volumes": volumes}})
                with self.assertRaisesRegex(deploy.ScheduledReleaseError, "existing OpenSearch data PVC"):
                    deploy.opensearch_data_binding()

    def test_the_data_binding_is_the_bound_active_claim_and_its_volume(self):
        # The Helmfile checks compare this binding before and after a run (helmfile_deploy_test.py).
        pod = {"spec": {"containers": [{"name": "opensearch", "volumeMounts": [
            {"name": "data", "mountPath": "/usr/share/opensearch/data"}]}],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "source"}}]}}
        claim = {"metadata": {"uid": "existing"}, "spec": {"volumeName": "live"}, "status": {"phase": "Bound"}}
        cases = {"bound": (claim, ("source", "existing", "live")),
                 "rebound": (dict(claim, metadata={"uid": "replacement"}), ("source", "replacement", "live")),
                 "different PV": (dict(claim, spec={"volumeName": "other"}), ("source", "existing", "other")),
                 "pending": (dict(claim, status={"phase": "Pending"}), None),
                 "terminating": (dict(claim, metadata={"uid": "existing", "deletionTimestamp": "now"}), None),
                 "unbound": (dict(claim, spec={}), None)}
        for case, (observed, expected) in cases.items():
            with self.subTest(case=case):
                reads = []

                def get(kind, name):
                    reads.append((kind, name))
                    return pod if kind == "pod" else observed

                if expected:
                    self.assertEqual(expected, deploy.opensearch_data_binding(get))
                else:
                    with self.assertRaisesRegex(deploy.ScheduledReleaseError, "bound, active data PVC"):
                        deploy.opensearch_data_binding(get)
                self.assertEqual([("pod", "opensearch-cluster-single-0"), ("pvc", "source")], reads)

    @patch("deploy.run")
    def test_manual_opensearch_upgrade_runs_the_stack_script_then_verifies_a_fresh_trace(self, run):
        # No recovery point is taken or required, and a leftover value of the removed input changes nothing.
        for leftover in ({}, {"JAEGER_OTEL_DEMO_OPENSEARCH_RECOVERY": "required"},
                         {"JAEGER_OTEL_DEMO_OPENSEARCH_RECOVERY": "waive"}):
            with self.subTest(leftover=leftover), tempfile.NamedTemporaryFile() as output:
                run.reset_mock()
                deploy.deploy_component("opensearch", dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch",
                                                          GITHUB_OUTPUT=output.name, **leftover))
                pins = dict(deploy.PIN_LINE.findall((deploy.ROOT / "examples/otel-demo/deploy-all.sh").read_text()))
                first, second = [call.args[0] for call in run.call_args_list]
                self.assertEqual(["bash", str(deploy.ROOT / "examples/otel-demo/deploy-all.sh"), "upgrade"], first)
                self.assertEqual(["python3", str(deploy.ROOT / "scripts/demo/verify_trace.py"),
                                  pins["OPENSEARCH_CHART_VERSION"], pins["OPENSEARCH_DASHBOARDS_CHART_VERSION"]], second)
                self.assertEqual("opensearch", run.call_args_list[0].kwargs["env"]["JAEGER_DEMO_DEPLOY_SCOPE"])
                # The job has no cleanup step to signal any more.
                self.assertEqual("", Path(output.name).read_text())

    @patch("deploy.run")
    def test_every_component_starts_with_its_stack_script(self, run):
        # deploy-all.sh verifies the charts against the lock before it changes anything.
        for component in deploy.COMPONENTS:
            with self.subTest(component=component):
                run.reset_mock()
                deploy.deploy_component(component, dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch"))
                self.assertTrue(run.call_args_list[0].args[0][1].endswith("deploy-all.sh"))

    @patch("deploy.run")
    def test_verifier_receives_each_chart_pin_in_order(self, run):
        # The shipped pins can be equal, so use a copy of the stack with distinct pins.
        script = (deploy.ROOT / "examples/otel-demo/deploy-all.sh").read_text()
        script = re.sub(r'^OPENSEARCH_CHART_VERSION="[^"]+"$', 'OPENSEARCH_CHART_VERSION="9.1.0"', script, flags=re.M)
        script = re.sub(r'^OPENSEARCH_DASHBOARDS_CHART_VERSION="[^"]+"$', 'OPENSEARCH_DASHBOARDS_CHART_VERSION="9.2.0"',
                        script, flags=re.M)
        self.assertEqual({"OPENSEARCH_CHART_VERSION": "9.1.0", "OPENSEARCH_DASHBOARDS_CHART_VERSION": "9.2.0"},
                         {k: v for k, v in deploy.PIN_LINE.findall(script) if k.startswith("OPENSEARCH")})
        with tempfile.TemporaryDirectory() as temp:
            stack = Path(temp) / "examples/otel-demo"
            stack.mkdir(parents=True)
            (stack / "deploy-all.sh").write_text(script)
            with patch.object(deploy, "ROOT", Path(temp)):
                deploy.deploy_component("opensearch", dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch"))
        self.assertEqual(2, run.call_count)
        verifier = run.call_args_list[1].args[0]
        self.assertTrue(verifier[1].endswith("verify_trace.py"))
        self.assertEqual(["9.1.0", "9.2.0"], verifier[2:])
        self.assertEqual("opensearch", run.call_args_list[0].kwargs["env"]["JAEGER_DEMO_DEPLOY_SCOPE"])

    @patch("deploy.run")
    def test_a_failed_opensearch_upgrade_is_not_verified(self, run):
        def command(args, **kwargs):
            if str(args[1]).endswith("deploy-all.sh"):
                raise subprocess.CalledProcessError(1, args)
        run.side_effect = command
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.deploy_component("opensearch", dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch"))
        self.assertEqual(1, run.call_count)

    def deferred_run(self, jaeger_fails=False, verify_fails=False):
        """reconcile with OpenSearch and the OTel Jaeger selected; returns (exit code, events)."""
        events = []

        def component(name, env, verify=True):
            events.append(("deploy", name, verify))
            if name == "otel-jaeger" and jaeger_fails:
                raise subprocess.CalledProcessError(1, "deploy-all.sh")

        def verify(env):
            events.append(("verify", "opensearch"))
            if verify_fails:
                raise subprocess.CalledProcessError(1, "verify_trace.py")

        # Every OTel component: the selection a manual run of the whole stack makes.
        env = dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", JAEGER_DEMO_STACK="otel",
                   JAEGER_OTEL_DEMO_DEPLOY_SCOPE="all")
        self.assertEqual(["opensearch", "otel-jaeger", "otel-demo"],
                         deploy.selected_components("otel", "all", "upgrade"))
        with patch("deploy.resolve_snapshots"), patch("deploy.deploy_component", side_effect=component), \
                patch("deploy.verify_opensearch", side_effect=verify), patch("deploy.run") as run:
            code = deploy.reconcile(env)
        run.assert_not_called()
        return code, events

    def test_opensearch_is_verified_after_the_otel_jaeger_upgrade_when_both_are_selected(self):
        # Turning on TLS for the REST port (#219) stops the running Jaeger from writing until it is
        # upgraded, so a fresh trace can only follow both upgrades.
        code, events = self.deferred_run()
        self.assertEqual(0, code)
        self.assertEqual([("deploy", "opensearch", False), ("deploy", "otel-jaeger", True),
                          ("verify", "opensearch"), ("deploy", "otel-demo", True)], events)

    def test_a_failed_deferred_verification_fails_opensearch_and_blocks_the_rest(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code, events = self.deferred_run(verify_fails=True)
        self.assertEqual(1, code)
        self.assertIn("::error::opensearch:", out.getvalue())
        self.assertNotIn("::error::otel-jaeger", out.getvalue())
        # As with a failed OpenSearch upgrade, the components after it are blocked.
        self.assertNotIn(("deploy", "otel-demo", True), events)
        self.assertIn("::error::otel-demo: blocked by failed OpenSearch deployment", out.getvalue())

    def test_a_failed_otel_jaeger_upgrade_leaves_opensearch_unverified_and_failed(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code, events = self.deferred_run(jaeger_fails=True)
        self.assertEqual(1, code)
        self.assertNotIn(("verify", "opensearch"), events)
        self.assertIn("::error::opensearch: not verified, because otel-jaeger failed", out.getvalue())

    def test_opensearch_alone_is_still_verified_at_once(self):
        env = dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", JAEGER_DEMO_STACK="otel",
                   JAEGER_OTEL_DEMO_DEPLOY_SCOPE="opensearch")
        with patch("deploy.deploy_component") as component, patch("deploy.verify_opensearch") as verify:
            self.assertEqual(0, deploy.reconcile(env))
        component.assert_called_once_with("opensearch", env)
        verify.assert_not_called()  # deploy_component runs it, with its default verify=True

    @patch("deploy.run")
    def test_an_opensearch_upgrade_without_verification_runs_only_the_stack_script(self, run):
        env = dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", RUN_PUBLIC_SMOKE_TESTS="true")
        deploy.deploy_component("opensearch", env, verify=False)
        self.assertEqual(1, run.call_count)
        self.assertTrue(run.call_args.args[0][1].endswith("deploy-all.sh"))
        # Its public smoke checks read Jaeger, which has not followed OpenSearch onto TLS yet.
        self.assertEqual("false", run.call_args.kwargs["env"]["RUN_PUBLIC_SMOKE_TESTS"])
        self.assertEqual("true", env["RUN_PUBLIC_SMOKE_TESTS"])
        run.reset_mock()
        deploy.deploy_component("opensearch", env)
        self.assertEqual("true", run.call_args_list[0].kwargs["env"]["RUN_PUBLIC_SMOKE_TESTS"])

    @patch("deploy.run")
    def test_snapshot_exports_are_loaded_for_the_event_that_ran(self, run):
        def export(*args, **kwargs):
            Path(kwargs["env"]["GITHUB_ENV"]).write_text("JAEGER_DEMO_JAEGER_IMAGE_TAG=abc\nIGNORED=x\n")
        run.side_effect = export
        deploy.resolve_snapshots(self.env)
        self.assertEqual("abc", self.env["JAEGER_DEMO_JAEGER_IMAGE_TAG"])
        self.assertNotIn("IGNORED", self.env)
        self.assertEqual("workflow_dispatch", run.call_args.kwargs["env"]["GITHUB_EVENT_NAME"])

    @patch("deploy.resolve_snapshots")
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_a_failed_opensearch_blocks_the_otel_components_and_the_oci_stack_continues(self, run, component, resolve):
        component.side_effect = [subprocess.CalledProcessError(1, "opensearch"), None, None]
        env = dict(self.env, JAEGER_DEMO_STACK="all", JAEGER_OTEL_DEMO_DEPLOY_SCOPE="all")
        with tempfile.NamedTemporaryFile() as summary:
            env["GITHUB_STEP_SUMMARY"] = summary.name
            self.assertEqual(1, deploy.reconcile(env))
            self.assertEqual("## Demo deployments\n\n- opensearch: FAILED\n- otel-jaeger: FAILED\n- otel-demo: FAILED\n"
                             "- oci-jaeger: deployed\n- oci-monitoring: deployed\n", Path(summary.name).read_text())
        self.assertEqual(["opensearch", "oci-jaeger", "oci-monitoring"], [call.args[0] for call in component.call_args_list])
        # The snapshots are resolved once, for the first Jaeger component that runs.
        resolve.assert_called_once_with(env)
        run.assert_not_called()

    def test_deploy_workflow_ends_with_reconcile_and_the_notification(self):
        workflows = deploy.ROOT / ".github/workflows"
        workflow = (workflows / "ci-deploy-demo.yml").read_text()
        self.assertEqual(1, len(re.findall(r"^  [a-z-]+:$", workflow.split("\njobs:\n", 1)[1], re.MULTILINE)))
        job, *steps = workflow.split("\n    - name: ")
        names = [step.split("\n", 1)[0] for step in steps]
        # Nothing runs between the reconciliation and the notification but the upload of the Helmfile
        # engine's record: no restore test to clean up after.
        self.assertEqual(["Reconcile demo components", "Upload the deployment record",
                          "Send detailed Slack notification on failure"], names[-3:])
        self.assertIn("\n      uses: actions/upload-artifact@", steps[-2])
        self.assertNotIn("\n      run:", steps[-2])
        self.assertFalse([name for name in names if "lock" in name.lower()])
        self.assertNotIn("continue-on-error", workflow)
        limit = re.search(r"^    timeout-minutes: (\d+)$", job, re.MULTILINE)
        self.assertIsNotNone(limit, "the deploy job has no timeout-minutes")
        self.assertLess(int(limit[1]), 360)
        self.assertIn("\n      if: failure() || cancelled()\n", steps[-1])

    @patch("deploy.resolve_snapshots")
    @patch("deploy.run")
    def test_administrator_clean_is_dispatched_once_per_stack(self, run, resolve):
        # An administrator's shell, not GitHub Actions: GITHUB_ACTIONS is absent.
        env = dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", JAEGER_DEMO_STACK="all", JAEGER_DEMO_DEPLOY_MODE="clean")
        self.assertNotIn("GITHUB_ACTIONS", env)
        self.assertEqual(0, deploy.reconcile(env))
        self.assertEqual(2, run.call_count)
        self.assertTrue(all(call.args[0][-1] == "clean" for call in run.call_args_list))

    @patch("deploy.resolve_snapshots")
    @patch("deploy.run")
    def test_clean_is_refused_in_github_actions_before_any_command(self, run, resolve):
        # The workflow identities cannot create or delete namespaces, so a clean run
        # there would uninstall what they can delete and fail to reinstall.
        for stack in ("oci", "otel", "all"):
            with self.subTest(stack=stack):
                env = dict(self.env, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_ACTIONS="true",
                           JAEGER_DEMO_STACK=stack, JAEGER_DEMO_DEPLOY_MODE="clean")
                with self.assertRaisesRegex(ValueError, "GitHub Actions"):
                    deploy.reconcile(env)
        run.assert_not_called()
        resolve.assert_not_called()

    @patch("deploy.resolve_snapshots")
    @patch("deploy.run")
    def test_actions_still_run_upgrades_and_only_actions_refuse_clean(self, run, resolve):
        env = dict(self.env, GITHUB_ACTIONS="true", JAEGER_DEMO_STACK="oci", JAEGER_DEMO_DEPLOY_MODE="upgrade")
        self.assertEqual(0, deploy.reconcile(env))
        self.assertEqual(["upgrade"], [call.args[0][-1] for call in run.call_args_list])
        # An administrator's shell does not set GITHUB_ACTIONS to true.
        run.reset_mock()
        env = dict(self.env, GITHUB_ACTIONS="false", JAEGER_DEMO_STACK="oci", JAEGER_DEMO_DEPLOY_MODE="clean")
        self.assertEqual(0, deploy.reconcile(env))
        self.assertEqual(["clean"], [call.args[0][-1] for call in run.call_args_list])

    @patch("deploy.run")
    def test_rejects_invalid_routes_before_any_command(self, run):
        cases = [{"JAEGER_DEMO_STACK": "invalid"}, {"JAEGER_DEMO_DEPLOY_MODE": "invalid"},
                 {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_EVENT_NAME": "schedule"},
                 {"GITHUB_EVENT_NAME": "push"}, {"GITHUB_EVENT_NAME": "schedule", "JAEGER_DEMO_DEPLOY_MODE": "clean"}]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                deploy.reconcile(dict(self.env, **case))
        run.assert_not_called()

    @patch("deploy.run")
    def test_manual_invalid_scope_fails(self, run):
        with self.assertRaisesRegex(ValueError, "Invalid scope"):
            deploy.reconcile(dict(self.env, JAEGER_OTEL_DEMO_DEPLOY_SCOPE="invalid"))
        with self.assertRaisesRegex(ValueError, "Invalid scope"):
            deploy.reconcile(dict(self.env, JAEGER_DEMO_STACK="oci", JAEGER_OTEL_DEMO_DEPLOY_SCOPE="opensearch"))
        run.assert_not_called()

    def handover_env(self, **overrides):
        return dict(self.env, **dict({
            "GITHUB_EVENT_NAME": "workflow_dispatch", "EXPECTED_CONFIG_SHA": "a" * 40, "GITHUB_SHA": "a" * 40,
            "JAEGER_DEMO_STACK": "oci", "JAEGER_DEMO_DEPLOY_MODE": "upgrade", "JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "jaeger",
            "JAEGER_DEMO_JAEGER_IMAGE_TAG": "b" * 40, "JAEGER_DEMO_HOTROD_IMAGE_TAG": "c" * 40,
        }, **overrides))

    @patch("deploy.run")
    def test_unsafe_handover_routes_fail_before_any_command(self, run):
        for overrides in ({"GITHUB_EVENT_NAME": "schedule"}, {"JAEGER_DEMO_STACK": "all"},
                          {"JAEGER_DEMO_DEPLOY_MODE": "clean"}, {"JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "monitoring"},
                          {"JAEGER_DEMO_JAEGER_IMAGE_TAG": "latest"}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                deploy.reconcile(self.handover_env(**overrides))
        run.assert_not_called()

    @patch("deploy.handover.preflight")
    @patch("deploy.resolve_snapshots")
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_handover_preflight_precedes_deployment_and_nothing_is_recorded(self, run, component, resolve, preflight):
        calls = []
        preflight.side_effect = lambda *args: calls.append("preflight")
        component.side_effect = lambda *args: calls.append("deploy")
        env = self.handover_env()
        self.assertEqual(0, deploy.reconcile(env))
        self.assertEqual(["preflight", "deploy"], calls)
        component.assert_called_once_with("oci-jaeger", env)
        preflight.assert_called_once_with(env, "oci", "upgrade", "jaeger")
        run.assert_not_called()

    @patch("deploy.handover.preflight", side_effect=subprocess.CalledProcessError(1, "kubectl", stderr="NotFound"))
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_missing_handover_object_prevents_every_component_mutation(self, run, component, preflight):
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.reconcile(self.handover_env())
        component.assert_not_called()
        run.assert_not_called()

    @patch("deploy.selected_components", return_value=["oci-jaeger", "oci-monitoring"])
    @patch("deploy.handover.preflight")
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_unexpected_handover_component_selection_fails_closed(self, run, component, preflight, selected):
        with self.assertRaisesRegex(ValueError, "selected components"):
            deploy.reconcile(self.handover_env())
        component.assert_not_called()
        preflight.assert_not_called()
        run.assert_not_called()

    @patch("deploy.handover.preflight")
    @patch("deploy.resolve_snapshots")
    @patch("deploy.deploy_component")
    @patch("deploy.run")
    def test_changed_handover_image_resolution_prevents_all_writes(self, run, component, resolve, preflight):
        resolve.side_effect = lambda env: env.update(JAEGER_DEMO_JAEGER_IMAGE_TAG="d" * 40)
        with self.assertRaisesRegex(ValueError, "image resolution changed"):
            deploy.reconcile(self.handover_env())
        component.assert_not_called()
        run.assert_not_called()


class CompanionGuardTests(unittest.TestCase):
    """The scripts engine refuses to run while Helm holds a demo-resources companion release (#158)."""

    NAMESPACES = ("default", "jaeger", "opensearch", "otel-demo")
    APPLICATIONS = {"default": ("jaeger", "prometheus"), "jaeger": ("jaeger",),
                    "opensearch": ("opensearch", "opensearch-dashboards"), "otel-demo": ("otel-demo",)}
    # Every route of reconcile that passes input validation, with what it would go on to write.
    ROUTES = {
        "manual with the default inputs": {"GITHUB_EVENT_NAME": "workflow_dispatch"},
        "manual, every component": {"GITHUB_EVENT_NAME": "workflow_dispatch", "JAEGER_DEMO_STACK": "all",
                                    "JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "all"},
        "handover": {"GITHUB_EVENT_NAME": "workflow_dispatch", "EXPECTED_CONFIG_SHA": "a" * 40, "GITHUB_SHA": "a" * 40,
                     "JAEGER_DEMO_STACK": "otel", "JAEGER_OTEL_DEMO_DEPLOY_SCOPE": "jaeger",
                     "JAEGER_DEMO_JAEGER_IMAGE_TAG": "b" * 40, "JAEGER_DEMO_HOTROD_IMAGE_TAG": "c" * 40},
        "clean from an administrator's shell": {"GITHUB_EVENT_NAME": "workflow_dispatch", "JAEGER_DEMO_STACK": "all",
                                                "JAEGER_DEMO_DEPLOY_MODE": "clean"},
    }

    def setUp(self):
        self.calls = []
        # verify_opensearch is part of a component deployment: deploy_component runs it, or reconcile
        # does after the OTel Jaeger when both are selected.
        for name in ("deploy_component", "verify_opensearch", "resolve_snapshots", "handover.preflight"):
            patcher = patch("deploy." + name)
            setattr(self, name.split(".")[-1], patcher.start())
            self.addCleanup(patcher.stop)

    def cluster(self, companions=None, unlisted=None, denied=()):
        """A fake `deploy.run` for a cluster whose namespaces hold these companion statuses.

        companions maps a namespace to the status `helm list` shows. unlisted maps a namespace to
        a status that only the named read shows. denied names namespaces whose named read fails.
        """
        companions, unlisted = companions or {}, unlisted or {}

        def run(args, **kwargs):
            self.calls.append((list(args), kwargs))
            if args[:2] == ["helm", "list"]:
                namespace = args[args.index("-n") + 1]
                names = self.APPLICATIONS[namespace] + (("demo-resources",) if namespace in companions else ())
                listing = [{"name": name, "namespace": namespace, "revision": "1",
                            "status": companions.get(namespace, "deployed") if name == "demo-resources" else "deployed"}
                           for name in names]
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps(listing))
            if args[:2] == ["helm", "history"]:
                namespace = args[args.index("-n") + 1]
                if namespace in denied:
                    raise subprocess.CalledProcessError(1, args, stderr="Error: secrets is forbidden")
                if namespace in unlisted:
                    return subprocess.CompletedProcess(args, 0, stdout=json.dumps(
                        [{"revision": 1, "status": unlisted[namespace]}]))
                raise subprocess.CalledProcessError(1, args, stderr="Error: release: not found")
            return subprocess.CompletedProcess(args, 0, stdout="")

        return patch("deploy.run", side_effect=run)

    def commands(self):
        return [args for args, _ in self.calls]

    def env(self, route):
        return dict({"GITHUB_REF": "refs/heads/main"}, **self.ROUTES[route])

    def assert_only_release_reads(self):
        # Nothing but the per-namespace listing and the named history read: no kubectl at all,
        # no helm upgrade, no stack script, no snapshot resolution and no handover preflight.
        self.assertTrue(self.commands())
        for args in self.commands():
            self.assertEqual("helm", args[0], args)
            self.assertIn(args[1], ("list", "history"), args)
            self.assertNotIn("-A", args)
            self.assertNotIn("--all-namespaces", args)
        self.deploy_component.assert_not_called()
        self.resolve_snapshots.assert_not_called()
        self.preflight.assert_not_called()

    def test_a_companion_release_refuses_every_route_before_any_write(self):
        for route in self.ROUTES:
            for namespace in self.NAMESPACES:
                for status in ("deployed", "failed", "pending-install", "superseded", "uninstalling"):
                    with self.subTest(route=route, namespace=namespace, status=status):
                        self.calls.clear()
                        with self.cluster({namespace: status}), self.assertRaises(deploy.CompanionReleaseError) as error:
                            deploy.reconcile(self.env(route))
                        message = str(error.exception)
                        self.assertIn(f"demo-resources companion release in {namespace} ({status}).", message)
                        self.assertIn("The Helmfile engine is required", message)
                        self.assertIn("de-adoption", message)
                        self.assert_only_release_reads()

    def test_the_refusal_names_every_namespace_that_holds_a_companion(self):
        adopted = {"default": "deployed", "jaeger": "deployed", "opensearch": "failed", "otel-demo": "deployed"}
        with self.cluster(adopted), self.assertRaises(deploy.CompanionReleaseError) as error:
            deploy.reconcile(self.env("manual with the default inputs"))
        self.assertIn("in default (deployed), jaeger (deployed), opensearch (failed), otel-demo (deployed).",
                      str(error.exception))
        self.assert_only_release_reads()
        with self.cluster({"jaeger": "deployed"}), self.assertRaises(deploy.CompanionReleaseError) as error:
            deploy.reconcile(self.env("manual with the default inputs"))
        for namespace in ("default", "opensearch", "otel-demo"):
            self.assertNotIn(namespace + " (", str(error.exception))

    def test_the_refusal_is_a_workflow_error_annotation(self):
        with self.cluster({"otel-demo": "deployed"}), patch("builtins.print") as printed:
            with self.assertRaises(deploy.CompanionReleaseError) as error:
                deploy.reconcile(self.env("manual with the default inputs"))
        self.assertEqual([(("::error::" + str(error.exception),), {"flush": True})],
                         [(call.args, call.kwargs) for call in printed.call_args_list])

    def test_each_namespace_is_listed_on_its_own_with_the_helmfile_path_command(self):
        with self.cluster():
            self.assertEqual({}, deploy.companion_releases({"PATH": "/bin"}))
        lists = [args for args in self.commands() if args[1] == "list"]
        self.assertEqual([["helm", *deploy.release_phases.list_args(namespace)] for namespace in self.NAMESPACES], lists)
        self.assertEqual([["helm", "list", "-n", namespace, "--max", "0", "-o", "json"] for namespace in self.NAMESPACES],
                         lists)
        # A listing that omits the companion proves nothing, so each is then read by name.
        self.assertEqual([["helm", "history", "demo-resources", "-n", namespace, "--max", "1", "-o", "json"]
                          for namespace in self.NAMESPACES], self.commands()[len(lists):])

    def test_a_companion_that_the_listing_omits_is_found_by_name(self):
        # Helm's default listing omits a release whose status is unknown.
        with self.cluster(unlisted={"opensearch": "unknown"}), self.assertRaises(deploy.CompanionReleaseError) as error:
            deploy.reconcile(self.env("manual with the default inputs"))
        self.assertIn("in opensearch (unknown).", str(error.exception))
        self.assert_only_release_reads()

    def test_a_read_that_fails_stops_the_run_and_is_not_an_absent_release(self):
        for route in self.ROUTES:
            with self.subTest(route=route):
                self.calls.clear()
                with self.cluster(denied=("jaeger",)), patch("builtins.print") as printed:
                    with self.assertRaises(subprocess.CalledProcessError):
                        deploy.reconcile(self.env(route))
                self.assert_only_release_reads()
                self.assertEqual([("Error: secrets is forbidden",)], [call.args for call in printed.call_args_list])

        def refused_listing(args, **kwargs):
            self.calls.append((list(args), kwargs))
            raise subprocess.CalledProcessError(1, args, stderr="Error: release: not found")

        # Only the named read may report "not found". A listing that fails stops the run whatever it says.
        self.calls.clear()
        with patch("deploy.run", side_effect=refused_listing), patch("builtins.print"):
            with self.assertRaises(subprocess.CalledProcessError):
                deploy.reconcile(self.env("manual with the default inputs"))
        self.assertEqual([["helm", "list", "-n", "default", "--max", "0", "-o", "json"]], self.commands())

    def test_the_reads_use_the_cluster_and_storage_that_kubectl_and_the_records_use(self):
        # Helm's own settings could point the check at another cluster, identity or storage driver,
        # where it would find no companion. The stack scripts' kubectl ignores all of them.
        overrides = {"HELM_DRIVER": "memory", "HELM_NAMESPACE": "other", "HELM_KUBECONTEXT": "another-cluster",
                     "HELM_KUBEAPISERVER": "https://example.test", "HELM_KUBETOKEN": "token",
                     "HELM_KUBEASUSER": "someone", "HELM_KUBECAFILE": "/tmp/ca"}
        kept = {"PATH": "/bin", "KUBECONFIG": "/tmp/kubeconfig", "HELM_CACHE_HOME": "/tmp/cache"}
        with self.cluster({"default": "deployed"}), self.assertRaises(deploy.CompanionReleaseError):
            deploy.reconcile(dict(self.env("manual with the default inputs"), **overrides, **kept))
        self.assertTrue(self.calls)
        for args, kwargs in self.calls:
            self.assertTrue(kwargs["capture_output"])
            self.assertEqual(kept, {key: value for key, value in kwargs["env"].items() if key in kept})
            self.assertEqual([], [key for key in kwargs["env"] if key in overrides])

    def test_invalid_inputs_are_still_refused_without_reading_the_cluster(self):
        # A scheduled or pushed run is refused as one, before the release reads, companion or not.
        for overrides in ({"GITHUB_EVENT_NAME": "schedule"}, {"GITHUB_EVENT_NAME": "push"},
                          {"JAEGER_DEMO_STACK": "invalid"}, {"GITHUB_EVENT_NAME": "pull_request"},
                          {"JAEGER_DEMO_DEPLOY_MODE": "clean", "GITHUB_ACTIONS": "true"}):
            with self.subTest(overrides=overrides), self.cluster({"default": "deployed"}):
                with self.assertRaises(ValueError) as error:
                    deploy.reconcile(dict(self.env("manual with the default inputs"), **overrides))
                self.assertNotIsInstance(error.exception, deploy.CompanionReleaseError)
                self.assertEqual([], self.calls)

    def test_without_a_companion_release_the_engine_deploys_what_the_run_names_and_keeps_no_state(self):
        # The cluster before adoption and after de-adoption, which removes the release records.
        expected = {
            "manual with the default inputs": ["oci-jaeger"],
            "manual, every component": list(deploy.COMPONENTS),
            "handover": ["otel-jaeger"],
        }
        for route, components in expected.items():
            with self.subTest(route=route):
                self.calls.clear()
                self.deploy_component.reset_mock()
                with self.cluster():
                    self.assertEqual(0, deploy.reconcile(self.env(route)))
                self.assertEqual(components, [call.args[0] for call in self.deploy_component.call_args_list])
                # The eight release reads of the guard and nothing else: the engine reads no
                # record to select components and writes none after them.
                self.assertEqual([("helm", "list")] * 4 + [("helm", "history")] * 4,
                                 [tuple(args[:2]) for args in self.commands()])
        # The administrator's clean reinstall runs each stack script once, as before.
        self.calls.clear()
        with self.cluster():
            self.assertEqual(0, deploy.reconcile(self.env("clean from an administrator's shell")))
        self.assertEqual([["bash", str(deploy.ROOT / "examples" / directory / "deploy-all.sh"), "clean"]
                          for directory in ("oci", "otel-demo")], self.commands()[8:])


if __name__ == "__main__":
    unittest.main()
