# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

import base64
import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch

import yaml

import helmfile_deploy
import opensearch_reset
import opensearch_security as security

ROOT = Path(__file__).resolve().parents[2]
OPENSEARCH = yaml.safe_load((ROOT / "examples/otel-demo/opensearch-values.yaml").read_text())
DASHBOARDS = yaml.safe_load((ROOT / "examples/otel-demo/opensearch-dashboard-values.yaml").read_text())
SECRETS = [(namespace, name) for namespace, name, _keys, _reader in security.secret_rows()]
USERS = ("opensearch", "opensearch-internal-users")
CERTIFICATES = ("opensearch", "opensearch-security-certs")
FAKE_CERTIFICATES = {"root-ca.pem": b"fixture-ca-bytes", "node.pem": b"fixture-certificate-bytes",
                     "node-key.pem": b"fixture-private-key-bytes"}


def fake_hashes(passwords):
    return ["$2y$12$" + str(index) * 53 for index, _ in enumerate(passwords)]


class Cluster:
    """A fake kubectl holding Secrets as {(namespace, name): {key: base64}}, and the security REST API."""

    def __init__(self, secrets=None, api_status="200"):
        self.secrets, self.calls, self.requests, self.api_status = dict(secrets or {}), [], [], api_status

    def __call__(self, context, args, body=None):
        self.calls.append((context, list(args), body))
        if args[:2] == ["create", "-f"]:
            obj = json.loads(body)
            key = (obj["metadata"]["namespace"], obj["metadata"]["name"])
            if key in self.secrets:
                raise security.Refused("kubectl create failed")
            self.secrets[key] = obj["data"]
            return ""
        if "exec" in args:
            self.requests.append(body)
            return self.api_status
        namespace, name, output = args[1], args[4], args[-1]
        data = self.secrets.get((namespace, name))
        if output == "jsonpath={.metadata.name}":
            return name if data is not None else ""
        if output == security.KEY_NAMES:
            return "".join(key + "\n" for key, value in data.items() if value)
        return data[re.fullmatch(r"jsonpath=\{\.data\.(\w+)\}", output).group(1)]

    def creates(self):
        return [json.loads(body) for _context, args, body in self.calls if args[:1] == ["create"]]

    def value(self, key, field):
        return base64.b64decode(self.secrets[key][field]).decode()


def bootstrap(cluster, **overrides):
    options = dict(run=cluster, hasher=fake_hashes, make_certificates=lambda: FAKE_CERTIFICATES)
    options.update(overrides)
    return security.bootstrap("fixture", **options)


class BootstrapTests(unittest.TestCase):
    def test_a_first_run_creates_every_secret_and_a_second_run_keeps_them(self):
        cluster = Cluster()
        self.assertEqual({key: "created" for key in SECRETS}, bootstrap(cluster))
        self.assertEqual(set(SECRETS), set(cluster.secrets))
        # The internal users are created last, so their presence means the bootstrap completed.
        self.assertEqual(USERS, (cluster.creates()[-1]["metadata"]["namespace"], cluster.creates()[-1]["metadata"]["name"]))
        for obj in cluster.creates():
            self.assertEqual(("v1", "Secret", "Opaque", security.CREATED_BY),
                             (obj["apiVersion"], obj["kind"], obj["type"], obj["metadata"]["labels"]))
        before = dict(cluster.secrets)
        cluster.calls.clear()
        self.assertEqual({key: "kept" for key in SECRETS}, bootstrap(cluster))
        self.assertEqual(before, cluster.secrets)
        self.assertEqual([], cluster.creates())
        self.assertEqual({key: "present" for key in SECRETS}, security.states(cluster, "fixture"))

    def test_each_account_gets_its_own_random_password_in_the_form_its_reader_needs(self):
        cluster = Cluster()
        bootstrap(cluster)
        passwords = {}
        for account in security.ACCOUNTS:
            key = (account.namespace, account.secret)
            self.assertEqual(set(security.FORM_KEYS[account.form]), set(cluster.secrets[key]), account.user)
            passwords[account.user] = security.stored_password(cluster, "fixture", account)
            self.assertRegex(passwords[account.user], r"\A[A-Za-z0-9_-]{43}\Z")
            if account.form == "curlrc":
                self.assertEqual(f'user = "{account.user}:{passwords[account.user]}"\n', cluster.value(key, "curlrc"))
        self.assertEqual(len(passwords), len(set(passwords.values())))
        dashboards = ("opensearch", "opensearch-dashboards-account")
        self.assertEqual("kibanaserver", cluster.value(dashboards, "username"))
        # The session cookie key is its own random value, at least the 32 characters Dashboards requires.
        self.assertGreaterEqual(len(cluster.value(dashboards, "cookie")), 32)
        self.assertNotIn(cluster.value(dashboards, "cookie"), passwords.values())
        other = Cluster()
        bootstrap(other)
        self.assertFalse(set(passwords.values()) & {security.stored_password(other, "fixture", a) for a in security.ACCOUNTS})

    def test_the_internal_users_hold_one_hash_per_account_and_no_password(self):
        cluster = Cluster()
        seen = []

        def hasher(passwords):
            seen.extend(passwords)
            return fake_hashes(passwords)

        bootstrap(cluster, hasher=hasher)
        text = cluster.value(USERS, "internal_users.yml")
        document = yaml.safe_load(text)
        self.assertEqual({"type": "internalusers", "config_version": 2}, document.pop("_meta"))
        self.assertEqual([account.user for account in security.ACCOUNTS], list(document))
        self.assertEqual(fake_hashes(seen), [document[account.user]["hash"] for account in security.ACCOUNTS])
        self.assertEqual([True], [entry["reserved"] for user, entry in document.items() if user == "kibanaserver"])
        self.assertEqual(seen, [security.stored_password(cluster, "fixture", account) for account in security.ACCOUNTS])
        for password in seen:
            self.assertNotIn(password, text)

    def test_the_password_pr_216_created_for_jaeger_is_kept_and_hashed(self):
        jaeger = security.ACCOUNTS[0]
        earlier = base64.b64encode(b"x" * 43).decode()
        cluster = Cluster({(jaeger.namespace, jaeger.secret): {"password": earlier}})
        hashed = []
        outcome = bootstrap(cluster, hasher=lambda passwords: hashed.extend(passwords) or fake_hashes(passwords))
        self.assertEqual("kept", outcome[(jaeger.namespace, jaeger.secret)])
        self.assertEqual(earlier, cluster.secrets[(jaeger.namespace, jaeger.secret)]["password"])
        self.assertEqual("x" * 43, hashed[0])
        self.assertEqual({"created"}, {state for key, state in outcome.items() if key != (jaeger.namespace, jaeger.secret)})

    def test_no_value_is_an_argument_and_nothing_is_created_when_a_step_fails(self):
        cluster = Cluster()
        bootstrap(cluster)
        values = {base64.b64decode(value).decode(errors="replace") for data in cluster.secrets.values() for value in data.values()}
        for _context, args, _body in cluster.calls:
            for value in values | {encoded for data in cluster.secrets.values() for encoded in data.values()}:
                self.assertNotIn(value, " ".join(args))

        def failing(*_args):
            raise security.Refused("The hash tool did not return one bcrypt hash per account")

        for step in ("hasher", "make_certificates"):
            empty = Cluster()
            with self.subTest(step), self.assertRaises(security.Refused):
                bootstrap(empty, **{step: failing})
            self.assertEqual({}, empty.secrets)

    def test_an_incomplete_or_inconsistent_state_is_refused_before_any_creation(self):
        dashboards = ("opensearch", "opensearch-dashboards-account")
        for label, data in (("a missing key", {"username": "eA==", "password": "eA=="}),
                            ("an empty value", {"username": "eA==", "password": "", "cookie": "eA=="})):
            cluster = Cluster({dashboards: data})
            with self.subTest(label), self.assertRaisesRegex(security.Refused, "opensearch-dashboards-account exists without"):
                bootstrap(cluster)
            self.assertEqual([], cluster.creates())
            self.assertEqual("incomplete", security.states(cluster, "fixture")[dashboards])
        # With the hashes in place, a new password for a lost Secret could not match its hash.
        cluster = Cluster()
        bootstrap(cluster)
        del cluster.secrets[("opensearch", "opensearch-operator-curl")]
        cluster.calls.clear()
        with self.assertRaisesRegex(security.Refused, "internal users exist but Secret opensearch/opensearch-operator-curl"):
            bootstrap(cluster)
        self.assertEqual([], cluster.creates())
        # The certificates are independent of the accounts and can be created again alone.
        cluster = Cluster()
        bootstrap(cluster)
        del cluster.secrets[CERTIFICATES]
        self.assertEqual("created", bootstrap(cluster)[CERTIFICATES])

    def test_a_password_this_script_did_not_create_is_not_read_into_a_hash(self):
        operator = next(a for a in security.ACCOUNTS if a.user == "demo-operator")
        for text in ('user = "someone-else:' + "x" * 43 + '"\n', 'user = "demo-operator:short"\n', "not a curl configuration"):
            cluster = Cluster({(operator.namespace, operator.secret): {"curlrc": base64.b64encode(text.encode()).decode()}})
            with self.subTest(text), self.assertRaises(security.Refused):
                bootstrap(cluster)
            self.assertEqual([], cluster.creates())


class HashAndCertificateTests(unittest.TestCase):
    def test_hashes_come_from_a_one_off_pod_that_reads_standard_input(self):
        calls = []

        def run(context, args, body=None):
            calls.append((args, body))
            if "serviceaccount" in args:
                return "serviceaccount/default\n"
            if "run" in args:
                return "\n".join(fake_hashes(body.splitlines())) + "\n"
            return ""

        given = ["first-fixture-password", "second-fixture-password"]
        self.assertEqual(fake_hashes(given), security.hash_passwords("fixture", given, run, version="3.10.0"))
        (args, body), = [call for call in calls if "run" in call[0]]
        self.assertEqual("first-fixture-password\nsecond-fixture-password\n", body)
        self.assertIn("--image=docker.io/opensearchproject/opensearch:3.10.0", args)
        self.assertEqual(["--command", "--", "bash", "-c", security.HASH_SCRIPT], args[-5:])
        self.assertTrue({"--rm", "-i", "--restart=Never", "--pod-running-timeout=10m"} <= set(args))
        for value in given:
            self.assertNotIn(value, " ".join(args))
        self.assertIn("hash.sh -env PW", security.HASH_SCRIPT)
        self.assertNotIn("-p ", security.HASH_SCRIPT)
        # The Pod is removed whatever happens to the attach.
        name = args[args.index("run") + 1]
        self.assertEqual(["-n", "opensearch", "delete", "pod", name, "--ignore-not-found", "--wait=false"], calls[-1][0])

    def test_anything_but_one_bcrypt_hash_per_password_is_refused(self):
        for output in ("", "$2y$12$short\n", "\n".join(fake_hashes(["a"])) + "\n", "warning\n" + "\n".join(fake_hashes(["a", "b"]))):
            def run(context, args, body=None, output=output):
                return "serviceaccount/default" if "serviceaccount" in args else output if "run" in args else ""

            with self.subTest(output), self.assertRaisesRegex(security.Refused, "one bcrypt hash per account"):
                security.hash_passwords("fixture", ["a", "b"], run, version="3.10.0")

    def test_a_namespace_without_its_service_account_is_waited_for_then_refused(self):
        waits = []

        def run(context, args, body=None):
            self.assertNotIn("run", args)
            return ""

        with self.assertRaisesRegex(security.Refused, "no default ServiceAccount"):
            security.hash_passwords("fixture", ["a"], run, version="3.10.0", sleep=waits.append)
        self.assertEqual(30, len(waits))

    def test_the_hash_image_is_the_pinned_opensearch_version(self):
        with patch.object(security.chart_archives, "pin", return_value="9.9.9") as pin:
            def run(context, args, body=None):
                if "run" in args:
                    self.assertIn("--image=docker.io/opensearchproject/opensearch:9.9.9", args)
                    return fake_hashes(["a"])[0]
                return "serviceaccount/default"

            security.hash_passwords("fixture", ["a"], run)
        pin.assert_called_once_with(security.ROOT, "OPENSEARCH_CHART_VERSION")

    def test_certificates_are_a_new_ca_and_a_pkcs8_node_key_with_the_reviewed_subject(self):
        commands = []

        def run(args, cwd, capture_output):
            commands.append(args)
            for index, arg in enumerate(args):
                if arg == "-out":
                    (Path(cwd) / args[index + 1]).write_text(" ".join(args[:2]))
            return subprocess.CompletedProcess(args, 0)

        self.assertEqual({"root-ca.pem", "node.pem", "node-key.pem"}, set(security.certificates(run)))
        self.assertEqual(["genpkey", "req", "genpkey", "req", "x509"], [args[1] for args in commands])
        self.assertIn(security.NODE_SUBJECT, commands[3])
        # The plugin compares the node certificate's subject with nodes_dn of the values file.
        rdns = security.NODE_SUBJECT.strip("/").split("/")
        self.assertEqual([",".join(reversed(rdns))], yaml.safe_load(OPENSEARCH["config"]["opensearch.yml"])["plugins.security.nodes_dn"])
        failed = subprocess.CompletedProcess([], 1)
        with self.assertRaisesRegex(security.Refused, r"\Aopenssl genpkey failed\Z"):
            security.certificates(lambda *args, **kwargs: failed)


class ApplyTests(unittest.TestCase):
    def test_roles_and_mappings_go_through_the_rest_api_on_standard_input(self):
        cluster = Cluster()
        bootstrap(cluster)
        admin = security.stored_password(cluster, "fixture", next(a for a in security.ACCOUNTS if a.user == "security-admin"))
        cluster.calls.clear()
        results = security.apply("fixture", run=cluster)
        policy = security.policy()
        sent = {(collection, name) for collection, name, status in results if status == "200"}
        self.assertEqual({("roles", name) for name in policy["roles"]}
                         | {("rolesmapping", name) for name in policy["rolesmapping"] if name != "kibana_server"}, sent)
        self.assertIn(("rolesmapping", "kibana_server", "reserved, not sent"), results)
        execs = [(args, body) for _context, args, body in cluster.calls if "exec" in args]
        self.assertEqual(len(sent), len(execs))
        for args, body in execs:
            self.assertEqual(["-n", "opensearch", "exec", "-i", "opensearch-cluster-single-0", "-c", "opensearch", "--",
                              "curl", "-K", "-"], args)
            self.assertNotIn(admin, " ".join(args))
            self.assertIn(f'user = "security-admin:{admin}"', body)
            self.assertIn('request = "PUT"', body)
            self.assertRegex(body, r'url = "http://localhost:9200/_plugins/_security/api/(roles|rolesmapping)/[a-z_]+"')
        role = next(body for _args, body in execs if "/roles/demo_public_read" in body)
        data = re.search(r'^data = "(.*)"$', role, re.M).group(1).replace('\\"', '"').replace("\\\\", "\\")
        self.assertEqual(policy["roles"]["demo_public_read"], json.loads(data))

    def test_a_refused_request_fails_the_apply_and_names_the_entry_only(self):
        cluster = Cluster(api_status="403")
        bootstrap(cluster)
        with self.assertRaisesRegex(security.Refused, r"The security API refused roles/demo_public_read \(403\)") as raised:
            security.apply("fixture", run=cluster)
        admin = security.stored_password(cluster, "fixture", next(a for a in security.ACCOUNTS if a.user == "security-admin"))
        self.assertNotIn(admin, str(raised.exception))

    def test_a_request_is_one_curl_configuration_with_quoting(self):
        config = security.curl_config("user", "pass", "PUT", "path", {"key": 'a "quoted" \\ value'})
        self.assertIn('data = "{\\"key\\": \\"a \\\\\\"quoted\\\\\\" \\\\\\\\ value\\"}"', config)
        self.assertIn('user = "user:pass"\n', config)
        self.assertIn('url = "http://localhost:9200/path"\n', config)
        self.assertNotIn("data =", security.curl_config("user", "pass", "DELETE", "path", None))


class CommandTests(unittest.TestCase):
    def test_the_commands_print_names_and_never_a_value(self):
        cluster = Cluster()
        real = security.bootstrap
        out, err = io.StringIO(), io.StringIO()
        def run_real(context):
            return real(context, run=cluster, hasher=fake_hashes, make_certificates=lambda: FAKE_CERTIFICATES)

        with patch.object(security, "bootstrap", side_effect=run_real), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(0, security.main(["bootstrap", "--context", "fixture"]))
        self.assertIs(real, security.bootstrap)
        printed = out.getvalue() + err.getvalue()
        for namespace, name in SECRETS:
            self.assertIn(f"created: Secret {namespace}/{name} (keys ", printed)
        for (namespace, name), data in cluster.secrets.items():
            for key, encoded in data.items():
                if key == "username":
                    continue  # kibanaserver is a name, not a secret
                self.assertNotIn(encoded, printed)
                self.assertNotIn(base64.b64decode(encoded).decode().strip(), printed, f"{namespace}/{name} {key}")

    def test_status_exits_non_zero_until_every_secret_is_present(self):
        cluster = Cluster()
        with patch.object(security, "kubectl", cluster), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(1, security.main(["status", "--context", "fixture"]))
            self.assertIn("absent: Secret opensearch/opensearch-internal-users", out.getvalue())
            bootstrap(cluster)
            self.assertEqual(0, security.main(["status", "--context", "fixture"]))
        for _context, args, body in cluster.calls:
            if args[:1] != ["create"] and "jsonpath={.data." not in args[-1]:
                self.assertIsNone(body)

    def test_a_missing_or_empty_context_stops_before_any_kubectl_call(self):
        for argv in (["bootstrap"], ["bootstrap", "--context", ""], ["status", "--context", "  "], ["apply", "--context", ""]):
            with self.subTest(argv), patch.object(security.subprocess, "run") as run, \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                security.main(argv)
            run.assert_not_called()

    def test_a_kubectl_failure_reports_the_command_without_its_output(self):
        failed = type("Done", (), {"returncode": 1, "stdout": "", "stderr": "data: c2VjcmV0"})()
        with patch.object(security.subprocess, "run", return_value=failed) as run, \
                self.assertRaisesRegex(security.Refused, r"\Akubectl create -f - failed\Z"):
            security.kubectl("fixture", ["create", "-f", "-"], "body")
        self.assertEqual(["kubectl", "--context", "fixture", "create", "-f", "-"], run.call_args.args[0])


class ConsumerTests(unittest.TestCase):
    """Each Secret this command creates is the one a release references and the engine requires."""

    def test_the_jaeger_values_reference_the_bootstrapped_secret(self):
        jaeger = security.ACCOUNTS[0]
        storage = yaml.safe_load((ROOT / "examples/otel-demo/jaeger-values.yaml").read_text())["storage"]["elasticsearch"]
        self.assertEqual({"anonymous": False, "user": jaeger.user, "usePassword": True,
                          "existingSecret": jaeger.secret, "existingSecretKey": "password"}, storage)
        text = (ROOT / "examples/otel-demo/jaeger-config.yaml").read_text()
        backends = yaml.safe_load(text)["extensions"]["jaeger_storage"]["backends"]
        for name in ("some_storage", "another_storage"):
            self.assertEqual({"basic": {"username": "jaeger", "password": "${env:ES_PASSWORD}"}},
                             backends[name]["opensearch"]["auth"], name)
        self.assertEqual(["${env:ES_PASSWORD}"], sorted(set(re.findall(r"password: *(\S+)", text))))

    def test_the_opensearch_values_mount_the_bootstrapped_secrets(self):
        mounts = {mount["secretName"]: mount["path"] for mount in OPENSEARCH["secretMounts"]}
        self.assertEqual({"opensearch-security-certs": "/usr/share/opensearch/config/certs",
                          "opensearch-operator-curl": "/usr/share/opensearch/config/operator"}, mounts)
        self.assertEqual("opensearch-internal-users", OPENSEARCH["securityConfig"]["internalUsersSecret"])
        self.assertEqual(mounts["opensearch-operator-curl"] + "/curlrc", opensearch_reset.CREDENTIALS)
        settings = yaml.safe_load(OPENSEARCH["config"]["opensearch.yml"])
        for setting, key in (("pemcert_filepath", "node.pem"), ("pemkey_filepath", "node-key.pem"),
                             ("pemtrustedcas_filepath", "root-ca.pem")):
            self.assertEqual("certs/" + key, settings["plugins.security.ssl.transport." + setting])
            self.assertIn(key, security.CERTIFICATES[1])
        # The administrator's credentials are in no Pod.
        rendered = json.dumps([OPENSEARCH, DASHBOARDS])
        self.assertNotIn("opensearch-security-admin", rendered)

    def test_the_dashboards_values_use_the_bootstrapped_secrets(self):
        self.assertEqual({"secret": "opensearch-dashboards-account"}, DASHBOARDS["opensearchAccount"])
        self.assertEqual(["opensearch-workspace-bootstrap-curl"], [v["secret"]["secretName"] for v in DASHBOARDS["extraVolumes"]])
        self.assertIn("curl -fs -K /etc/workspace-bootstrap/curlrc", DASHBOARDS["extraContainers"])

    def test_every_policy_user_has_an_account_and_every_account_a_mapping(self):
        mapped = {user for mapping in security.policy()["rolesmapping"].values() for user in mapping.get("users", [])}
        self.assertEqual({account.user for account in security.ACCOUNTS}, mapped)
        roles = security.policy()["roles"]
        self.assertEqual(set(roles) | {"kibana_server", "all_access"}, set(security.policy()["rolesmapping"]))

    def test_the_engine_requires_every_secret_a_release_references(self):
        required = {(release.split("/")[0], name): keys for release, secrets in helmfile_deploy.REQUIRED_SECRETS.items()
                    for name, keys in secrets}
        referenced = {(namespace, name): keys for namespace, name, keys, _reader in security.secret_rows()
                      if name != "opensearch-security-admin"}
        self.assertEqual(referenced, required)


class PolicyTests(unittest.TestCase):
    """The reviewed roles: what a visitor of the public Dashboards may do is read, and only read."""

    WRITES = re.compile(r"write|delete|create|index$|bulk$|crud|manage|all|admin/(?!mappings/get$)|\*$")

    def test_the_anonymous_role_grants_no_write_anywhere(self):
        mapping = security.policy()["rolesmapping"]
        anonymous = [name for name, entry in mapping.items()
                     if "opendistro_security_anonymous_backendrole" in entry.get("backend_roles", [])]
        self.assertEqual(["demo_public_read"], anonymous)
        role = security.policy()["roles"]["demo_public_read"]
        self.assertEqual(["cluster_composite_ops_ro", "cluster:admin/opensearch/ppl"], role["cluster_permissions"])
        self.assertNotIn("tenant_permissions", role)
        for entry in role["index_permissions"]:
            for action in entry["allowed_actions"]:
                self.assertNotRegex(action, self.WRITES, entry["index_patterns"])
            self.assertNotIn("*", entry["index_patterns"])
        self.assertEqual([["jaeger-main-jaeger-*", "jaeger-archive-jaeger-*"], [".kibana", ".kibana_*"]],
                         [entry["index_patterns"] for entry in role["index_permissions"]])
        config = yaml.safe_load(next(o for o in OPENSEARCH["extraObjects"] if o["kind"] == "ConfigMap")["data"]["config.yml"])
        self.assertIs(True, config["config"]["dynamic"]["http"]["anonymous_auth_enabled"])

    def test_no_backend_role_or_wildcard_user_reaches_a_writing_role(self):
        for name, entry in security.policy()["rolesmapping"].items():
            if name != "demo_public_read":
                self.assertEqual([], entry.get("backend_roles", []), name)
                self.assertEqual([], entry.get("hosts", []), name)
            self.assertNotIn("*", entry.get("users", []), name)

    def test_the_writers_are_limited_to_their_own_indices(self):
        roles = security.policy()["roles"]
        self.assertEqual([["jaeger-main-jaeger-*", "jaeger-archive-jaeger-*"]],
                         [entry["index_patterns"] for entry in roles["jaeger_storage"]["index_permissions"]])
        operator = {tuple(entry["index_patterns"]): entry["allowed_actions"] for entry in roles["demo_operator"]["index_permissions"]}
        self.assertEqual({("*",): ["indices_monitor"], ("jaeger-main-jaeger-*",): ["indices:admin/delete"]}, operator)
        self.assertEqual(["cluster_monitor"], roles["demo_operator"]["cluster_permissions"])

    def test_the_plugin_is_enabled_without_the_demo_configuration(self):
        text = (ROOT / "examples/otel-demo/opensearch-values.yaml").read_text()
        self.assertNotIn("DISABLE_SECURITY_PLUGIN", text)
        self.assertNotIn("plugins.security.disabled", text)
        self.assertEqual([{"name": "DISABLE_INSTALL_DEMO_CONFIG", "value": "true"}], OPENSEARCH["extraEnvs"])
        self.assertIs(True, OPENSEARCH["securityConfig"]["enabled"])
        self.assertNotIn("allow_unsafe_democertificates", text)


if __name__ == "__main__":
    unittest.main()
