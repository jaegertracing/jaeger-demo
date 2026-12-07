# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

import base64
import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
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
CA_COPY = ("jaeger", "opensearch-ca")
IMAGE = "docker.io/opensearchproject/opensearch:3.10.0"
NEW_CERTIFICATES = {"root-ca.pem": b"new-ca-bytes", "node.pem": b"new-certificate-bytes",
                    "node-key.pem": b"new-private-key-bytes"}
FAKE_CERTIFICATES = {"root-ca.pem": b"fixture-ca-bytes", "node.pem": b"fixture-certificate-bytes",
                     "node-key.pem": b"fixture-private-key-bytes"}


def fake_hashes(passwords):
    return ["$2y$12$" + str(index) * 53 for index, _ in enumerate(passwords)]


class Cluster:
    """A fake kubectl holding Secrets as {(namespace, name): {key: base64}}, and the security REST API."""

    def __init__(self, secrets=None, api_status="200"):
        self.secrets, self.calls, self.requests, self.api_status = dict(secrets or {}), [], [], api_status
        self.unreplaceable, self.image = set(), ""
        # How many more replacements a Secret accepts, and the lock ConfigMaps that exist.
        self.replace_budget, self.locks = {}, set()
        # A namespace that is absent or terminating refuses every create.
        self.namespace_gone = False
        # Secrets whose replacement is committed but whose kubectl call still fails.
        self.lost_responses = set()

    def __call__(self, context, args, body=None):
        self.calls.append((context, list(args), body))
        if args[:2] == ["create", "-f"]:
            obj = json.loads(body)
            key = (obj["metadata"]["namespace"], obj["metadata"]["name"])
            if key in self.secrets:
                raise security.Refused("kubectl create failed")
            self.secrets[key] = obj["data"]
            return ""
        if args[:2] == ["replace", "-f"]:
            obj = json.loads(body)
            key = (obj["metadata"]["namespace"], obj["metadata"]["name"])
            if key not in self.secrets or key in self.unreplaceable or self.replace_budget.get(key, 1) <= 0:
                raise security.Refused("kubectl replace failed")
            if key in self.replace_budget:
                self.replace_budget[key] -= 1
            self.secrets[key] = obj["data"]
            if key in self.lost_responses:
                raise security.Refused("kubectl replace failed")  # committed, but the response was lost
            return ""
        if "configmap" in args:
            name = args[args.index("configmap") + 1]
            if "create" in args:
                if name in self.locks or self.namespace_gone:
                    raise security.Refused("kubectl create configmap failed")
                self.locks.add(name)
            elif "get" in args:
                return name if name in self.locks else ""
            else:
                self.locks.discard(name)
            return ""
        if "exec" in args:
            self.requests.append(body)
            return self.api_status
        if "statefulset" in args:
            return self.image
        namespace, name, output = args[1], args[4], args[-1]
        data = self.secrets.get((namespace, name))
        if output == "jsonpath={.metadata.name}":
            return name if data is not None else ""
        if output == security.KEY_NAMES:
            return "".join(key + "\n" for key, value in data.items() if value)
        return data[re.fullmatch(r"jsonpath=\{\.data\.([\w\\.-]+)\}", output).group(1).replace("\\", "")]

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
        # A reserved user cannot be changed through the REST API, which rotate uses for every account.
        self.assertEqual({False}, {entry["reserved"] for entry in document.values()})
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
        # A new CA beside the clients' old copy would leave Jaeger unable to verify the engine.
        cluster = Cluster()
        bootstrap(cluster)
        del cluster.secrets[CERTIFICATES]
        cluster.calls.clear()
        with self.assertRaisesRegex(security.Refused, "jaeger/opensearch-ca exists but opensearch/opensearch-security-certs "
                                                      "is absent"):
            bootstrap(cluster, make_certificates=lambda: NEW_CERTIFICATES)
        self.assertEqual([], cluster.creates())
        # The certificates are independent of the accounts: with the copy gone too, both are created again, as a pair.
        del cluster.secrets[CA_COPY]
        result = bootstrap(cluster, make_certificates=lambda: NEW_CERTIFICATES)
        self.assertEqual(("created", "created"), (result[CERTIFICATES], result[CA_COPY]))
        self.assertEqual("new-ca-bytes", cluster.value(CA_COPY, "ca-cert.pem"))
        self.assertEqual("new-ca-bytes", cluster.value(CERTIFICATES, "root-ca.pem"))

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
        self.assertEqual(fake_hashes(given), security.hash_passwords("fixture", given, run, image=IMAGE))
        (args, body), = [call for call in calls if "run" in call[0]]
        self.assertEqual("first-fixture-password\nsecond-fixture-password\n", body)
        self.assertIn("--image=" + IMAGE, args)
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
                security.hash_passwords("fixture", ["a", "b"], run, image=IMAGE)

    def test_a_namespace_without_its_service_account_is_waited_for_then_refused(self):
        waits = []

        def run(context, args, body=None):
            self.assertNotIn("run", args)
            return ""

        with self.assertRaisesRegex(security.Refused, "no default ServiceAccount"):
            security.hash_passwords("fixture", ["a"], run, image=IMAGE, sleep=waits.append)
        self.assertEqual(30, len(waits))

    def test_the_hash_image_is_the_running_one_or_the_pinned_charts_application_version(self):
        cluster = Cluster()
        cluster.image = "registry.example/opensearch:3.2.1@sha256:" + "a" * 64
        self.assertEqual(cluster.image, security.hash_image("fixture", cluster, app_version=lambda: self.fail("not needed")))
        cluster.image = ""
        # Without a StatefulSet the tag is the chart's application version, never the chart version.
        self.assertEqual("docker.io/opensearchproject/opensearch:3.2.0",
                         security.hash_image("fixture", cluster, app_version=lambda: "3.2.0"))
        read = [args for _context, args, _body in cluster.calls]
        self.assertEqual(["-n", "opensearch", "get", "statefulset", "opensearch-cluster-single", "--ignore-not-found"], read[0][:6])

    def test_the_application_version_comes_from_the_verified_chart_archive(self):
        import tarfile
        import tempfile

        def pull(chart, version, destination, metadata):
            self.assertEqual(("opensearch", security.chart_archives.pin(security.ROOT, "OPENSEARCH_CHART_VERSION")),
                             (chart, version))
            archive = Path(destination) / "chart.tgz"
            with tempfile.TemporaryDirectory() as temp:
                (Path(temp) / "Chart.yaml").write_text(yaml.safe_dump(metadata))
                with tarfile.open(archive, "w:gz") as bundle:
                    bundle.add(Path(temp) / "Chart.yaml", arcname="opensearch/Chart.yaml")
            return str(archive)

        chart = {"name": "opensearch", "version": "9.9.9", "appVersion": "3.2.0"}
        self.assertEqual("3.2.0", security.chart_app_version(
            "opensearch", "OPENSEARCH_CHART_VERSION", pull=lambda *args: pull(*args, chart)))
        for broken in ({"name": "opensearch", "version": "9.9.9"}, dict(chart, appVersion="latest")):
            with self.subTest(broken), self.assertRaisesRegex(security.Refused, "names no application version"):
                security.chart_app_version("opensearch", "OPENSEARCH_CHART_VERSION", pull=lambda *args: pull(*args, broken))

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
            self.assertRegex(body, r'url = "https://localhost:9200/_plugins/_security/api/(roles|rolesmapping)/[a-z_]+"')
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
        self.assertIn('url = "https://localhost:9200/path"\n', config)
        self.assertNotIn("data =", security.curl_config("user", "pass", "DELETE", "path", None))


class RotateTests(unittest.TestCase):
    def rotated(self, user, cluster=None, **overrides):
        cluster = cluster or Cluster()
        bootstrap(cluster)
        before = {account.user: security.stored_password(cluster, "fixture", account) for account in security.ACCOUNTS}
        cluster.calls.clear()
        options = dict(run=cluster, new_password=iter(["n" * 43, "c" * 43]).__next__, hasher=lambda values: ["$2y$12$" + "h" * 53])
        options.update(overrides)
        return cluster, before, lambda: security.rotate("fixture", user, **options)

    def test_a_rotation_changes_the_cluster_the_secret_and_the_internal_users_together(self):
        for account in security.ACCOUNTS:
            cluster, before, rotate = self.rotated(account.user)
            with self.subTest(account.user):
                self.assertEqual(security.RESTART[account.user], rotate())
                # The running cluster first, as security-admin with the password it had before.
                (request,) = cluster.requests
                self.assertIn(f'url = "https://localhost:9200/_plugins/_security/api/internalusers/{account.user}"', request)
                self.assertIn(f'user = "security-admin:{before["security-admin"]}"', request)
                self.assertIn("$2y$12$" + "h" * 53, request)
                self.assertNotIn("n" * 43, request)
                # Then the account's Secret and the file a later first start would load.
                self.assertEqual("n" * 43, security.stored_password(cluster, "fixture", account))
                users = yaml.safe_load(cluster.value(USERS, "internal_users.yml"))
                self.assertEqual("$2y$12$" + "h" * 53, users[account.user]["hash"])
                for other in security.ACCOUNTS:
                    if other is not account:
                        self.assertEqual(before[other.user], security.stored_password(cluster, "fixture", other))
                        self.assertNotEqual("$2y$12$" + "h" * 53, users[other.user]["hash"])
                replaced = [json.loads(body)["metadata"]["name"] for _c, args, body in cluster.calls if args[:1] == ["replace"]]
                self.assertEqual([account.secret, "opensearch-internal-users"], replaced)
                for _context, args, _body in cluster.calls:
                    self.assertNotIn("n" * 43, " ".join(args))

    def test_a_refused_request_changes_no_secret(self):
        cluster, before, rotate = self.rotated("jaeger", Cluster(api_status="403"))
        secrets_before = dict(cluster.secrets)
        with self.assertRaisesRegex(security.Refused, r"refused the password of jaeger \(403\); nothing was changed"):
            rotate()
        self.assertEqual(secrets_before, cluster.secrets)
        self.assertEqual(set(), cluster.locks)

    def test_a_failed_step_restores_the_cluster_and_the_whole_account_secret(self):
        dashboards = ("opensearch", "opensearch-dashboards-account")
        cases = {
            # The account's Secret cannot be replaced: only the running cluster had changed.
            "jaeger": ("jaeger", "jaeger-opensearch-credentials"),
            # The account's Secret was replaced and the internal users file cannot follow.
            "kibanaserver": USERS, "security-admin": USERS, "demo-operator": USERS,
        }
        for user, failing in cases.items():
            cluster, before, rotate = self.rotated(user)
            cluster.unreplaceable.add(failing)
            secrets_before = dict(cluster.secrets)
            old_hash = yaml.safe_load(cluster.value(USERS, "internal_users.yml"))[user]["hash"]
            with self.subTest(user), self.assertRaisesRegex(
                    security.Refused, "the previous password was restored in the running cluster and in its Secret"):
                rotate()
            # Every Secret is as it was, the Dashboards cookie key included, so each reader still signs in.
            self.assertEqual(secrets_before, cluster.secrets)
            if user == "kibanaserver":
                self.assertEqual(secrets_before[dashboards]["cookie"], cluster.secrets[dashboards]["cookie"])
            put, restore = cluster.requests
            self.assertIn(old_hash, restore)
            # After its own password changed, the administrator's restoring request uses the new one.
            expected = "n" * 43 if user == "security-admin" else before["security-admin"]
            self.assertIn(f'user = "security-admin:{expected}"', restore)
            self.assertEqual(set(), cluster.locks)

    def test_an_incomplete_recovery_is_reported_as_one(self):
        # The account's Secret accepts the new value and then nothing: it cannot be put back.
        account = ("opensearch", "opensearch-operator-curl")
        cluster, before, rotate = self.rotated("demo-operator")
        cluster.unreplaceable.add(USERS)
        cluster.replace_budget[account] = 1
        with self.assertRaisesRegex(security.Refused, "NOT restored in Secret opensearch/opensearch-operator-curl, which still "
                                                      "holds the new one") as raised:
            rotate()
        self.assertNotIn("the running cluster", str(raised.exception))
        self.assertNotIn("n" * 43, str(raised.exception))
        # The running cluster cannot be put back either.
        cluster, before, rotate = self.rotated("demo-operator")
        cluster.unreplaceable.add(USERS)
        original = cluster.__call__

        def failing_restore(context, args, body=None):
            if "exec" in args and cluster.requests:
                cluster.requests.append(body)
                return "500"
            return original(context, args, body)

        with self.assertRaisesRegex(security.Refused, "NOT restored in the running cluster, which still holds the new one"):
            security.rotate("fixture", "demo-operator", run=failing_restore, new_password=iter(["n" * 43, "c" * 43]).__next__,
                            hasher=lambda values: ["$2y$12$" + "h" * 53])
        self.assertEqual(set(), cluster.locks)

    def test_rotations_are_serialized_so_neither_hash_is_lost(self):
        cluster = Cluster()
        bootstrap(cluster)
        second = []

        def hash_while_another_starts(values):
            # While jaeger's rotation hashes, an administrator starts demo-operator's.
            with self.assertRaisesRegex(security.Refused, "ConfigMap opensearch/opensearch-security-rotation exists: "
                                                          "another bootstrap, rotation or reissue is running") as raised:
                security.rotate("fixture", "demo-operator", run=cluster, hasher=lambda v: ["$2y$12$" + "o" * 53])
            second.append(str(raised.exception))
            return ["$2y$12$" + "j" * 53]

        requests_before = len(cluster.requests)
        security.rotate("fixture", "jaeger", run=cluster, hasher=hash_while_another_starts)
        self.assertEqual(1, len(second))
        self.assertIn("Nothing was changed", second[0])
        # The refused one sent nothing and replaced nothing, and did not take the first one's lock away.
        self.assertEqual(requests_before + 1, len(cluster.requests))
        self.assertEqual(set(), cluster.locks)
        # Run after the first, it reads the file the first one wrote: both new hashes are kept.
        security.rotate("fixture", "demo-operator", run=cluster, hasher=lambda v: ["$2y$12$" + "o" * 53])
        users = yaml.safe_load(cluster.value(USERS, "internal_users.yml"))
        self.assertEqual(("$2y$12$" + "j" * 53, "$2y$12$" + "o" * 53), (users["jaeger"]["hash"], users["demo-operator"]["hash"]))

    def test_the_lock_is_taken_before_anything_is_read_and_released_last(self):
        cluster, before, rotate = self.rotated("jaeger")
        rotate()
        steps = ["lock" if "configmap" in args and "create" in args else "unlock" if "configmap" in args
                 else "password read" if "jsonpath={.data." in args[-1] else "write" if args[:1] == ["replace"] or "exec" in args
                 else None for _context, args, _body in cluster.calls]
        steps = [step for step in steps if step]
        self.assertEqual("lock", steps[0])
        self.assertEqual("unlock", steps[-1])
        self.assertEqual(1, steps.count("lock"))
        self.assertIn("write", steps)
        # An interrupted rotation leaves the lock, and the next one says so without changing anything.
        cluster.locks.add(security.LOCK)
        cluster.calls.clear()
        with self.assertRaisesRegex(security.Refused, "or one was interrupted. Nothing was changed. When none is running, delete it"):
            security.rotate("fixture", "jaeger", run=cluster)
        self.assertEqual([], [args for _c, args, _b in cluster.calls if args[:1] == ["replace"] or "exec" in args])
        self.assertEqual({security.LOCK}, cluster.locks)

    def test_an_unknown_account_or_an_incomplete_bootstrap_is_refused(self):
        cluster = Cluster()
        with self.assertRaisesRegex(security.Refused, "Unknown account"):
            security.rotate("fixture", "admin", run=cluster)
        with self.assertRaisesRegex(security.Refused, "is not present; run bootstrap first"):
            security.rotate("fixture", "jaeger", run=cluster)
        self.assertEqual([], cluster.requests)
        self.assertEqual({account.user for account in security.ACCOUNTS}, set(security.RESTART))


class ReissueTests(unittest.TestCase):
    def issued(self):
        cluster = Cluster()
        bootstrap(cluster)
        cluster.calls.clear()
        return cluster

    def reissue(self, cluster):
        return security.reissue("fixture", run=cluster, make_certificates=lambda: NEW_CERTIFICATES)

    def test_a_bootstrap_waits_for_no_reissue_and_copies_no_ca_while_one_holds_the_lock(self):
        # Bootstrap copies the CA into an absent jaeger/opensearch-ca; a reissue between that read and
        # the copy would leave the copy with the replaced CA. The shared lock rules that out.
        cluster = self.issued()
        del cluster.secrets[CA_COPY]
        cluster.locks.add(security.LOCK)
        with self.assertRaisesRegex(security.Refused, "another bootstrap, rotation or reissue is running"):
            bootstrap(cluster)
        self.assertNotIn(CA_COPY, cluster.secrets)
        cluster.locks.clear()
        cluster.calls.clear()
        self.assertEqual("created", bootstrap(cluster)[CA_COPY])
        steps = ["lock" if "configmap" in args and "create" in args else "unlock" if "configmap" in args
                 else "read" if "get" in args else "write" if args[:1] == ["create"] else None
                 for _c, args, _b in cluster.calls]
        steps = [step for step in steps if step]
        self.assertEqual(("lock", "unlock"), (steps[0], steps[-1]))
        self.assertEqual(set(), cluster.locks)

    def test_the_pair_and_the_clients_copy_are_replaced_together_under_the_lock(self):
        cluster = self.issued()
        self.assertEqual({CERTIFICATES: "replaced", CA_COPY: "replaced"}, self.reissue(cluster))
        self.assertEqual({key: value.decode() for key, value in NEW_CERTIFICATES.items()},
                         {key: cluster.value(CERTIFICATES, key) for key in NEW_CERTIFICATES})
        self.assertEqual("new-ca-bytes", cluster.value(CA_COPY, "ca-cert.pem"))
        steps = ["lock" if "configmap" in args and "create" in args else "unlock" if "configmap" in args
                 else "write" if args[:1] in (["replace"], ["create"]) else None for _c, args, _b in cluster.calls]
        steps = [step for step in steps if step]
        self.assertEqual(["lock", "write", "write", "unlock"], steps)
        self.assertEqual(set(), cluster.locks)

    def test_an_absent_copy_is_created(self):
        cluster = self.issued()
        del cluster.secrets[CA_COPY]
        self.assertEqual({CERTIFICATES: "replaced", CA_COPY: "created"}, self.reissue(cluster))
        self.assertEqual("new-ca-bytes", cluster.value(CA_COPY, "ca-cert.pem"))

    def test_a_failed_lock_without_a_lock_is_not_reported_as_a_held_one(self):
        # A missing or terminating namespace, refused access or an expired credential: no ConfigMap to delete.
        cluster = self.issued()
        cluster.namespace_gone = True
        before = dict(cluster.secrets)
        for command in (lambda: self.reissue(cluster), lambda: bootstrap(cluster)):
            with self.assertRaisesRegex(security.Refused, "could not be created, and none exists. Nothing was changed. "
                                                          "Check that namespace opensearch exists and is active"):
                command()
        self.assertEqual(before, cluster.secrets)

    def test_a_second_run_while_one_holds_the_lock_changes_nothing(self):
        cluster = self.issued()
        cluster.locks.add(security.LOCK)
        before = dict(cluster.secrets)
        with self.assertRaisesRegex(security.Refused, "another bootstrap, rotation or reissue is running, or one "
                                                      "was interrupted. Nothing was changed"):
            self.reissue(cluster)
        self.assertEqual(before, cluster.secrets)
        self.assertEqual({security.LOCK}, cluster.locks)

    def test_a_failed_copy_restores_the_previous_certificates(self):
        cluster = self.issued()
        before = dict(cluster.secrets)
        cluster.unreplaceable.add(CA_COPY)
        with self.assertRaisesRegex(security.Refused, "could not be written; the previous certificates were restored"):
            self.reissue(cluster)
        self.assertEqual(before, cluster.secrets)
        self.assertEqual(set(), cluster.locks)

    def test_a_failed_restoration_says_the_pair_does_not_match(self):
        cluster = self.issued()
        cluster.unreplaceable.add(CA_COPY)
        cluster.replace_budget[CERTIFICATES] = 1
        with self.assertRaisesRegex(security.Refused, "NOT restored in opensearch/opensearch-security-certs.*"
                                                      "Run reissue again before anything restarts"):
            self.reissue(cluster)
        self.assertEqual("new-ca-bytes", cluster.value(CERTIFICATES, "root-ca.pem"))
        self.assertEqual("fixture-ca-bytes", cluster.value(CA_COPY, "ca-cert.pem"))

    def test_a_committed_write_whose_response_is_lost_is_read_back_not_assumed(self):
        for lost in (CERTIFICATES, CA_COPY):
            cluster = self.issued()
            cluster.lost_responses.add(lost)
            with self.subTest(lost=lost):
                # Both writes were committed, so the reissue completed and the pair matches.
                self.assertEqual({CERTIFICATES: "replaced", CA_COPY: "replaced"}, self.reissue(cluster))
                self.assertEqual("new-ca-bytes", cluster.value(CERTIFICATES, "root-ca.pem"))
                self.assertEqual("new-ca-bytes", cluster.value(CA_COPY, "ca-cert.pem"))
                self.assertEqual(set(), cluster.locks)

    def test_a_restoration_is_checked_by_reading_it_back(self):
        # The restoring replace reports a failure but was committed: the old pair is back, and said so.
        cluster = self.issued()
        before = dict(cluster.secrets)
        cluster.unreplaceable.add(CA_COPY)
        writes = []
        original = cluster.__call__

        def call(context, args, body=None):
            if args[:1] == ["replace"] and json.loads(body)["metadata"]["name"] == CERTIFICATES[1]:
                writes.append(body)
                if len(writes) == 2:
                    original(context, args, body)
                    raise security.Refused("kubectl replace failed")
            return original(context, args, body)

        with self.assertRaisesRegex(security.Refused, "the previous certificates were restored"):
            security.reissue("fixture", run=call, make_certificates=lambda: NEW_CERTIFICATES)
        self.assertEqual(before, cluster.secrets)

    def test_a_failed_first_write_changes_nothing(self):
        cluster = self.issued()
        before = dict(cluster.secrets)
        cluster.unreplaceable.add(CERTIFICATES)
        with self.assertRaisesRegex(security.Refused, "could not be replaced; nothing was changed"):
            self.reissue(cluster)
        self.assertEqual(before, cluster.secrets)

    def test_missing_certificates_or_an_incomplete_copy_are_refused_before_the_lock(self):
        for label, change in (("no certificates", lambda c: c.secrets.pop(CERTIFICATES)),
                              ("incomplete copy", lambda c: c.secrets.__setitem__(CA_COPY, {"ca-cert.pem": ""}))):
            cluster = self.issued()
            change(cluster)
            with self.subTest(label), self.assertRaises(security.Refused):
                self.reissue(cluster)
            self.assertFalse(any("configmap" in args or args[:1] == ["replace"] for _c, args, _b in cluster.calls))

    def test_status_lists_every_row_when_the_certificates_are_incomplete(self):
        cluster = self.issued()
        cluster.secrets[CERTIFICATES] = {"root-ca.pem": cluster.secrets[CERTIFICATES]["root-ca.pem"]}
        with patch.object(security, "kubectl", cluster), \
                patch.object(security, "certificate_names", side_effect=AssertionError("read")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(1, security.main(["status", "--context", "fixture"]))
        self.assertIn("incomplete: Secret opensearch/opensearch-security-certs", out.getvalue())
        self.assertIn("present: Secret jaeger/opensearch-ca", out.getvalue())

    def test_a_missing_openssl_is_a_refusal_not_a_traceback(self):
        cluster = self.issued()
        with patch.object(security.subprocess, "run", side_effect=FileNotFoundError("openssl")), \
                self.assertRaisesRegex(security.Refused, "openssl, which is not installed"):
            security.certificate_names(cluster, "fixture")

    def test_status_fails_while_the_copy_holds_another_ca(self):
        cluster = self.issued()
        cluster.secrets[CA_COPY] = {"ca-cert.pem": base64.b64encode(b"old-ca-bytes").decode()}
        with patch.object(security, "kubectl", cluster), \
                patch.object(security, "certificate_names", return_value=list(security.NODE_NAMES)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(1, security.main(["status", "--context", "fixture"]))
        self.assertIn("jaeger/opensearch-ca does not hold the CA of opensearch/opensearch-security-certs: run reissue",
                      out.getvalue())
        self.assertNotIn("old-ca-bytes", out.getvalue())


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
        names = patch.object(security, "certificate_names",
                             side_effect=lambda run, context: list(security.NODE_NAMES)
                             if (security.NAMESPACE, security.CERTIFICATES[0]) in cluster.secrets else None)
        with patch.object(security, "kubectl", cluster), names, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(1, security.main(["status", "--context", "fixture"]))
            self.assertIn("absent: Secret opensearch/opensearch-internal-users", out.getvalue())
            self.assertIn("absent: Secret jaeger/opensearch-ca", out.getvalue())
            bootstrap(cluster)
            self.assertEqual(0, security.main(["status", "--context", "fixture"]))
        for _context, args, body in cluster.calls:
            if args[:1] != ["create"] and "jsonpath={.data." not in args[-1]:
                self.assertIsNone(body)

    def test_status_fails_until_the_node_certificate_names_the_service(self):
        cluster = Cluster()
        bootstrap(cluster)
        old = ["DNS:opensearch-cluster-single"]
        with patch.object(security, "kubectl", cluster), \
                patch.object(security, "certificate_names", return_value=old), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(1, security.main(["status", "--context", "fixture"]))
        missing = out.getvalue().split("; missing ", 1)[1]
        self.assertIn("DNS:" + security.SERVICE, missing)
        self.assertIn("run reissue", out.getvalue())

    def test_certificate_names_reads_only_the_public_certificate(self):
        cluster = Cluster()
        bootstrap(cluster)
        parsed = []
        text = ("Certificate:\n    X509v3 extensions:\n        X509v3 Subject Alternative Name: \n"
                "            DNS:a, DNS:b, IP Address:127.0.0.1\n        X509v3 Key Usage: critical\n")
        names = security.certificate_names(cluster, "fixture", parse=lambda pem: parsed.append(pem) or text)
        self.assertEqual(["DNS:a", "DNS:b", "IP Address:127.0.0.1"], names)
        self.assertEqual([FAKE_CERTIFICATES["node.pem"]], parsed)
        self.assertIsNone(security.certificate_names(Cluster(), "fixture", parse=lambda pem: text))

    def test_real_certificates_name_every_client_address(self):
        if security.shutil.which("openssl") is None:
            self.skipTest("openssl is not installed")
        certs = security.certificates()
        cluster = Cluster()
        cluster.secrets[(security.NAMESPACE, security.CERTIFICATES[0])] = {
            key: base64.b64encode(value).decode() for key, value in certs.items()}
        self.assertEqual(list(security.NODE_NAMES), security.certificate_names(cluster, "fixture"))
        # The node certificate verifies against the CA for the Service name the clients use.
        with tempfile.TemporaryDirectory() as temp:
            for key, value in certs.items():
                (Path(temp) / key).write_bytes(value)
            done = subprocess.run(["openssl", "verify", "-CAfile", "root-ca.pem", "node.pem"], cwd=temp,
                                  capture_output=True, text=True)
            self.assertEqual(0, done.returncode, done.stderr)

    def test_requirements_names_what_is_missing_and_touches_no_cluster(self):
        self.assertEqual(["openssl", "helm"], security.requirements(which=lambda tool: None))
        self.assertEqual([], security.requirements(which=lambda tool: "/usr/bin/" + tool))
        with patch.object(security, "requirements", return_value=["openssl"]), patch.object(security.subprocess, "run") as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(1, security.main(["requirements"]))
        self.assertIn("Missing: openssl", err.getvalue())
        run.assert_not_called()

    def test_rotate_needs_a_user_and_the_other_commands_take_none(self):
        for argv in (["rotate", "--context", "fixture"], ["status", "--context", "fixture", "--user", "jaeger"]):
            with self.subTest(argv), patch.object(security.subprocess, "run") as run, \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                security.main(argv)
            run.assert_not_called()

    def test_a_missing_or_empty_context_stops_before_any_kubectl_call(self):
        for argv in (["bootstrap"], ["bootstrap", "--context", ""], ["status", "--context", "  "], ["apply", "--context", ""],
                     ["rotate", "--user", "jaeger"]):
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
        values = yaml.safe_load((ROOT / "examples/otel-demo/jaeger-values.yaml").read_text())
        storage = values["storage"]["elasticsearch"]
        namespace, secret, (key,) = security.CA_SECRET
        ca_path = "/es-tls/" + key
        # The index cleaner signs in over HTTPS and verifies the certificate against the bootstrapped CA.
        self.assertEqual({"scheme": "https", "anonymous": False, "user": jaeger.user, "usePassword": True,
                          "existingSecret": jaeger.secret, "existingSecretKey": "password",
                          "tls": {"enabled": True, "secretName": secret, "mountPath": ca_path, "subPath": key,
                                  "ca": ca_path}}, storage)
        self.assertEqual(("jaeger", "jaeger"), (namespace, jaeger.namespace))
        # Jaeger itself mounts the same CA where its configuration reads it.
        self.assertEqual([{"name": secret, "secretName": secret, "mountPath": ca_path, "subPath": key, "readOnly": True}],
                         values["allInOne"]["extraSecretMounts"])
        text = (ROOT / "examples/otel-demo/jaeger-config.yaml").read_text()
        backends = yaml.safe_load(text)["extensions"]["jaeger_storage"]["backends"]
        for name in ("some_storage", "another_storage"):
            self.assertEqual({"basic": {"username": "jaeger", "password": "${env:ES_PASSWORD}"}},
                             backends[name]["opensearch"]["auth"], name)
            self.assertEqual({"ca_file": ca_path}, backends[name]["opensearch"]["tls"], name)
            self.assertEqual([f"https://{security.SERVICE}:9200"], backends[name]["opensearch"]["server_urls"], name)
        self.assertIn("DNS:" + security.SERVICE, security.NODE_NAMES)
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
            for layer in ("transport", "http"):
                self.assertEqual("certs/" + key, settings[f"plugins.security.ssl.{layer}.{setting}"])
            self.assertIn(key, security.CERTIFICATES[1])
        # The REST port serves TLS, and the scripts in the Pod verify it with the mounted CA (#219).
        self.assertIs(True, settings["plugins.security.ssl.http.enabled"])
        self.assertEqual(mounts["opensearch-security-certs"] + "/root-ca.pem", security.CA_IN_POD)
        self.assertEqual(security.CA_IN_POD, opensearch_reset.CA)
        self.assertTrue(security.API.startswith("https://localhost:") and opensearch_reset.API == security.API)
        # The administrator's credentials are in no Pod.
        rendered = json.dumps([OPENSEARCH, DASHBOARDS])
        self.assertNotIn("opensearch-security-admin", rendered)

    def test_the_dashboards_values_use_the_bootstrapped_secrets(self):
        self.assertEqual({"secret": "opensearch-dashboards-account"}, DASHBOARDS["opensearchAccount"])
        self.assertEqual(["opensearch-workspace-bootstrap-curl", "opensearch-security-certs"],
                         [v["secret"]["secretName"] for v in DASHBOARDS["extraVolumes"]])
        self.assertIn("curl -fs -K /etc/workspace-bootstrap/curlrc", DASHBOARDS["extraContainers"])
        # Only the CA of the certificates Secret reaches the Dashboards Pod, never the node key.
        ca_volume = DASHBOARDS["extraVolumes"][1]
        self.assertEqual([{"key": "root-ca.pem", "path": "root-ca.pem"}], ca_volume["secret"]["items"])
        mount, = [m for m in DASHBOARDS["extraVolumeMounts"] if m["name"] == ca_volume["name"]]
        settings = yaml.safe_load(DASHBOARDS["config"]["opensearch_dashboards.yml"])
        self.assertEqual([mount["mountPath"] + "/root-ca.pem"], settings["opensearch.ssl.certificateAuthorities"])
        self.assertEqual("full", settings["opensearch.ssl.verificationMode"])
        host = f"https://{security.STATEFULSET}:9200"
        self.assertEqual([host], settings["opensearch.hosts"])
        self.assertEqual(host, DASHBOARDS["opensearchHosts"])
        self.assertIn("DNS:" + security.STATEFULSET, security.NODE_NAMES)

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
        daily = "/" + opensearch_reset.TRACE_INDEX.pattern.replace("(?:", "(") + "/"
        self.assertEqual({("*",): ["indices_monitor"], (daily,): ["indices:admin/delete"]}, operator)
        # Template permissions are cluster-wide, so Jaeger's role has none that deletes.
        templates = [p for p in roles["jaeger_storage"]["cluster_permissions"] if "template" in p]
        self.assertEqual(["indices:admin/template/get", "indices:admin/template/put",
                          "indices:admin/index_template/get", "indices:admin/index_template/put"], templates)
        self.assertEqual([], [p for p in roles["jaeger_storage"]["cluster_permissions"] if "*" in p or "delete" in p])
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
