# Copyright (c) 2026 The Jaeger Authors.
# SPDX-License-Identifier: Apache-2.0

"""Keep the run observer limited to runs that could not report themselves."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github/workflows'
SOURCE = (WORKFLOWS / 'demo-run-observer.yml').read_text()
OBSERVER = yaml.safe_load(SOURCE)
DEPLOY = (WORKFLOWS / 'ci-deploy-demo.yml').read_text()
SMOKE = (WORKFLOWS / 'demo-smoke.yml').read_text()
RESET = (WORKFLOWS / 'ci-opensearch-reset.yml').read_text()
EXPAND = (WORKFLOWS / 'ci-opensearch-volume-expand.yml').read_text()
JOB = OBSERVER['jobs']['observe']
LOOKUP, SLACK = JOB['steps']
UNSUCCESSFUL = ['cancelled', 'failure', 'timed_out', 'startup_failure']


def workflow_name(text):
    return re.search(r'(?m)^name: (.+)$', text)[1]


def job(steps=None, conclusion='cancelled', **extra):
    """A job as the jobs API returns it. started_at is set even when nothing ran.

    ``steps`` is a count of successful steps or a list of (name, conclusion) pairs.
    """
    data = {'name': 'job', 'status': 'completed', 'conclusion': conclusion,
            'started_at': '2026-11-21T13:00:00Z', **extra}
    if isinstance(steps, int):
        steps = [(f'step {n}', 'success') for n in range(steps)]
    if steps is not None:
        data['steps'] = [{'name': name, 'status': 'completed', 'conclusion': result, 'number': number}
                         for number, (name, result) in enumerate(steps, 1)]
    return data


PULL = 'Pull ghcr.io/rtcamp/action-slack-notify@sha256:' + '1' * 64
# The steps of smoke run 46938756536 on December 2, 2026, whose Slack image pull
# failed. The notification step is marked successful although its container never ran.
IMAGE_PULL_FAILED = [('Set up job', 'success'), (PULL, 'failure'),
                     ('Run actions/checkout@' + '2' * 40, 'skipped'), ('Check the OCI demo', 'skipped'),
                     ('Check the OpenTelemetry demo', 'failure'), ('Decide whether to notify', 'success'),
                     ('Send Slack notification on failure', 'success'),
                     ('Send Slack notification on recovery', 'skipped'), ('Complete job', 'success')]


class RunObserverTests(unittest.TestCase):
    def run_lookup(self, response=None, gh_status=0, timeout='shift\nexec "$@"'):
        """Run the lookup step with stub gh and timeout and return (result, notify output, their arguments)."""
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            (temp / 'response.json').write_text(response if response is not None else '')
            stub = temp / 'bin' / 'gh'
            stub.parent.mkdir()
            stub.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$GH_CALLS"\n'
                            f'cat "{temp / "response.json"}"\nexit {gh_status}\n')
            stub.chmod(0o755)
            limit = temp / 'bin' / 'timeout'
            limit.write_text('#!/usr/bin/env bash\nprintf "timeout %s\\n" "$1" >> "$GH_CALLS"\n' + timeout + '\n')
            limit.chmod(0o755)
            output = temp / 'output'
            output.write_text('')
            env = {'PATH': f'{stub.parent}:{os.environ["PATH"]}', 'GH_CALLS': str(temp / 'calls'),
                   'GITHUB_OUTPUT': str(output), 'RUNNER_TEMP': str(temp),
                   'GITHUB_REPOSITORY': 'jaegertracing/jaeger-demo', 'RUN_ID': '123', 'RUN_ATTEMPT': '2',
                   'GUARD_JOB': LOOKUP['env']['GUARD_JOB'], 'IMAGE_STEPS': LOOKUP['env']['IMAGE_STEPS']}
            result = subprocess.run(['bash', '-eo', 'pipefail', '-c', LOOKUP['run']], env=env,
                                    capture_output=True, text=True, check=False)
            calls = (temp / 'calls').read_text().splitlines()
            return result, output.read_text(), calls

    def test_observes_the_deploy_smoke_and_maintenance_workflows_by_their_current_names(self):
        # PyYAML reads the key "on" as the boolean True.
        trigger = OBSERVER[True]
        self.assertEqual(['workflow_run'], list(trigger))
        self.assertEqual([workflow_name(text) for text in (DEPLOY, SMOKE, RESET, EXPAND)],
                         trigger['workflow_run']['workflows'])
        self.assertEqual(['completed'], trigger['workflow_run']['types'])
        self.assertNotIn(workflow_name(SOURCE), trigger['workflow_run']['workflows'])

    def test_runs_only_for_unsuccessful_conclusions_in_this_repository(self):
        condition = JOB['if']
        self.assertEqual(1, condition.count("github.repository == 'jaegertracing/jaeger-demo'"))
        listed = re.search(r"contains\(fromJSON\('(\[[^']+\])'\), github\.event\.workflow_run\.conclusion\)", condition)
        self.assertEqual(UNSUCCESSFUL, json.loads(listed[1]))
        expression = condition.replace(listed[0], 'conclusion in listed').replace('github.repository', 'repository')
        expression = expression.replace('&&', 'and')
        self.assertNotRegex(expression, r'\|\||github\.|\$')
        cases = {conclusion: True for conclusion in UNSUCCESSFUL}
        cases.update({conclusion: False for conclusion in ('success', 'skipped', 'neutral', 'action_required', 'stale', '')})
        for repository in ('jaegertracing/jaeger-demo', 'someone/jaeger-demo'):
            for conclusion, expected in cases.items():
                with self.subTest(repository=repository, conclusion=conclusion):
                    names = {'conclusion': conclusion, 'listed': json.loads(listed[1]), 'repository': repository}
                    self.assertEqual(expected and repository == 'jaegertracing/jaeger-demo',
                                     eval(expression, {'__builtins__': {}}, names))

    def test_checks_out_no_code_and_uses_no_action(self):
        self.assertNotIn('checkout', SOURCE)
        self.assertEqual(2, len(JOB['steps']))
        # An action image the observer had to pull could fail the way the one it reports did.
        self.assertEqual([], re.findall(r'(?m)^\s*(?:- )?uses:', SOURCE))
        self.assertNotIn('container', JOB)
        self.assertNotIn('services', JOB)
        self.assertNotRegex(LOOKUP['run'], r'\bgit\b|\bcurl\b|\bpython')

    def test_token_can_only_read_actions_and_the_webhook_is_the_only_secret(self):
        self.assertEqual({}, OBSERVER['permissions'])
        self.assertEqual({'actions': 'read'}, JOB['permissions'])
        self.assertNotRegex(SOURCE, r'(?m)^\s*[a-z-]+: write\b')
        self.assertEqual({'SLACK_WEBHOOK_URL'}, set(re.findall(r'secrets\.(\w+)', SOURCE)))
        self.assertNotIn('environment', JOB)
        self.assertEqual('${{ github.token }}', LOOKUP['env']['GH_TOKEN'])

    def test_job_is_bounded_and_the_script_takes_event_data_from_the_environment(self):
        self.assertIsInstance(JOB['timeout-minutes'], int)
        self.assertLessEqual(JOB['timeout-minutes'], 10)
        self.assertNotIn('${{', LOOKUP['run'])
        self.assertEqual('${{ github.event.workflow_run.id }}', LOOKUP['env']['RUN_ID'])
        self.assertEqual('${{ github.event.workflow_run.run_attempt }}', LOOKUP['env']['RUN_ATTEMPT'])

    def test_a_run_without_a_started_job_is_reported(self):
        cases = {
            'no jobs at all': {'total_count': 0, 'jobs': []},
            'cancelled while pending': {'jobs': [job(steps=0)]},
            'steps key absent': {'jobs': [job()]},
            'every job skipped': {'jobs': [job(steps=0, conclusion='skipped'), job(steps=0, conclusion='skipped')]},
        }
        for name, response in cases.items():
            with self.subTest(case=name):
                result, output, calls = self.run_lookup(json.dumps(response))
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual('notify=true\n', output)
                self.assertEqual(['timeout 60', 'api repos/jaegertracing/jaeger-demo/actions/runs/123/attempts/2/jobs?per_page=100'], calls)

    def test_a_maintenance_writer_that_never_started_is_reported_although_its_guard_ran(self):
        guard = 'Require protected main branch'
        cases = {
            'approval rejected': {'jobs': [job(steps=3, conclusion='success', name=guard),
                                           job(steps=0, conclusion='failure', name='writer')]},
            'cancelled while waiting for approval': {'jobs': [job(steps=3, conclusion='success', name=guard),
                                                             job(steps=0, name='writer')]},
            'writer skipped after a failed guard': {'jobs': [job(steps=3, conclusion='failure', name=guard),
                                                            job(steps=0, conclusion='skipped', name='writer')]},
        }
        for name, response in cases.items():
            with self.subTest(case=name):
                result, output, _ = self.run_lookup(json.dumps(response))
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual('notify=true\n', output)
        # A writer that started reports itself, guard or not.
        started = {'jobs': [job(steps=3, conclusion='success', name=guard), job(steps=9, conclusion='failure')]}
        result, output, _ = self.run_lookup(json.dumps(started))
        self.assertEqual('notify=false\n', output)

    def test_the_excluded_guard_is_the_maintenance_workflows_guard_job(self):
        self.assertEqual('Require protected main branch', LOOKUP['env']['GUARD_JOB'])
        for text in (RESET, EXPAND):
            jobs = yaml.safe_load(text)['jobs']
            self.assertEqual(LOOKUP['env']['GUARD_JOB'], jobs['require-main']['name'])
            # The guard has no notification of its own, which is why it is not counted.
            self.assertNotIn('slack', str(jobs['require-main']).lower())
        for text in (DEPLOY, SMOKE):
            self.assertNotIn(LOOKUP['env']['GUARD_JOB'],
                             [job_def.get('name') for job_def in yaml.safe_load(text)['jobs'].values()])

    def test_a_run_whose_job_started_reports_itself_and_is_not_reported_again(self):
        cases = {
            'one job ran': {'jobs': [job(steps=14, conclusion='failure')]},
            'one ran and one was skipped': {'jobs': [job(steps=0, conclusion='skipped'), job(steps=3)]},
            'cancelled during setup': {'jobs': [job(steps=1)]},
        }
        for name, response in cases.items():
            with self.subTest(case=name):
                result, output, _ = self.run_lookup(json.dumps(response))
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual('notify=false\n', output)

    def test_a_job_whose_image_preparation_failed_is_reported(self):
        cases = {
            'the December 2 smoke run': {'jobs': [job(IMAGE_PULL_FAILED, conclusion='failure')]},
            'pull timed out': {'jobs': [job([('Set up job', 'success'), (PULL, 'cancelled'),
                                             ('Complete job', 'success')])]},
            'action image build failed': {'jobs': [job([
                ('Set up job', 'success'),
                # The runner names the step after the action; "Build container for action use" is
                # only a log group inside it.
                ('Build owner/docker-action@v1', 'failure'),
                ('Run o/a@v1', 'success')], conclusion='failure')]},
            'job containers failed to start': {'jobs': [job([('Set up job', 'success'),
                                                             ('Initialize containers', 'failure'),
                                                             ('Complete job', 'success')], conclusion='failure')]},
            'writer pull failed after its guard ran': {'jobs': [
                job(steps=3, conclusion='success', name='Require protected main branch'),
                job(IMAGE_PULL_FAILED, conclusion='failure', name='writer')]},
        }
        for name, response in cases.items():
            with self.subTest(case=name):
                result, output, _ = self.run_lookup(json.dumps(response))
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual('notify=true\n', output)
                self.assertIn('that reached a runner with their images: 0', result.stdout)

    def test_a_job_whose_image_was_ready_is_not_reported_twice(self):
        ready = [(name, 'success' if name == PULL else result) for name, result in IMAGE_PULL_FAILED]
        cases = {
            'pull succeeded and a check failed': {'jobs': [job(ready, conclusion='failure')]},
            'pull and container setup succeeded': {'jobs': [job([('Set up job', 'success'),
                                                                 ('Initialize containers', 'success'), (PULL, 'success'),
                                                                 ('Check', 'failure')], conclusion='failure')]},
            # A step's own name is not image preparation, even when it mentions a pull.
            'a failed step named after a pull': {'jobs': [job([('Set up job', 'success'),
                                                               ('Check the Pull request', 'failure'),
                                                               ('Build the chart', 'failure')], conclusion='failure')]},
            'another job started with its images': {'jobs': [job(IMAGE_PULL_FAILED, conclusion='failure'),
                                                             job(steps=4, conclusion='failure', name='other')]},
        }
        for name, response in cases.items():
            with self.subTest(case=name):
                result, output, _ = self.run_lookup(json.dumps(response))
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual('notify=false\n', output)

    def test_image_preparation_steps_are_named_as_github_names_them(self):
        pattern = re.compile(LOOKUP['env']['IMAGE_STEPS'])
        for name in (PULL, 'Pull ubuntu:24.04', 'Initialize containers', 'Build owner/docker-action@v1',
                     'Build owner/docker-action'):
            with self.subTest(name=name):
                self.assertTrue(pattern.search(name))
        for name in ('Set up job', 'Complete job', 'Check the Pull request', 'Build the chart',
                     'Pull request labeler', 'Build docs/site for review', 'Run Pull request labeler',
                     'Initialize containers again', 'Post Run actions/checkout@v6'):
            with self.subTest(name=name):
                self.assertFalse(pattern.search(name))

    def test_an_unreadable_job_list_is_reported_with_a_warning(self):
        cases = {
            'request failed': ('', 1),
            'empty reply': ('', 0),
            'not JSON': ('<html>', 0),
            'no jobs key': ('{"message": "Not Found"}', 0),
            'failed after a valid reply': (json.dumps({'jobs': [job(steps=5)]}), 1),
            'jobs is an object': (json.dumps({'jobs': {'unexpected': {'steps': [{}]}}}), 0),
            'steps is a string': (json.dumps({'jobs': [{'steps': 'not an array'}]}), 0),
            'steps is a number': (json.dumps({'jobs': [job(steps=3), {'steps': 7}]}), 0),
            'a job is not an object': (json.dumps({'jobs': [job(steps=3), 'job']}), 0),
            'a step is not an object': (json.dumps({'jobs': [{'name': 'job', 'steps': ['Pull x']}]}), 0),
            'a step has no name': (json.dumps({'jobs': [{'name': 'job', 'steps': [{'conclusion': 'success'}]}]}), 0),
            'jobs is null': (json.dumps({'jobs': None}), 0),
        }
        for name, (response, status) in cases.items():
            with self.subTest(case=name):
                result, output, _ = self.run_lookup(response, status)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual('notify=true\n', output)
                self.assertIn('::warning::Could not read the jobs of run 123', result.stdout)

    def test_a_stalled_lookup_is_cut_off_in_time_to_report_the_run(self):
        # timeout(1) exits 124 without output when it has to stop the command.
        result, output, calls = self.run_lookup(json.dumps({'jobs': [job(steps=5)]}), timeout='exit 124')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('notify=true\n', output)
        self.assertEqual(['timeout 60'], calls)
        self.assertIn('::warning::Could not read the jobs of run 123', result.stdout)
        limits = [int(seconds) for seconds in re.findall(r'\btimeout (\d+) ', LOOKUP['run'])]
        self.assertEqual([60], limits)
        self.assertEqual(1, LOOKUP['run'].count('gh api'))
        # The lookup may use at most a third of the job limit, which leaves the rest for the post.
        self.assertLessEqual(sum(limits) * 3, JOB['timeout-minutes'] * 60)

    def test_slack_step_follows_the_lookup_and_fails_open(self):
        condition = SLACK['if']
        self.assertEqual("${{ !cancelled() && steps.observed.outputs.notify != 'false' }}", condition)
        self.assertEqual('observed', LOOKUP['id'])
        self.assertNotIn('if', LOOKUP)
        env = SLACK['env']
        self.assertEqual('${{ secrets.SLACK_WEBHOOK_URL }}', env['SLACK_WEBHOOK'])
        # The message describes the observed run, not the observer's own.
        self.assertNotRegex(env['SLACK_MESSAGE'], r'github\.(run_id|workflow|event_name|actor|sha)\b')
        for field in ('name', 'id', 'conclusion', 'event', 'actor.login', 'html_url'):
            self.assertIn('${{ github.event.workflow_run.' + field + ' }}', env['SLACK_MESSAGE'])


if __name__ == '__main__':
    unittest.main()
