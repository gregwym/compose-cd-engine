"""One-shot approval boundaries over the existing HTTP and Passkey entry points."""
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from helpers import Agent, Browser, Stack
from gateway.store import Store
from runner.ops import Ops, mount_arg
from shared.wire import Denied
from client.cdctl import Client


class Approval(unittest.TestCase):
    def setUp(self):
        self.stack = Stack()
        self.stack.enroll()
        self.stack.pair()
        self.stack.gateway.ops.halt.set()
        self.stack.runner.results['ops_plan'] = lambda a: {
            'spec': {'mounts': [], 'network': 'none', 'timeout': 1800, **a['spec']},
            'platform': 'linux/amd64', 'network_id': None, 'highlights': []}
        self.resolver = mock.patch('gateway.ops.registry.resolve', return_value=('sha256:' + 'a' * 64, {}))
        self.config = mock.patch('gateway.ops.registry.config_document', return_value={'os': 'linux', 'architecture': 'amd64'})
        self.resolver.start()
        self.config.start()
        self.spec = {'image': 'alpine:3.21', 'argv': ['sh', '-c', 'echo PRIVATE-COMMAND']}

    def tearDown(self):
        self.resolver.stop()
        self.config.stop()
        self.stack.close()

    def request(self):
        return self.stack.agent('request', kind='ops', project='copy', spec=self.spec)

    def test_full_command_only_for_owner_and_submitter_no_manage_bypass_or_grants(self):
        with self.stack.store.db() as db:
            self.stack.store.add_grant(db, self.stack.agent.id, 'copy', {}, None, 'test', scope='manage')
        request = self.request()
        self.assertEqual(request['status'], 'pending')
        self.assertEqual(request['detail']['spec']['argv'], self.spec['argv'])
        anon = Browser(self.stack.port, self.stack.authenticator)
        preview = anon.request('GET', '/api/request/' + request['id'])[1]
        self.assertNotIn('PRIVATE-COMMAND', json.dumps(preview))
        self.assertNotIn('spec', preview['detail'])
        owner = self.stack.browser.request('GET', '/api/request/' + request['id'])[1]
        self.assertEqual(owner['detail']['spec']['argv'], self.spec['argv'])
        before = len(self.stack.store.grants())
        approved = self.stack.approve(request)
        self.assertEqual(len(self.stack.store.grants()), before)
        jid = approved['outcome']['job']
        self.assertEqual(self.stack.store.job(jid)['result']['phase'], 'queued')
        # The approval and job association survive reopening the real SQLite file.
        restored = Store(self.stack.store.path)
        self.assertEqual(restored.request(request['id'])['outcome'], {'job': jid})
        self.assertEqual(restored.job(jid)['status'], 'queued')

    def test_changed_command_or_rw_mount_invalidates_passkey_and_execution(self):
        request = self.request()
        browser = self.stack.browser
        start = browser.request('POST', '/api/begin', {'action': 'approve', 'target': request['id']})[1]
        changed = request['detail']
        changed['spec']['mounts'] = [{'source': '/media', 'target': '/input', 'mode': 'rw'}]
        with self.stack.store.db() as db:
            db.execute('UPDATE requests SET detail=? WHERE id=?', (json.dumps(changed), request['id']))
        reply = browser.request('POST', '/api/finish', {'ceremony_id': start['ceremony_id'],
                                'response': self.stack.authenticator.response(start)})[1]
        self.assertEqual(reply['error'], 'stale_request')
        approved = self.stack.approve(self.stack.agent('request_status', id=request['id']))
        jid = approved['outcome']['job']
        original = approved['detail']
        tampered = json.loads(json.dumps(original))
        tampered['spec']['argv'] = ['sh', '-c', 'other']
        with self.assertRaises(Denied):
            self.stack.store.claim_ops(jid, tampered)
        self.stack.store.claim_ops(jid, original)
        with self.assertRaises(Denied):
            self.stack.store.claim_ops(jid, original)

    def test_cancel_is_scoped_idempotent_and_invalidates_pending_approval(self):
        request = self.request()
        other = Agent(self.stack.port)
        self.stack.pair(other)
        self.assertEqual(other.error('cancel', id=request['id']), 'not_found')
        self.assertEqual(self.stack.agent('cancel', id=request['id'])['status'], 'cancelled')
        self.assertEqual(self.stack.agent('cancel', id=request['id'])['status'], 'cancelled')
        self.assertEqual(self.stack.browser.request('POST', '/api/begin', {'action': 'approve', 'target': request['id']})[1]['error'], 'stale_request')
        second = self.stack.approve(self.request())
        jid = second['outcome']['job']
        self.stack.agent('cancel', id=jid)
        self.stack.agent('cancel', id=second['id'])
        with self.assertRaises(Denied):
            self.stack.store.claim_ops(jid, second['detail'])
        self.assertTrue(self.stack.store.job(jid)['result']['cancelled'])

    def test_owner_cancel_requires_session_and_csrf(self):
        request = self.stack.approve(self.request())
        anon = Browser(self.stack.port, self.stack.authenticator)
        self.assertEqual(anon.request('POST', '/api/cancel', {'id': request['id']})[1]['error'], 'sign_in_required')
        browser = self.stack.browser
        saved, browser.csrf = browser.csrf, 'wrong'
        self.assertEqual(browser.request('POST', '/api/cancel', {'id': request['id']})[1]['error'], 'csrf')
        browser.csrf = saved
        self.assertEqual(browser.request('POST', '/api/cancel', {'id': request['id']})[0], 200)

    def test_exit_zero_after_deadline_is_still_reported_as_timeout(self):
        request = self.stack.approve(self.request())
        jid = request['outcome']['job']
        self.stack.store.claim_ops(jid, request['detail'])
        self.stack.runner.results['ops_poll'] = {'state': 'exited', 'container_id': 'c' * 64,
            'image_id': 'image', 'started_at': 10, 'finished_at': 2010, 'exit_code': 0, 'output': 'finished', 'truncated': False}
        self.stack.gateway.ops.advance(jid)
        self.stack.gateway.ops.advance(jid)
        job = self.stack.store.job(jid)
        self.assertEqual(job['status'], 'failed')
        self.assertTrue(job['result']['timed_out'])
        self.assertEqual(job['result']['exit_code'], 0)
        self.assertTrue(job['result']['cleaned_up'])

    def test_temporary_docker_error_during_recovery_preserves_job_until_receipt(self):
        request = self.stack.approve(self.request())
        jid = request['outcome']['job']
        for thread in self.stack.gateway.threads:
            thread.join(timeout=2)
        self.stack.store.claim_ops(jid, request['detail'])
        replies = [Denied('docker_failed', 'temporary daemon error'),
                   {'state': 'exited', 'container_id': 'c' * 64, 'image_id': 'image',
                    'exit_code': 23, 'output': 'retained', 'truncated': False}]

        def poll(_):
            reply = replies.pop(0)
            if isinstance(reply, Denied):
                raise reply
            self.assertEqual(self.stack.store.job(jid)['status'], 'running')
            self.stack.agent('cancel', id=jid)
            return reply

        self.stack.runner.results['ops_poll'] = poll
        self.stack.gateway.ops.halt.clear()
        self.stack.gateway.ops.wake(jid)
        self.stack.gateway.threads[-1].join(timeout=10)
        job = self.stack.store.job(jid)
        self.assertEqual(job['result'].get('exit_code'), 23)
        self.assertEqual(job['result']['output'], 'retained')
        self.assertTrue(job['result']['cancelled'])
        self.assertTrue(job['result']['cleaned_up'])


class Policy(unittest.TestCase):
    def test_client_keeps_waiting_beyond_old_1800_seconds_for_ops(self):
        client = Client.__new__(Client)
        client.call = mock.Mock(side_effect=[
            {'op': 'ops', 'status': 'running', 'result': {'timeout': 86400}},
            {'op': 'ops', 'status': 'success', 'result': {'exit_code': 0}}])
        with mock.patch('client.cdctl.time.time', side_effect=[0, 0, 2000]), mock.patch('client.cdctl.time.sleep'):
            self.assertEqual(client.wait_job('job')['status'], 'success')

    def test_csv_mounts_preserve_commas_and_quotes(self):
        mount = {'source': '/media/a,"b', 'target': '/input', 'mode': 'ro'}
        self.assertEqual(next(csv.reader(io.StringIO(mount_arg(mount)))),
                         ['type=bind', 'source=/media/a,"b', 'target=/input', 'readonly', 'bind-recursive=disabled'])

    def test_no_direct_start_without_authorization(self):
        with self.assertRaises(Denied) as caught:
            Ops(None).start({}, 'a' * 32, 'rid', 'b' * 64)
        self.assertEqual(caught.exception.code, 'not_authorized')

    def test_forbidden_mounts_and_networks_are_rejected_before_docker(self):
        runner = mock.Mock(deploy_root='/volume2/docker/deployer', views=('/volume2/docker',))
        ops = Ops(runner)
        spec = {'image': 'alpine', 'argv': ['true']}
        for source in ('/etc', '/var/run/docker.sock', '/volume2', '/volume2/docker', '/volume2/docker/deployer/data'):
            with self.subTest(source=source), self.assertRaises(Denied):
                ops.plan({**spec, 'mounts': [{'source': source, 'target': '/data', 'mode': 'ro'}]})
        for network in ('host', 'container:deployer'):
            with self.subTest(network=network), self.assertRaises(Denied):
                ops.plan({**spec, 'network': network})
        with tempfile.TemporaryDirectory() as temp:
            link = Path(temp) / 'escape'
            link.symlink_to('/sys')
            runner.views = (temp,)
            with self.assertRaises(Denied):
                ops.plan({**spec, 'mounts': [{'source': str(link), 'target': '/data', 'mode': 'ro'}]})

    def test_unsupported_settings_and_unapproved_registries_fail_before_docker(self):
        ops = Ops(mock.Mock(deploy_root='', views=()))
        spec = {'image': 'alpine', 'argv': ['true']}
        for fields in ({'env': {'TOKEN': 'value'}}, {'timeout': 0}, {'timeout': 86401},
                       {'image': 'quay.io/example/image'}, {'argv': ['-c']},
                       {'mounts': [{'source': '/media', 'target': '/input'}]}):
            with self.subTest(fields=fields), self.assertRaises(Denied):
                ops.plan({**spec, **fields})
