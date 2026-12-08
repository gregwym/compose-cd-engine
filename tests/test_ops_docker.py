"""Real HTTP, software Passkey, CLI, processes and Docker, including SIGKILL recovery."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from helpers import Agent, Authenticator, Browser, HOST
from gateway.store import Store
from runner import compose
from shared import wire


@unittest.skipUnless(os.environ.get('CD_DOCKER_TESTS') == '1', 'set CD_DOCKER_TESTS=1 to use Docker')
class OpsDocker(unittest.TestCase):
    def setUp(self):
        compose.DOCKER = shutil.which('docker')
        self.temp = tempfile.TemporaryDirectory(prefix='cdops-', dir=os.environ.get('CD_TEST_ROOT', tempfile.gettempdir()))
        self.root = Path(self.temp.name)
        self.projects = self.root / 'projects'
        self.projects.mkdir()
        self.sockets = tempfile.TemporaryDirectory(prefix='ops-', dir='/tmp')
        self.socket = self.sockets.name + '/runner.sock'
        self.processes, self.handles, self.ids = [], [], []
        self.runner = self.service([sys.executable, '-m', 'runner.server'], {
            'PROJECTS_ROOT': str(self.projects), 'CD_RUNNER_SOCKET': self.socket, 'CD_DOCKER': compose.DOCKER})
        self.until(lambda: Path(self.socket).exists())
        self.start_gateway()
        self.auth = Authenticator()
        self.browser = Browser(self.port, self.auth)
        self.assertEqual(self.browser.passkey('enroll', token=Store(self.root / 'gateway.sqlite').enrollment_code())[0], 200)
        self.agent = Agent(self.port)
        pending = self.agent('pair', label='ops-test')
        self.assertEqual(self.browser.passkey('pair', pending['approval_url'].rsplit('/', 1)[1])[0], 200)
        self.spec = {'image': 'docker.io/library/alpine:3.21', 'argv': ['sh', '-c', 'echo hello']}

    def service(self, command, env=None):
        log = open(self.root / ('process-' + str(len(self.processes)) + '.log'), 'wb')
        self.handles.append(log)
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                   env={**os.environ, **(env or {})})
        self.processes.append(process)
        return process

    def start_gateway(self, stage='', port=0):
        self.gateway = self.service([sys.executable, 'tests/ops_service.py', str(self.root), self.socket, str(port), stage])
        log = self.root / ('process-' + str(len(self.processes) - 1) + '.log')
        self.until(lambda: log.read_text().strip().splitlines() and log.read_text().splitlines()[0].isdigit())
        self.port = int(log.read_text().splitlines()[0])

    def until(self, condition, timeout=90):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return
            if any(p and p.poll() is not None for p in (getattr(self, 'runner', None), getattr(self, 'gateway', None))
                   if p is not getattr(self, 'killed', None)):
                self.fail('service exited: ' + '\n'.join(p.read_text() for p in self.root.glob('process-*.log')))
            time.sleep(0.1)
        self.fail('condition timed out: ' + '\n'.join(p.read_text() for p in self.root.glob('process-*.log')))

    def request(self, **spec):
        return self.agent('request', kind='ops', project='sample', spec={**self.spec, **spec})

    def approve(self, request):
        self.assertEqual(self.browser.passkey('approve', request['id'])[0], 200)
        jid = self.agent('request_status', id=request['id'])['outcome']['job']
        self.ids.append(jid)
        return jid

    def done(self, jid):
        self.until(lambda: self.agent('job', id=jid)['status'] in ('success', 'failed'))
        job = self.agent('job', id=jid)
        self.assertEqual(compose.run([compose.DOCKER, 'ps', '-aq', '--filter', 'name=^/cd-ops-' + jid + '$']).strip(), b'')
        return job

    def restart(self):
        self.killed = self.gateway
        self.gateway.kill()
        self.gateway.wait()
        self.start_gateway(port=self.port)
        self.agent.port = self.port
        self.browser = Browser(self.port, self.auth)
        self.assertEqual(self.browser.passkey('login')[0], 200)

    def tearDown(self):
        for p in self.processes:
            if p.poll() is None:
                p.kill()
                p.wait()
        for jid in self.ids:
            compose.run([compose.DOCKER, 'rm', '-fv', 'cd-ops-' + jid], check=False)
        for h in self.handles:
            h.close()
        self.temp.cleanup()
        self.sockets.cleanup()

    def test_cli_copy_readonly_source_output_survives_and_no_compose_project(self):
        source, output = self.projects / 'source,a', self.projects / 'output'
        source.mkdir()
        output.mkdir()
        (source / 'original').write_text('payload')
        (source / 'original').chmod(0o600)
        spec = {**self.spec, 'user': f'{os.getuid()}:{os.getgid()}',
                'argv': ['sh', '-c', 'set -e; cp /input/original /output/result; '
                         'if (printf changed > /input/original) 2>/dev/null; then exit 98; fi; echo copied'],
                'mounts': [{'source': str(source), 'target': '/input', 'mode': 'ro'},
                           {'source': str(output), 'target': '/output', 'mode': 'rw'}]}
        spec_file = self.root / 'spec.json'
        spec_file.write_text(json.dumps(spec))
        home = self.root / 'client'
        home.mkdir()
        (home / 'config.json').write_text(json.dumps({'endpoint': 'http://' + HOST}))
        (home / 'key.pem').write_bytes(self.agent.key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        env = {**os.environ, 'CDCTL_HOME': str(home), 'http_proxy': 'http://127.0.0.1:' + str(self.port), 'no_proxy': ''}
        call = lambda *args: json.loads(subprocess.check_output([sys.executable, '-m', 'client.cdctl', *args], env=env, timeout=120))
        request = call('request', 'ops', 'sample', '--spec', str(spec_file))
        self.assertEqual(compose.run([compose.DOCKER, 'ps', '-aq', '--filter', 'label=compose-cd.ops=1']).strip(), b'')
        jid = self.approve(request)
        state = call('status', request['id'], '--wait')
        self.assertEqual(state['job']['status'], 'success', state)
        result = self.done(jid)['result']
        self.assertIn('copied', result['output'])
        self.assertTrue(result['cleaned_up'])
        self.assertEqual((output / 'result').read_text(), 'payload')
        self.assertEqual((output / 'result').stat().st_uid, os.getuid())
        self.assertEqual((source / 'original').read_text(), 'payload')
        self.assertEqual(sorted(p.name for p in self.projects.iterdir()), ['output', 'source,a'])
        self.assertEqual(call('cancel', jid)['status'], 'success')

    def test_nonzero_and_large_redacted_tail_are_retained_before_cleanup(self):
        jid = self.approve(self.request(argv=['sh', '-c', "head -c 80000 /dev/zero | tr '\\0' x; echo ' token=PRIVATE final'; exit 23"]))
        job = self.done(jid)
        self.assertEqual(job['status'], 'failed')
        self.assertEqual(job['result']['exit_code'], 23)
        self.assertTrue(job['result']['truncated'])
        self.assertNotIn('PRIVATE', job['result']['output'])
        self.assertTrue(job['result']['output'].endswith('final\n'))
        self.assertTrue(job['result']['cleaned_up'])

    def test_timeout_and_cancel_stop_real_container_and_keep_output(self):
        for action in ('timeout', 'cancel'):
            with self.subTest(action=action):
                jid = self.approve(self.request(argv=['sh', '-c', 'echo begin; sleep 300'], timeout=2 if action == 'timeout' else 300))
                if action == 'cancel':
                    self.until(lambda: self.agent('job', id=jid)['result'].get('container_id'))
                    self.agent('cancel', id=jid)
                    self.agent('cancel', id=jid)
                job = self.done(jid)
                self.assertEqual(job['status'], 'failed')
                self.assertTrue(job['result']['timed_out' if action == 'timeout' else 'cancelled'])
                self.assertIsInstance(job['result']['exit_code'], int)
                self.assertIn('begin', job['result']['output'])

    def test_recovery_before_and_after_receipt_and_after_remove_no_replay(self):
        counter = self.projects / 'output'
        counter.mkdir()
        for stage in ('started_before_reply_saved', 'before_receipt', 'receipt_saved', 'removed'):
            with self.subTest(stage=stage):
                self.gateway.terminate()
                self.gateway.wait()
                self.killed = self.gateway
                self.start_gateway(stage=stage, port=self.port)
                self.browser = Browser(self.port, self.auth)
                self.browser.passkey('login')
                marker = self.root / 'checkpoint'
                marker.unlink(missing_ok=True)
                jid = self.approve(self.request(argv=['sh', '-c', 'echo run >> /out/count; echo receipt; sleep 1'],
                    mounts=[{'source': str(counter), 'target': '/out', 'mode': 'rw'}]))
                self.until(marker.exists)
                if stage in ('receipt_saved', 'removed'):
                    db = Store(self.root / 'gateway.sqlite')
                    self.assertIn('receipt', db.job(jid)['result']['output'])
                self.restart()
                self.assertEqual(self.done(jid)['status'], 'success')
        self.assertEqual((counter / 'count').read_text().splitlines(), ['run'] * 4)

    def test_start_attempt_before_create_is_not_replayed(self):
        self.gateway.terminate()
        self.gateway.wait()
        self.killed = self.gateway
        self.start_gateway(stage='attempted', port=self.port)
        self.browser = Browser(self.port, self.auth)
        self.browser.passkey('login')
        jid = self.approve(self.request())
        self.until((self.root / 'checkpoint').exists)
        self.restart()
        job = self.done(jid)
        self.assertEqual(job['result']['error'], 'ops_interrupted')
        self.assertIsNone(job['result']['exit_code'])

    def test_both_services_restart_running_job_keeps_original_deadline(self):
        output = self.projects / 'output'
        output.mkdir()
        jid = self.approve(self.request(argv=['sh', '-c', 'echo once >> /out/count; echo started; sleep 300'], timeout=3,
            mounts=[{'source': str(output), 'target': '/out', 'mode': 'rw'}]))
        self.until(lambda: self.agent('job', id=jid)['result'].get('container_id'))
        before = self.agent('job', id=jid)['result']['container_id']
        self.gateway.kill()
        self.gateway.wait()
        self.killed = self.gateway
        self.runner.kill()
        self.runner.wait()
        self.runner = self.service([sys.executable, '-m', 'runner.server'], {
            'PROJECTS_ROOT': str(self.projects), 'CD_RUNNER_SOCKET': self.socket, 'CD_DOCKER': compose.DOCKER})
        time.sleep(4)  # Deliberately exceed the persisted runtime while the gateway is stopped.
        self.start_gateway(port=self.port)
        self.agent.port = self.port
        job = self.done(jid)
        self.assertTrue(job['result']['timed_out'])
        self.assertEqual(job['result']['container_id'], before)
        self.assertEqual((output / 'count').read_text(), 'once\n')

    def test_temporary_docker_query_error_after_restart_keeps_cancel_timeout_and_receipt(self):
        output = self.projects / 'output'
        output.mkdir()
        fault, hit = self.root / 'fail-query', self.root / 'query-failed'
        wrapper = self.root / 'docker-fault'
        wrapper.write_text(f'''#!{sys.executable}
import os, sys
from pathlib import Path
fault = Path({str(fault)!r})
if sys.argv[1] == 'ps' and fault.exists():
    fault.unlink()
    Path({str(hit)!r}).write_text('once')
    sys.stderr.write('temporary daemon query failure')
    sys.exit(1)
os.execv({compose.DOCKER!r}, [{compose.DOCKER!r}, *sys.argv[1:]])
''')
        wrapper.chmod(0o700)
        for action in ('cancel', 'timeout'):
            with self.subTest(action=action):
                hit.unlink(missing_ok=True)
                jid = self.approve(self.request(argv=['sh', '-c', 'echo once >> /out/count; echo before-fault; sleep 300'],
                    timeout=3 if action == 'timeout' else 300,
                    mounts=[{'source': str(output), 'target': '/out', 'mode': 'rw'}]))
                self.until(lambda: self.agent('job', id=jid)['result'].get('started_at'))
                before = self.agent('job', id=jid)['result']['container_id']
                self.gateway.kill()
                self.gateway.wait()
                self.killed = self.gateway
                self.runner.kill()
                self.runner.wait()
                fault.touch()
                self.runner = self.service([sys.executable, '-m', 'runner.server'], {
                    'PROJECTS_ROOT': str(self.projects), 'CD_RUNNER_SOCKET': self.socket, 'CD_DOCKER': str(wrapper)})
                self.start_gateway(port=self.port)
                self.browser = Browser(self.port, self.auth)
                self.assertEqual(self.browser.passkey('login')[0], 200)
                self.until(hit.exists)
                if action == 'cancel':
                    time.sleep(1.5)  # Let the failed RPC reach the real recovery loop.
                    self.assertEqual(self.agent('job', id=jid)['status'], 'running')
                    self.agent('cancel', id=jid)
                job = self.done(jid)
                self.assertTrue(job['result']['cancelled' if action == 'cancel' else 'timed_out'])
                self.assertEqual(job['result']['container_id'], before)
                self.assertIsInstance(job['result']['exit_code'], int)
                self.assertIn('before-fault', job['result']['output'])
                self.assertTrue(job['result']['cleaned_up'])
        self.assertEqual((output / 'count').read_text().splitlines(), ['once', 'once'])

    def test_readonly_source_excludes_nested_host_mounts(self):
        # Build a nested tmpfs in this isolated Docker host, never on the client filesystem.
        source = '/tmp/ops-submount-' + self.root.name

        def host(script):
            return compose.run([compose.DOCKER, 'run', '--rm', '--privileged', '--pid=host', 'alpine:3.21',
                                'nsenter', '-t', '1', '-m', '-r', '-w', '--', '/bin/sh', '-c', script])

        host(f'set -e; mkdir -p {source}/nested; echo outer > {source}/outer; '
             f'mount -t tmpfs tmpfs {source}/nested; echo hidden > {source}/nested/secret')
        self.addCleanup(lambda: host(f'umount {source}/nested; rm {source}/outer; '
                                     f'rmdir {source}/nested {source}'))
        jid = self.approve(self.request(argv=['sh', '-c',
            'set -e; cat /input/outer; test ! -e /input/nested/secret; '
            'if (echo changed > /input/outer) 2>/dev/null; then exit 98; fi; echo protected'],
            mounts=[{'source': source, 'target': '/input', 'mode': 'ro'}]))
        job = self.done(jid)
        self.assertEqual(job['status'], 'success', job)
        self.assertIn('protected', job['result']['output'])
        self.assertEqual(host(f'cat {source}/nested/secret').decode().strip(), 'hidden')

    def test_recovery_of_late_exit_zero_is_timeout_with_real_exit_code(self):
        self.gateway.terminate()
        self.gateway.wait()
        self.killed = self.gateway
        self.start_gateway(stage='started_before_reply_saved', port=self.port)
        self.browser = Browser(self.port, self.auth)
        self.browser.passkey('login')
        jid = self.approve(self.request(argv=['sh', '-c', 'sleep 3; echo late'], timeout=1))
        self.until((self.root / 'checkpoint').exists)
        time.sleep(4)
        self.restart()
        job = self.done(jid)
        self.assertEqual(job['status'], 'failed')
        self.assertTrue(job['result']['timed_out'])
        self.assertEqual(job['result']['exit_code'], 0)
        self.assertIn('late', job['result']['output'])

    def test_changed_network_and_mount_boundary_fail_before_start(self):
        network = 'ops-test-' + self.root.name
        compose.run([compose.DOCKER, 'network', 'create', network])
        self.addCleanup(lambda: compose.run([compose.DOCKER, 'network', 'rm', network], check=False))
        request = self.request(network=network)
        old = request['detail']['network_id']
        compose.run([compose.DOCKER, 'network', 'rm', network])
        new = compose.run([compose.DOCKER, 'network', 'create', network]).decode().strip()
        self.assertNotEqual(old, new)
        job = self.done(self.approve(request))
        self.assertEqual(job['result']['error'], 'stale')
        source = self.projects / 'allowed'
        source.mkdir()
        request = self.request(mounts=[{'source': str(source), 'target': '/input', 'mode': 'ro'}])
        source.rmdir()
        source.symlink_to('/sys')
        job = self.done(self.approve(request))
        self.assertEqual(job['result']['error'], 'policy')

    def test_direct_start_and_foreign_container_are_never_executed_or_removed(self):
        request = self.request()
        with self.assertRaises(wire.Denied):
            wire.call(self.socket, 'ops_start', {'detail': request['detail'], 'job': 'a' * 32,
                                               'request_id': request['id'], 'binding': 'b' * 64})
        # Name alone is insufficient authority, even when it matches a real approved job.
        self.gateway.terminate()
        self.gateway.wait()
        self.killed = self.gateway
        self.start_gateway(stage='attempted', port=self.port)
        self.browser = Browser(self.port, self.auth)
        self.browser.passkey('login')
        jid = self.approve(request)
        self.until((self.root / 'checkpoint').exists)
        cid = compose.run([compose.DOCKER, 'create', '--name', 'cd-ops-' + jid, 'alpine:3.21', 'true']).decode().strip()
        self.restart()
        self.until(lambda: self.agent('job', id=jid)['status'] == 'failed')
        self.assertEqual(self.agent('job', id=jid)['result']['error'], 'ops_identity_mismatch')
        self.assertEqual(json.loads(compose.run([compose.DOCKER, 'inspect', cid]))[0]['Id'], cid)
