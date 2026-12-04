"""Exercise real local processes and sockets. The tool fixture is not DSM evidence."""
import ast
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from host.cm_helper import Helper, Refused, call, main, native, serve, trusted_code_path

PROJECT_ID = 'bddfea05-8010-4dd9-a1c8-8d93867040b8'
FIXTURE_SECRET = 'test-only-secret-never-return'
TOOL = '''import json, os, pathlib, subprocess, sys, time
root = pathlib.Path(__file__).parent
args = dict(item.split('=', 1) for item in sys.argv[2:])
with (root / 'calls').open('a') as out:
    out.write(json.dumps(args) + '\\n')
mode = (root / 'mode').read_text()
method = args['method']
if mode == 'nonzero':
    print('test-only-secret-never-return', file=sys.stderr)
    sys.exit(3)
if mode == 'timeout':
    time.sleep(10)
if mode == 'oversized':
    print('x' * (1024 * 1024 + 1))
    sys.exit()
if mode == 'orphan':
    p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
    (root / 'child').write_text(str(p.pid))
    sys.exit()
if method == 'list':
    print('[Line 1] Exec WebAPI')
    print((root / 'inventory').read_text())
else:
    assert args['api'] == 'SYNO.Docker.Project'
    assert json.loads(args['id']) == 'bddfea05-8010-4dd9-a1c8-8d93867040b8'
    if mode == 'api_error':
        print(json.dumps({'success': False, 'error': {'message': 'test-only-secret-never-return'}}))
    elif mode == 'accepted_only':
        print(json.dumps({'success': True}))
    elif mode == 'incomplete':
        print('building test-only-secret-never-return')
    else:
        print('building test-only-secret-never-return')
        print('Exit Code: ' + ('7' if mode == 'failed' else '0'))
'''


class HostHelper(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='cmh-', dir='/tmp')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.deploy, self.wd = self.root / 'deployer', self.root / 'smoke'
        self.deploy.mkdir()
        self.wd.mkdir()
        self.tool = self.root / 'synowebapi'
        self.tool.write_text('#!' + sys.executable + '\n' + TOOL)
        self.tool.chmod(0o700)
        (self.root / 'mode').write_text('ok')
        self.item = {'id': PROJECT_ID, 'name': 'smoke', 'path': str(self.wd), 'status': 'running',
                     'containerIds': ['a' * 64], 'compose': FIXTURE_SECRET, 'env': FIXTURE_SECRET}
        self.inventory([self.item])
        self.helper = Helper(str(self.root), str(self.deploy), str(self.tool),
                             test_project='smoke', test_directory=str(self.wd))
        self.args = {'project': 'smoke', 'working_dir': str(self.wd)}

    def inventory(self, items):
        (self.root / 'inventory').write_text(json.dumps({'success': True, 'data': items}))

    def request(self, op, args=None):
        return self.helper.handle({'op': op, 'args': self.args if args is None else args})

    def denied(self, expected, fn, *args, **kwargs):
        with self.assertRaises(Refused) as caught:
            fn(*args, **kwargs)
        self.assertEqual(str(caught.exception), expected)
        self.assertNotIn(FIXTURE_SECRET, str(caught.exception))

    def calls(self):
        path = self.root / 'calls'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_inventory_lookup_uses_existing_name_and_path_and_omits_config(self):
        self.inventory({PROJECT_ID: self.item})
        found = self.request('lookup')
        self.assertEqual(found['id'], PROJECT_ID)
        self.assertEqual(found['container_ids'], ['a' * 64])
        self.assertEqual(found['state'], 'running')
        self.assertNotIn(FIXTURE_SECRET, json.dumps(found))
        self.assertNotIn('compose', found)

    def test_rebuild_waits_for_build_before_start_and_reads_result(self):
        result = self.request('rebuild')
        self.assertEqual(result['status'], 'cm_commands_completed')
        self.assertEqual([c['method'] for c in self.calls()],
                         ['list', 'build_stream', 'start_stream', 'list'])
        self.assertEqual(self.calls()[1]['id'], json.dumps(PROJECT_ID))
        self.assertNotIn(FIXTURE_SECRET, json.dumps(result))

    def test_disabled_or_different_scope_rejects_before_native_call(self):
        self.helper.test_project = ''
        self.denied('rebuild_outside_test_scope', self.request, 'rebuild')
        self.assertEqual(self.calls(), [])
        self.helper.test_project = 'other'
        self.denied('rebuild_outside_test_scope', self.request, 'rebuild')
        self.assertEqual(self.calls(), [])

    def test_deployer_outside_root_and_symlink_paths_rejected(self):
        for directory in (self.root, self.deploy, self.root.parent):
            with self.subTest(directory=directory):
                self.denied('project_forbidden', self.request, 'lookup',
                            {**self.args, 'working_dir': str(directory)})
        alias = self.root / 'alias'
        alias.symlink_to(self.wd)
        self.denied('invalid_path', self.request, 'lookup', {**self.args, 'working_dir': str(alias)})
        self.assertEqual(self.calls(), [])

    def test_unrestricted_methods_commands_and_service_subsets_rejected(self):
        for op, args in (('exec', {'argv': ['sh']}), ('lookup', {**self.args, 'method': 'delete'}),
                         ('rebuild', {**self.args, 'services': ['web']}), ('health', {'argv': []})):
            with self.subTest(op=op, args=args):
                self.denied('invalid_operation', self.request, op, args)
        self.assertEqual(self.calls(), [])

    def test_missing_ambiguous_and_malformed_native_identity(self):
        for items, code in (([], 'cm_project_not_found'), ([self.item, self.item], 'cm_project_ambiguous'),
                            ([{**self.item, 'id': 'wrong'}], 'cm_project_id_invalid'),
                            ([{**self.item, 'path': '/different'}], 'cm_project_not_found')):
            with self.subTest(code=code):
                self.inventory(items)
                self.denied(code, self.request, 'lookup')

    def test_failure_or_missing_completion_never_starts_or_retries(self):
        for mode, code in (('failed', 'cm_operation_failed'), ('api_error', 'cm_api_failed'),
                           ('accepted_only', 'cm_completion_unknown'), ('incomplete', 'cm_completion_unknown')):
            with self.subTest(mode=mode):
                (self.root / 'mode').write_text(mode)
                (self.root / 'calls').unlink(missing_ok=True)
                self.denied(code, self.request, 'rebuild')
                self.assertEqual([c['method'] for c in self.calls()], ['list', 'build_stream'])

    def test_native_failure_and_output_are_bounded_and_sanitized(self):
        for mode, code in (('nonzero', 'cm_command_failed'), ('oversized', 'cm_output_limit_outcome_unknown'),
                           ('timeout', 'cm_timeout_outcome_unknown')):
            with self.subTest(mode=mode):
                (self.root / 'mode').write_text(mode)
                self.denied(code, native, str(self.tool), 'list', time.monotonic() + 0.3)

    def test_expired_operation_deadline_does_not_launch_next_command(self):
        self.denied('cm_timeout_outcome_unknown', native, str(self.tool), 'start_stream',
                    time.monotonic() - 1, PROJECT_ID)
        self.assertEqual(self.calls(), [])

    def test_timeout_kills_descendant_even_after_wrapper_exits(self):
        (self.root / 'mode').write_text('orphan')
        self.denied('cm_timeout_outcome_unknown', native, str(self.tool), 'list', time.monotonic() + 0.3)
        child = int((self.root / 'child').read_text())
        result = subprocess.run(['ps', '-o', 'stat=', '-p', str(child)], capture_output=True, text=True)
        self.assertTrue(not result.stdout.strip() or result.stdout.lstrip().startswith('Z'), result.stdout)

    def test_real_socket_handles_errors_and_stop_without_exposing_logs(self):
        directory = self.helper.socket_path.parent
        directory.mkdir(parents=True)
        worker = threading.Thread(target=serve, args=(self.helper,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        deadline = time.monotonic() + 3
        while not self.helper.socket_path.exists():
            if time.monotonic() >= deadline:
                self.fail('helper did not bind')
            time.sleep(0.01)
        path = self.helper.socket_path
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.addCleanup(lambda: call(path, 'stop', {}, timeout=3) if worker.is_alive() else None)
        self.assertEqual(call(path, 'health', {})['status'], 'ready')
        self.denied('invalid_operation', call, path, 'exec', {'argv': ['sh']})
        self.assertEqual(call(path, 'lookup', self.args)['id'], PROJECT_ID)
        # A malformed frame must not kill the service.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(str(path))
            connection.sendall(b'not JSON\n')
            self.assertNotIn(FIXTURE_SECRET.encode(), connection.recv(65536))
        self.assertEqual(call(path, 'stop', {})['status'], 'stopping')
        worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(path.exists())

    def test_non_root_host_commands_refuse_before_accessing_dsm(self):
        for op in ('serve', 'probe', 'install'):
            with self.subTest(op=op), patch('os.geteuid', return_value=1234), patch('sys.argv', [
                    'cm_helper.py', op, '--projects-root', str(self.root), '--deploy-root', str(self.deploy)]):
                with self.assertRaises(SystemExit) as caught:
                    main()
                self.assertEqual(caught.exception.code, 1)
        self.assertEqual(self.calls(), [])

    def test_code_tree_checks_real_ancestors_and_requires_known_no_acl_output(self):
        acl = self.root / 'synoacltool'
        acl.write_text("#!/bin/sh\nprintf \"(synoacltool.c, 596)It's Linux mode\\n\"\nexit 1\n")
        acl.chmod(0o700)
        trusted_code_path(Path('/usr/local'), acl_tool=str(acl))
        self.denied('unsafe_code_path', trusted_code_path, self.root, acl_tool=str(acl))
        for output in ('ACL version: 1', 'permission denied', ''):
            acl.write_text('#!/bin/sh\nprintf "%s" "' + output + '"\n')
            self.denied('unsafe_code_acl', trusted_code_path, Path('/usr/local'), acl_tool=str(acl))
        self.denied('code_acl_check_failed', trusted_code_path, Path('/usr/local'),
                    acl_tool=str(self.root / 'missing-tool'))

    def test_boot_task_refuses_before_loading_replaced_script(self):
        marker = self.root / 'loaded'
        replaced = self.root / 'cm_helper.py'
        replaced.write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
        task = Path('host/boot-task.sh').read_text().replace('/usr/bin/python3', sys.executable)
        task = task.replace('/usr/local/libexec/compose-cd-cm-helper/cm_helper.py', str(replaced))
        result = subprocess.run(['sh'], input=task, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('host_root_required' if os.geteuid() else 'unsafe_code_path', result.stderr)
        self.assertFalse(marker.exists())

    def test_standalone_source_parses_as_python38_and_version_matches_package(self):
        source = Path('host/cm_helper.py').read_text()
        ast.parse(source, feature_version=(3, 8))
        self.assertIn('version = "' + self.request('health', {})['version'] + '"',
                      Path('pyproject.toml').read_text())

    @unittest.skipUnless(os.environ.get('CD_DOCKER_TESTS') == '1', 'set CD_DOCKER_TESTS=1 for containers')
    def test_root_install_and_boot_code_permissions_in_container(self):
        image = re.search(r'^FROM (python:\S+)', Path('Dockerfile').read_text(), re.M)[1]
        result = subprocess.run(['docker', 'run', '--rm', '--network', 'none',
                                 '-e', 'CM_INSTALL_CONTAINER_TEST=1',
                                 '-v', str(Path('.').resolve()) + ':/src:ro', image,
                                 'python3', '-I', '/src/tests/test_cm_host_install.py'],
                                capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(os.environ.get('CD_DOCKER_TESTS') == '1', 'set CD_DOCKER_TESTS=1 for containers')
    def test_container_client_uses_readonly_socket_without_network_and_denies_other_uid(self):
        directory = self.helper.socket_path.parent
        directory.mkdir(parents=True)
        worker = threading.Thread(target=serve, args=(self.helper,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        deadline = time.monotonic() + 3
        while not self.helper.socket_path.exists():
            if time.monotonic() >= deadline:
                self.fail('helper did not bind')
            time.sleep(0.01)
        self.addCleanup(lambda: call(self.helper.socket_path, 'stop', {}, timeout=3) if worker.is_alive() else None)
        image = re.search(r'^FROM (python:\S+)', Path('Dockerfile').read_text(), re.M)[1]
        argv = ['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                '--user', str(os.geteuid()), '-v', str(Path('host').resolve()) + ':/helper:ro',
                '-v', str(directory) + ':/run/compose-cm:ro', image,
                'python3', '-I', '/helper/cm_helper.py', 'health']
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'ready')
        before = len(self.calls())
        argv[argv.index('--user') + 1] = '65534' if os.geteuid() != 65534 else '65533'
        result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)['error'], 'cm_helper_unavailable_outcome_unknown')
        self.assertEqual(len(self.calls()), before)

    @unittest.skipUnless(os.environ.get('CD_DOCKER_TESTS') == '1', 'set CD_DOCKER_TESTS=1 for Compose')
    def test_optional_compose_connection_keeps_existing_service_permissions(self):
        env = self.root / 'test.env'
        env.write_text('DEPLOY_ROOT=' + str(self.deploy) + '\nPROJECTS_ROOT=' + str(self.root) + '\n')
        result = subprocess.run(['docker', 'compose', '--env-file', str(env), '-f', 'synology/compose.yaml',
                                 '-f', 'synology/compose.cm-host.yaml', 'config', '--format', 'json'],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        services = json.loads(result.stdout)['services']
        self.assertEqual(services['runner']['network_mode'], 'none')
        self.assertEqual(services['runner']['environment']['CD_CM_HELPER_SOCKET'], '/run/compose-cm/cm.sock')
        mount = next(v for v in services['runner']['volumes'] if v['target'] == '/run/compose-cm')
        self.assertEqual(mount['source'], str(self.deploy / 'run/cm'))
        self.assertTrue(mount['read_only'])
        self.assertFalse(mount['bind']['create_host_path'])
        for name in ('prepare', 'tailscale', 'gateway'):
            self.assertFalse(any(v['target'] == '/run/compose-cm' for v in services[name]['volumes']))


if __name__ == '__main__':
    unittest.main()
