"""Run only inside the disposable root container launched by test_cm_host."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host.cm_helper import INSTALL_PATH, call


@unittest.skipUnless(os.environ.get('CM_INSTALL_CONTAINER_TEST') == '1' and os.geteuid() == 0,
                     'requires disposable root container')
class RootInstall(unittest.TestCase):
    def setUp(self):
        self.root = Path('/projects')
        self.root.mkdir()
        self.addCleanup(shutil.rmtree, self.root)
        self.deploy, self.test = self.root / 'deployer', self.root / 'test'
        self.deploy.mkdir()
        self.test.mkdir()
        self.source = self.root / 'download/host'
        shutil.copytree('/src/host', self.source)
        self.parent = INSTALL_PATH.parent.parent
        self.parent.mkdir(exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(INSTALL_PATH.parent, ignore_errors=True))
        tools = Path('/usr/syno/bin')
        tools.mkdir(parents=True, exist_ok=True)
        self.acl = tools / 'synoacltool'
        self.acl.write_text("#!/bin/sh\nprintf \"(synoacltool.c, 596)It's Linux mode\\n\"\nexit 1\n")
        self.acl.chmod(0o700)
        tool = tools / 'synowebapi'
        tool.write_text('#!/bin/sh\nprintf \'%s\\n\' \'' + json.dumps({
            'success': True, 'data': [{'id': 'bddfea05-8010-4dd9-a1c8-8d93867040b8',
                                     'name': 'test', 'path': str(self.test)}]}) + "'\n")
        tool.chmod(0o700)
        self.options = ['--deploy-root', str(self.deploy), '--projects-root', str(self.root),
                        '--test-project', 'test', '--test-directory', str(self.test)]

    def install(self):
        return subprocess.run(['sh', str(self.source / 'install.sh'), str(self.deploy),
                               str(self.root), 'test', str(self.test)], capture_output=True, text=True)

    def test_install_then_boot_ignores_download_changes(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)['installed'], str(INSTALL_PATH))
        self.assertEqual(INSTALL_PATH.read_bytes(), (self.source / 'cm_helper.py').read_bytes())
        self.assertEqual(INSTALL_PATH.stat().st_uid, 0)
        self.assertEqual(stat.S_IMODE(INSTALL_PATH.stat().st_mode), 0o700)
        self.assertFalse((self.deploy / 'host').exists())
        (self.source / 'cm_helper.py').write_text("raise RuntimeError('download replaced')")
        proc = subprocess.Popen([sys.executable, '-I', str(INSTALL_PATH), 'serve', *self.options],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: proc.communicate(timeout=5))
        self.addCleanup(lambda: proc.wait(timeout=5))
        self.addCleanup(lambda: proc.terminate() if proc.poll() is None else None)
        path = self.deploy / 'run/cm/cm.sock'
        deadline = time.monotonic() + 5
        while not path.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists(), proc.communicate() if proc.poll() is not None else 'no socket')
        self.assertEqual(call(path, 'health', {})['status'], 'ready')
        self.assertEqual(call(path, 'stop', {})['status'], 'stopping')
        self.assertEqual(proc.wait(timeout=5), 0)
        # Startup rechecks the chain, rather than relying only on install-time checks.
        self.parent.chmod(0o777)
        try:
            result = subprocess.run([sys.executable, '-I', str(INSTALL_PATH), 'serve', *self.options],
                                    capture_output=True, text=True)
            self.assertEqual(json.loads(result.stdout)['error'], 'unsafe_code_path')
        finally:
            self.parent.chmod(0o755)

    def test_writable_or_non_root_parent_refuses_before_install_writes(self):
        for mode, owner in ((0o777, 0), (0o755, 65534)):
            with self.subTest(mode=mode, owner=owner):
                self.parent.chmod(mode)
                os.chown(self.parent, owner, 0)
                try:
                    result = self.install()
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(json.loads(result.stdout)['error'], 'unsafe_code_path')
                    self.assertFalse(INSTALL_PATH.exists())
                    self.assertFalse((self.deploy / 'run').exists())
                finally:
                    os.chown(self.parent, 0, 0)
                    self.parent.chmod(0o755)

    def test_dsm_acl_and_unrecognized_output_refuse_before_install_writes(self):
        for output in ('ACL version: 1', 'unrecognized response'):
            with self.subTest(output=output):
                self.acl.write_text('#!/bin/sh\nprintf "%s" "' + output + '"\n')
                result = self.install()
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)['error'], 'unsafe_code_acl')
                self.assertFalse(INSTALL_PATH.exists())
                self.assertFalse((self.deploy / 'run').exists())


if __name__ == '__main__':
    unittest.main()
