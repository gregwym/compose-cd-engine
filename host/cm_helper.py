"""Standalone DSM host helper. Python 3.8+, standard library only."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

VERSION = '0.2.0'
FRAME_LIMIT = 65536
OUTPUT_LIMIT = 1024 * 1024
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,62}')
INSTALL_PATH = Path('/usr/local/libexec/compose-cd-cm-helper/cm_helper.py')


class Refused(Exception):
    pass


def canonical_directory(value):
    path = Path(value)
    if not path.is_absolute() or not path.is_dir() or str(path.resolve()) != value:
        raise Refused('invalid_path')
    return path


def under(path, root):
    return path == root or root in path.parents


def trusted_code_path(path, allow_missing=False, acl_tool='/usr/syno/bin/synoacltool'):
    """Only root-owned, non-writable, ACL-free system trees may hold boot code."""
    if not path.is_absolute() or path.resolve() != path:
        raise Refused('unsafe_code_path')
    for entry in (*reversed(path.parents), path):
        try:
            info = entry.lstat()
        except FileNotFoundError:
            if allow_missing:
                return
            raise Refused('unsafe_code_path') from None
        if (info.st_uid != 0 or info.st_mode & 0o022 or
                not (stat.S_ISDIR(info.st_mode) or
                     (entry == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1))):
            raise Refused('unsafe_code_path')
        try:
            check = subprocess.run([acl_tool, '-get', str(entry)], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            raise Refused('code_acl_check_failed') from None
        # DSM reports no ACL with a nonzero exit code. Accept only this exact form;
        # do not attempt to interpret ACL grants or silently skip unknown output.
        if not re.fullmatch(rb"\s*\(synoacltool\.c,\s*\d+\)\s*It's Linux mode\s*", check.stdout):
            raise Refused('unsafe_code_acl')


def install(helper):
    trusted_code_path(INSTALL_PATH, allow_missing=True)
    for relative in ('run', 'run/cm'):
        directory = helper.deploy / relative
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise Refused('unsafe_install_path')
    for directory in reversed(INSTALL_PATH.parent.parents):
        if not directory.exists():
            directory.mkdir(mode=0o700)
    INSTALL_PATH.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=str(INSTALL_PATH.parent), delete=False) as staged:
        staged.write(Path(__file__).read_bytes())
        os.fchown(staged.fileno(), 0, 0)
        os.fchmod(staged.fileno(), 0o700)
    os.replace(staged.name, INSTALL_PATH)
    trusted_code_path(INSTALL_PATH)
    for relative in ('run', 'run/cm'):
        directory = helper.deploy / relative
        directory.mkdir(exist_ok=True)
        os.chown(directory, 0, 0)
        directory.chmod(0o755)
    return {'installed': str(INSTALL_PATH), 'python': sys.executable}


def native(tool, method, deadline, project_id=None):
    if time.monotonic() >= deadline:
        raise Refused('cm_timeout_outcome_unknown')
    argv = [tool, '--exec', 'api=SYNO.Docker.Project', 'version=1', 'method=' + method]
    if project_id is not None:
        argv.append('id=' + json.dumps(project_id))
    try:
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True,
                              env={'PATH': '/usr/syno/bin:/usr/bin:/bin', 'HOME': '/root'}) as proc:
            output = bytearray()
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise Refused('cm_timeout_outcome_unknown')
                        for key, _ in selector.select(min(remaining, 1)):
                            chunk = os.read(key.fd, 8192)
                            if not chunk:
                                selector.unregister(key.fileobj)
                            output.extend(chunk)
                            if len(output) > OUTPUT_LIMIT:
                                raise Refused('cm_output_limit_outcome_unknown')
                proc.wait(timeout=max(0.001, deadline - time.monotonic()))
            except BaseException:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                raise
            if proc.returncode:
                raise Refused('cm_command_failed')
    except subprocess.TimeoutExpired:
        raise Refused('cm_timeout_outcome_unknown') from None
    except OSError:
        raise Refused('cm_tool_unavailable') from None
    # Tool banners precede JSON on DSM. Raw tool output never reaches callers.
    start = output.find(b'{')
    try:
        reply = json.loads(output[start:]) if start >= 0 else None
    except (ValueError, UnicodeError):
        reply = None
    if isinstance(reply, dict) and reply.get('success') is False:
        raise Refused('cm_api_failed')
    if method == 'list':
        if not isinstance(reply, dict) or reply.get('success') is not True:
            raise Refused('cm_inventory_invalid')
        data = reply.get('data')
        if not isinstance(data, (dict, list)):
            raise Refused('cm_inventory_invalid')
        return list(data.values()) if isinstance(data, dict) else data
    # An accepted request is insufficient: require the stream's final exit marker.
    match = re.search(rb'(?:^|[\r\n])Exit Code:\s*(-?\d+)\s*\Z', output)
    if not match:
        raise Refused('cm_completion_unknown')
    if int(match.group(1)) != 0:
        raise Refused('cm_operation_failed')


class Helper:
    def __init__(self, projects_root, deploy_root, tool='/usr/syno/bin/synowebapi',
                 timeout=600, test_project='', test_directory=''):
        self.root = canonical_directory(projects_root)
        self.deploy = canonical_directory(deploy_root)
        if self.root == self.deploy or not under(self.deploy, self.root):
            raise Refused('invalid_deploy_root')
        if type(timeout) is not int or not 1 <= timeout <= 1800:
            raise Refused('invalid_timeout')
        self.tool, self.timeout = tool, timeout
        self.test_project, self.test_directory = test_project, test_directory
        if bool(test_project) != bool(test_directory):
            raise Refused('invalid_test_scope')
        if test_project:
            self.identity(test_project, test_directory)

    @property
    def socket_path(self):
        return self.deploy / 'run/cm/cm.sock'

    def identity(self, project, working_dir):
        if not isinstance(project, str) or not NAME.fullmatch(project):
            raise Refused('invalid_project')
        if not isinstance(working_dir, str):
            raise Refused('invalid_path')
        wd = canonical_directory(working_dir)
        if wd == self.root or not under(wd, self.root) or under(wd, self.deploy):
            raise Refused('project_forbidden')
        return wd

    def lookup(self, project, working_dir, deadline):
        self.identity(project, working_dir)
        items = native(self.tool, 'list', deadline)
        matches = [p for p in items if isinstance(p, dict) and
                   p.get('name') == project and p.get('path') == working_dir]
        if len(matches) != 1:
            raise Refused('cm_project_not_found' if not matches else 'cm_project_ambiguous')
        item = matches[0]
        try:
            project_id = str(uuid.UUID(item['id']))
        except (KeyError, ValueError, AttributeError, TypeError):
            raise Refused('cm_project_id_invalid') from None
        containers = item.get('containerIds', [])
        if not isinstance(containers, list) or len(containers) > 128 or any(
                not isinstance(c, str) or not re.fullmatch(r'[a-f0-9]{12,64}', c) for c in containers):
            raise Refused('cm_inventory_invalid')
        state = item.get('status')
        return {'id': project_id, 'name': project, 'path': working_dir, 'container_ids': containers,
                'state': state if state in ('running', 'stopped', 'building', 'error') else 'unknown'}

    def handle(self, request):
        if not isinstance(request, dict) or set(request) != {'op', 'args'}:
            raise Refused('invalid_request')
        op, args = request['op'], request['args']
        if not isinstance(args, dict):
            raise Refused('invalid_request')
        if op in ('health', 'stop') and args == {}:
            if op == 'health':
                native(self.tool, 'list', time.monotonic() + 30)
            return {'status': 'ready' if op == 'health' else 'stopping', 'version': VERSION}
        if op not in ('lookup', 'rebuild') or set(args) != {'project', 'working_dir'}:
            raise Refused('invalid_operation')
        deadline = time.monotonic() + (self.timeout if op == 'rebuild' else 30)
        self.identity(**args)
        if op == 'rebuild' and (not self.test_project or
                               (args['project'], args['working_dir']) !=
                               (self.test_project, self.test_directory)):
            raise Refused('rebuild_outside_test_scope')
        project = self.lookup(deadline=deadline, **args)
        if op == 'lookup':
            return project
        for method in ('build_stream', 'start_stream'):
            native(self.tool, method, deadline, project['id'])
        return {'status': 'cm_commands_completed', 'project': self.lookup(deadline=deadline, **args)}


def read_frame(connection):
    data = bytearray()
    while not data.endswith(b'\n'):
        chunk = connection.recv(4096)
        if not chunk:
            raise Refused('incomplete_request')
        data.extend(chunk)
        if len(data) > FRAME_LIMIT:
            raise Refused('frame_too_large')
    return json.loads(data)


def serve(helper):
    directory = helper.socket_path.parent
    # The installer creates these directories; never follow substituted socket parents.
    info = directory.stat()
    if (directory.resolve() != directory or info.st_uid != os.geteuid() or
            info.st_mode & 0o022):
        raise Refused('unsafe_socket_directory')
    with (directory / '.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused('helper_already_running') from None
        if os.path.lexists(helper.socket_path):
            if not stat.S_ISSOCK(helper.socket_path.lstat().st_mode):
                raise Refused('unsafe_socket_path')
            helper.socket_path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            try:
                old_mask = os.umask(0o077)
                try:
                    server.bind(str(helper.socket_path))
                finally:
                    os.umask(old_mask)
                os.chmod(helper.socket_path, 0o600)
                server.listen(8)
                while True:
                    connection, _ = server.accept()
                    stopping = False
                    with connection:
                        try:
                            connection.settimeout(5)
                            request = read_frame(connection)
                            result = helper.handle(request)
                            stopping = request['op'] == 'stop'
                            reply = {'ok': True, 'result': result}
                        except Refused as exc:
                            reply = {'ok': False, 'error': str(exc)}
                        except Exception:
                            reply = {'ok': False, 'error': 'invalid_request'}
                        try:
                            connection.sendall(json.dumps(reply).encode() + b'\n')
                        except OSError:
                            pass
                    if stopping:
                        return
            finally:
                helper.socket_path.unlink(missing_ok=True)


def call(path, op, args, timeout=1830):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(str(path))
            connection.sendall(json.dumps({'op': op, 'args': args}).encode() + b'\n')
            reply = read_frame(connection)
            if isinstance(reply, dict) and reply.get('ok') is False:
                error = reply.get('error')
                if isinstance(error, str) and re.fullmatch(r'[a-z_]{1,80}', error):
                    raise Refused(error)
            if not isinstance(reply, dict) or reply.get('ok') is not True:
                raise Refused('cm_helper_failed')
            return reply['result']
    except (OSError, ValueError, KeyError):
        raise Refused('cm_helper_unavailable_outcome_unknown') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', default=os.environ.get('CD_CM_HELPER_SOCKET', '/run/compose-cm/cm.sock'))
    sub = parser.add_subparsers(dest='op', required=True)
    for name in ('serve', 'probe', 'install'):
        command = sub.add_parser(name)
        command.add_argument('--projects-root', required=True)
        command.add_argument('--deploy-root', required=True)
        command.add_argument('--synowebapi', default='/usr/syno/bin/synowebapi')
        command.add_argument('--timeout', type=int, default=600)
        command.add_argument('--test-project', default='')
        command.add_argument('--test-directory', default='')
    for name in ('health', 'stop', 'lookup', 'rebuild'):
        command = sub.add_parser(name)
        if name in ('lookup', 'rebuild'):
            command.add_argument('project')
            command.add_argument('working_dir')
    options = vars(parser.parse_args())
    op, path = options.pop('op'), options.pop('socket')
    try:
        if op in ('serve', 'probe', 'install'):
            if os.geteuid() != 0:
                raise Refused('host_root_required')
            if op == 'serve':
                if Path(__file__) != INSTALL_PATH:
                    raise Refused('host_code_not_installed')
                trusted_code_path(INSTALL_PATH)
            options['tool'] = options.pop('synowebapi')
            helper = Helper(**options)
            result = helper.handle({'op': 'health', 'args': {}})
            if helper.test_project:
                helper.lookup(helper.test_project, helper.test_directory, time.monotonic() + 30)
            if op == 'serve':
                serve(helper)
                return
            if op == 'install':
                result = install(helper)
            else:
                result.update(python=list(sys.version_info[:3]))
        else:
            result = call(path, op, options)
        print(json.dumps(result))
    except Refused as exc:
        print(json.dumps({'error': str(exc)}))
        raise SystemExit(1)


if __name__ == '__main__':
    main()
