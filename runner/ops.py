"""Single-container jobs. Only the gateway's persisted job authorizes cleanup."""
import csv
import io
import json
import os
import re
import selectors
import subprocess
import threading
import time
from datetime import datetime
from runner import boundary, compose, diagnostics, execution, policy
from shared.registry import repository
from shared.wire import Denied

LIMIT = 64 * 1024
IMAGE = re.compile(r'(?:[a-z0-9][a-z0-9._/-]*)(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[a-f0-9]{64})?')
PINNED = re.compile(r'(?:docker.io|ghcr.io)/[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}')


def path(value):
    if (not isinstance(value, str) or not value.startswith('/') or os.path.normpath(value) != value
            or value.startswith('//') or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise Denied('invalid_argument', 'absolute normalized path required')
    return value


def mount_arg(mount):
    out = io.StringIO()
    csv.writer(out, lineterminator='').writerow(['type=bind', 'source=' + mount['source'],
                                               'target=' + mount['target'],
                                               *(['readonly', 'bind-recursive=disabled'] if mount['mode'] == 'ro' else [])])
    return out.getvalue()


def logs(cid):
    """Drain both streams with bounded memory, including when the daemon stalls."""
    data, total = bytearray(), 0
    with subprocess.Popen([compose.DOCKER, 'logs', cid], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env=compose.environment()) as process:
        deadline = time.monotonic() + 120
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                if time.monotonic() >= deadline:
                    process.kill()
                    process.wait()
                    raise Denied('ops_logs_unavailable', 'container retained')
                for key, _ in selector.select(0.2):
                    block = os.read(key.fd, 8192)
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(block)
                    data.extend(block)
                    del data[:-LIMIT]
        try:
            code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise Denied('ops_logs_unavailable', 'container retained') from None
        if code:
            raise Denied('ops_logs_unavailable', 'container retained')
    return {'output': diagnostics.clean_text(data.decode('utf-8', 'replace')), 'truncated': total > LIMIT}


class Ops:
    def __init__(self, runner):
        self.runner = runner
        self.locks, self.lock = {}, threading.Lock()

    def job_lock(self, job):
        if not isinstance(job, str) or not re.fullmatch(r'[a-f0-9]{32}', job):
            raise Denied('invalid_argument', 'job')
        with self.lock:
            return self.locks.setdefault(job, threading.Lock())

    def plan(self, spec):
        if not isinstance(spec, dict) or set(spec) - {'image', 'argv', 'mounts', 'network', 'timeout', 'user', 'workdir'}:
            raise Denied('invalid_argument', 'ops spec')
        spec = {'mounts': [], 'network': 'none', 'timeout': 1800, **spec}
        image, timeout = spec.get('image'), spec['timeout']
        if not isinstance(image, str) or not IMAGE.fullmatch(image) or len(image) > 256:
            raise Denied('invalid_argument', 'image')
        if not repository(image).startswith(('docker.io/', 'ghcr.io/')):
            raise Denied('invalid_argument', 'only public Docker Hub/GHCR images supported')
        if type(timeout) is not int or not 1 <= timeout <= 86400:
            raise Denied('invalid_argument', 'timeout must be 1..86400 seconds')
        execution.validate(spec.get('argv'), 1)
        mounts = spec['mounts']
        if not isinstance(mounts, list) or len(mounts) > 64:
            raise Denied('invalid_argument', 'mounts')
        targets, highlights = set(), []
        for mount in mounts:
            if not isinstance(mount, dict) or set(mount) != {'source', 'target', 'mode'} or mount['mode'] not in ('ro', 'rw'):
                raise Denied('invalid_argument', 'each mount needs source, target and ro/rw mode')
            source, target = path(mount['source']), path(mount['target'])
            reason = policy.forbidden_source(source, self.runner.deploy_root)
            if any(policy.under(source, v) for v in self.runner.views):
                reason = reason or policy.forbidden_source(os.path.realpath(source), self.runner.deploy_root)
            if reason:
                raise Denied('policy', reason)
            if target == '/' or target in targets or any(policy.under(target, p) for p in ('/proc', '/sys', '/dev')):
                raise Denied('invalid_argument', 'mount target')
            targets.add(target)
            highlights.append(f"{source} → {target} ({mount['mode']}{policy.unchecked(source)})")
        if 'user' in spec and (not isinstance(spec['user'], str) or not re.fullmatch(r'[0-9]+:[0-9]+', spec['user'])):
            raise Denied('invalid_argument', 'user must be uid:gid')
        if 'workdir' in spec:
            path(spec['workdir'])
        network, network_id = spec['network'], None
        if network != 'none':
            if not isinstance(network, str) or not compose.SERVICE.fullmatch(network) or network == 'host':
                raise Denied('policy', 'ordinary Docker network required')
            found = boundary.inspect('network', network)
            ctx = boundary.scope({'project': '', 'working_dir': ''}, self.runner.deploy_root, self.runner.views)
            if not found or found.get('Driver') != 'bridge' or boundary.owner(found) in ctx.deployer:
                raise Denied('policy', 'network missing, non-ordinary or owned by deployer')
            network_id = found['Id']
            highlights.append('Network access: ' + network)
        platform = compose.run([compose.DOCKER, 'version', '--format', '{{.Server.Os}}/{{.Server.Arch}}'], timeout=30).decode().strip()
        return {'spec': spec, 'network_id': network_id, 'platform': platform, 'highlights': highlights}

    @staticmethod
    def labels(job, request_id, binding):
        if (not isinstance(request_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', request_id)
                or not isinstance(binding, str) or not re.fullmatch(r'[a-f0-9]{64}', binding)):
            raise Denied('invalid_argument', 'ops identity')
        return {'compose-cd.ops': '1', 'compose-cd.job': job, 'compose-cd.request': request_id,
                'compose-cd.binding': binding}

    def inspect(self, job, request_id, binding, container_id=None):
        labels = self.labels(job, request_id, binding)
        name = 'cd-ops-' + job
        # inspect errors must not be mistaken for a missing container or successful cleanup.
        ids = compose.run([compose.DOCKER, 'ps', '-aq', '--no-trunc', '--filter', 'name=^/' + name + '$']).decode().split()
        if not ids:
            return None
        item = json.loads(compose.run([compose.DOCKER, 'inspect', ids[0]]))[0]
        actual = item.get('Config', {}).get('Labels') or {}
        if (item['Name'] != '/' + name or (container_id and item['Id'] != container_id)
                or any(actual.get(k) != v for k, v in labels.items()) or compose.LABEL + 'project' in actual):
            raise Denied('ops_identity_mismatch', 'container retained')
        return item

    def start(self, detail, job, request_id, binding, authorize=None):
        if authorize is None:
            raise Denied('not_authorized')
        with self.job_lock(job):
            planned = self.plan(detail['spec'])
            if any(planned[k] != detail[k] for k in ('spec', 'network_id', 'platform')):
                raise Denied('stale', 'ops boundary changed')
            pinned = detail['image_pinned']
            if not PINNED.fullmatch(pinned) or repository(pinned) != repository(detail['spec']['image']):
                raise Denied('invalid_argument', 'fixed image required')
            self.runner.cm_logs.preflight({'services': {'ops': {}}})
            image = boundary.inspect('image', pinned)
            if not image:
                self.runner.space(detail['image_size'])
                compose.run([compose.DOCKER, 'pull', pinned], timeout=600)
                image = boundary.inspect('image', pinned)
            if not image or compose.LABEL + 'project' in (image.get('Config', {}).get('Labels') or {}):
                raise Denied('policy', 'image contains a Compose project identity')
            # Pulling can take minutes; repeat the live path/network checks before authorization.
            if self.plan(detail['spec']) != planned:
                raise Denied('stale', 'ops boundary changed')
            labels = self.labels(job, request_id, binding)
            spec = detail['spec']
            args = [compose.DOCKER, 'create', '--name', 'cd-ops-' + job, '--restart=no', '--init', '--no-healthcheck',
                    '--security-opt=no-new-privileges:true', '--network', detail['network_id'] or 'none',
                    '--entrypoint=' + spec['argv'][0]]
            for k, v in labels.items():
                args += ['--label', k + '=' + v]
            for mount in spec['mounts']:
                args += ['--mount', mount_arg(mount)]
            for key in ('user', 'workdir'):
                if key in spec:
                    args += ['--' + key, spec[key]]
            authorize()
            cid = compose.run([*args, pinned, *spec['argv'][1:]]).decode().strip()
            compose.run([compose.DOCKER, 'start', cid])
            return {'container_id': cid, 'image_id': image['Id']}

    def poll(self, job, request_id, binding, container_id=None):
        with self.job_lock(job):
            item = self.inspect(job, request_id, binding, container_id)
            if item is None:
                return {'missing': True}
            state = item['State']
            out = {'container_id': item['Id'], 'image_id': item['Image'], 'state': state['Status']}
            for field, key in (('started_at', 'StartedAt'), ('finished_at', 'FinishedAt')):
                if state.get(key) and not state[key].startswith('0001'):
                    out[field] = datetime.fromisoformat(state[key].replace('Z', '+00:00')).timestamp()
            if state['Status'] in ('exited', 'dead', 'created'):
                out.update(exit_code=state['ExitCode'] if state['Status'] != 'created' else None,
                           oom_killed=state.get('OOMKilled', False), **logs(item['Id']))
            return out

    def stop(self, job, request_id, binding, container_id):
        if not container_id:
            raise Denied('invalid_argument', 'exact container ID required')
        with self.job_lock(job):
            item = self.inspect(job, request_id, binding, container_id)
            if item and item['State']['Running']:
                try:
                    compose.run([compose.DOCKER, 'stop', '-t', '5', item['Id']], timeout=30)
                except Denied:
                    compose.run([compose.DOCKER, 'kill', item['Id']], timeout=30)
            return {'stopped': True}

    def remove(self, job, request_id, binding, container_id):
        if not container_id:
            raise Denied('invalid_argument', 'exact container ID required')
        with self.job_lock(job):
            item = self.inspect(job, request_id, binding, container_id)
            if item:
                if item['State']['Running']:
                    raise Denied('ops_still_running')
                compose.run([compose.DOCKER, 'rm', '-v', item['Id']])
            return {'cleaned_up': True}
