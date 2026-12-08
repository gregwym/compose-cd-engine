"""Persisted progress for normal execution and restart recovery of one-shot jobs."""
import json
import socket
import threading
import time
from urllib.error import HTTPError, URLError
from shared import registry, wire
from shared.wire import Denied


def prepare(gateway, spec):
    detail = gateway.runner('ops_plan', spec=spec)
    image = detail['spec']['image']
    repo = registry.repository(image)
    ref = image.split('@', 1)[1] if '@' in image else registry.tag(image)
    try:
        digest, manifest = registry.resolve(repo, ref, detail['platform'])
        config = registry.config_document(repo, manifest)
        if detail['platform'] != config.get('os', '') + '/' + config.get('architecture', ''):
            raise ValueError('image platform mismatch')
    except HTTPError as exc:
        raise Denied('registry_rate_limited' if exc.code == 429 else 'registry_unavailable', str(exc.code)) from None
    except (ValueError, KeyError, URLError, TimeoutError) as exc:
        raise Denied('registry_unavailable', str(exc)) from None
    defaults = config.get('config') or {}
    return {**detail, 'image_requested': image, 'image_pinned': repo + '@' + digest,
            'image_size': registry.size(manifest),
            'image_defaults': {k: defaults.get(k) for k in ('User', 'WorkingDir', 'Volumes')}}


class Controller:
    def __init__(self, gateway):
        self.gateway, self.store = gateway, gateway.store
        self.active, self.lock, self.halt = set(), threading.Lock(), threading.Event()

    def resume(self):
        with self.store.db() as db:
            ids = [r['id'] for r in db.execute("SELECT id FROM jobs WHERE op='ops' AND status IN ('queued','running')")]
        for jid in ids:
            self.wake(jid)

    def wake(self, jid):
        with self.lock:
            if jid in self.active:
                return
            self.active.add(jid)
        thread = threading.Thread(target=self.run, args=(jid,), daemon=True)
        self.gateway.threads.append(thread)
        thread.start()

    def start(self, job, detail):
        args = {'job': job['id'], 'request_id': job['result']['request_id'],
                'binding': job['result']['binding'], 'detail': detail}
        request = {'op': 'ops_start', 'args': args}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(900)
                sock.connect(self.gateway.runner_socket)
                sock.sendall(wire.canonical(request).encode() + b'\n')
                ready = json.loads(wire.read_line(sock))
                if ready.get('phase') != 'authorize_ops':
                    raise Denied(ready.get('error', 'runner_protocol'), ready.get('detail'))
                if ready.get('binding') != wire.digest(request) or not isinstance(ready.get('challenge'), str):
                    raise Denied('runner_protocol')
                self.store.claim_ops(job['id'], detail)
                sock.sendall(wire.canonical({**ready, 'allow': True}).encode() + b'\n')
                reply = json.loads(wire.read_line(sock))
        except (OSError, ValueError) as exc:
            raise Denied('runner_unavailable', type(exc).__name__) from None
        if not reply.get('ok'):
            raise Denied(reply.get('error', 'failed'), reply.get('detail'))
        return reply['result']

    def run(self, jid):
        try:
            while not self.halt.is_set():
                try:
                    if self.advance(jid):
                        return
                except Denied as exc:
                    before_start = self.store.job(jid)['result']['phase'] == 'queued'
                    if exc.code == 'runner_unavailable' or (not before_start and exc.code in (
                            'docker_failed', 'timeout', 'ops_logs_unavailable', 'ops_still_running')):
                        # Retry observation/cleanup of the same identity, never the start attempt.
                        print('ops progress deferred: ' + exc.code, flush=True)
                    else:
                        changes = {'error': exc.code, 'detail': exc.detail, 'phase': 'done'}
                        changes.update({'cleaned_up': True, 'exit_code': None} if before_start else {'cleanup_error': exc.code})
                        self.store.patch_ops(jid, changes, 'failed')
                        return
                # A database failure must leave the container and its logs available for recovery.
                except Exception as exc:
                    print('ops progress deferred: ' + type(exc).__name__, flush=True)
                self.halt.wait(1)
        finally:
            with self.lock:
                self.active.discard(jid)

    def advance(self, jid):
        job = self.store.job(jid)
        if job['status'] not in ('queued', 'running'):
            return True
        result = job['result']
        detail = self.store.request(result['request_id'])['detail']
        if result['phase'] == 'queued':
            if result.get('cancelled'):
                self.store.patch_ops(jid, {'phase': 'done', 'exit_code': None, 'cleaned_up': True}, 'failed')
                return True
            try:
                self.store.patch_ops(jid, self.start(job, detail))
            except Denied as exc:
                # A lost start reply may hide a running container; inspect the same identity.
                if self.store.job(jid)['result']['phase'] == 'queued':
                    raise
                if exc.code != 'runner_unavailable':
                    self.store.patch_ops(jid, {'start_error': exc.code, 'detail': exc.detail})
            return False
        args = {'job': jid, 'request_id': result['request_id'], 'binding': result['binding'],
                'container_id': result.get('container_id')}
        if result['phase'] == 'receipt_saved':
            self.gateway.runner('ops_remove', **args)
            current = self.store.job(jid)['result']
            status = 'success' if current['exit_code'] == 0 and not current.get('cancelled') and not current.get('timed_out') else 'failed'
            self.store.patch_ops(jid, {'phase': 'done', 'cleaned_up': True}, status)
            return True
        found = self.gateway.runner('ops_poll', **args)
        if found.get('missing'):
            self.store.patch_ops(jid, {'phase': 'done', 'error': result.get('start_error', 'ops_interrupted'), 'exit_code': None,
                                       'cleanup_error': 'container_missing_without_receipt'}, 'failed')
            return True
        deadline = found.get('started_at', 0) + detail['spec']['timeout']
        self.store.patch_ops(jid, {k: found[k] for k in ('container_id', 'image_id', 'started_at') if k in found})
        if found['state'] in ('exited', 'dead', 'created'):
            receipt = {**found, 'phase': 'receipt_saved'}
            if 'started_at' in found and found.get('finished_at', 0) > deadline:
                receipt['timed_out'] = True
            self.store.patch_ops(jid, receipt)
            return False
        if result.get('cancelled') or ('started_at' in found and time.time() >= deadline):
            if not result.get('cancelled'):
                self.store.patch_ops(jid, {'timed_out': True})
            self.gateway.runner('ops_stop', **{**args, 'container_id': found['container_id']})
        return False
