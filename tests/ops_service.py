"""Subprocess fixture for killing real control services at persisted boundaries."""
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit
from gateway.core import Gateway
from gateway.passkeys import Passkeys
from gateway.server import OwnerHandler, Server
from gateway.store import Store
from helpers import HOST, ORIGIN


class ProxyHandler(OwnerHandler):
    def do_POST(self):
        # Let the unmodified CLI use this test server as its HTTP proxy.
        if self.path.startswith('http://'):
            self.path = urlsplit(self.path).path
        super().do_POST()


def main():
    root, socket_path, port, stage = sys.argv[1:]
    store = Store(Path(root) / 'gateway.sqlite')
    gateway = Gateway(store, socket_path, ORIGIN, HOST, apply_serve=lambda _: None)

    def checkpoint(name):
        if stage == name:
            Path(root, 'checkpoint').write_text(name)
            while True:
                time.sleep(0.1)

    original_patch, original_claim, original_rpc = store.patch_ops, store.claim_ops, gateway.runner

    def patch(jid, changes, status=None):
        if changes.get('phase') == 'receipt_saved':
            checkpoint('before_receipt')
        result = original_patch(jid, changes, status)
        if changes.get('phase') == 'receipt_saved':
            checkpoint('receipt_saved')
        return result

    def claim(jid, detail):
        original_claim(jid, detail)
        checkpoint('attempted')

    def rpc(op, **args):
        result = original_rpc(op, **args)
        if op == 'ops_remove':
            checkpoint('removed')
        return result

    original_start = gateway.ops.start

    def start(job, detail):
        result = original_start(job, detail)
        checkpoint('started_before_reply_saved')
        return result

    store.patch_ops, store.claim_ops, gateway.runner, gateway.ops.start = patch, claim, rpc, start
    owner = Server(('127.0.0.1', int(port)), ProxyHandler, gateway, Passkeys(store, HOST, ORIGIN))
    gateway.ops.resume()
    print(owner.server_address[1], flush=True)
    owner.serve_forever()


if __name__ == '__main__':
    main()
