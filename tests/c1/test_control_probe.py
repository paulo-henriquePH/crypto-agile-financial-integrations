"""Real TLS and message-signing capability probe; no financial handlers."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing, nullcontext
from copy import deepcopy
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from h11 import ProtocolError

from c1.control import Control, _digest, stamp
from c1.control_probe import Endpoint, dialer, serve_once
from c1.policy import LINKS, PARTICIPANTS
from c1.runtime import ECDSA, connect, http
from c1.security import registry
from deploy.platform.identity import provision_link
from tests.c1.test_control import SCHEMA


class CapabilityProbe(unittest.TestCase):
    def trial(self, link, profile, *, mismatch=False, missing=False, control=False, postgres=None):
        left = LINKS[link][0]
        group = 'X25519MLKEM768'
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            for role in (left, link):
                (base / role).mkdir()
            with patch.dict(os.environ, {'CAFI_WIRE_PROFILE': 'legacy',
                                         'CAFI_REQUEST_PROFILE': profile,
                                         'CAFI_RESPONSE_PROFILE': profile, 'CAFI_TLS_GROUP': group}):
                provision_link(left, link, base)
            configs = {role: json.loads((base / role / 'public.json').read_bytes())
                       for role in (left, link)}
            now = datetime.now(UTC)
            candidate = dict(integrationId=link, version=2, previousVersion=1,
                             activateAt=stamp(now+timedelta(seconds=30)),
                             acceptPreviousUntil=stamp(now+timedelta(seconds=160)),
                             clockSkewSeconds=5, maxMessageAgeSeconds=120,
                             directions={name: {k: v for k, v in item.items()
                                                if k not in ('version', 'environment', 'actions')}
                                         for name, item in configs[left]['directions'].items()})

            def signer_paths(role, keys):
                return {kid: str(base / role / 'message' /
                                 ('message-private.pem' if key.algorithm == ECDSA else 'message-ml65.pem'))
                        for kid, key in keys.items() if key.sender == PARTICIPANTS[role]}

            def attempt(role, sock, *, server, other):
                keys = registry(configs[role]['keys'])
                signers = signer_paths(role, keys)
                if missing and not server:
                    signers.pop(candidate['directions']['request']['signingKeyIds'][-1])
                local = deepcopy(candidate)
                if mismatch and server:
                    local['clockSkewSeconds'] = 4
                endpoint = Endpoint(local, keys, signers, server=server)
                with sock, connect(base / role, role, sock, server=server,
                                   peer_dns=other + '.cafi.test', timeout=2) as session:
                    return endpoint.exchange(session)

            def bilateral(document, keys):
                self.assertEqual(document, candidate)
                self.assertEqual(keys, registry(configs[left]['keys']))
                if not mismatch and not missing:
                    def config(role, port):
                        path = base / role / 'probe.json'
                        path.write_text(json.dumps(dict(directory=str(base / role), host='127.0.0.1',
                                                        port=port, signers=signer_paths(role, keys))))
                        return path

                    if postgres is not None:
                        # Run the same standalone listener entry point used by
                        # operators, with only the server's local config.
                        policy = base / link / 'candidate.json'
                        policy.write_text(json.dumps(document))
                        with subprocess.Popen([sys.executable, '-B', '-m', 'c1.control_probe',
                                               str(config(link, 0)), str(policy),
                                               str(base / link / 'registry-probe.json')],
                                              stdout=subprocess.PIPE, text=True) as server:
                            line = server.stdout.readline().strip()
                            self.assertRegex(line, r'^capability listener ready: [0-9]+$')
                            digest = dialer(config(left, int(line.split()[-1])))(document, keys)
                            self.assertEqual(server.wait(timeout=5), 0)
                            return digest

                    ready = Future()
                    with ThreadPoolExecutor(1) as pool:
                        server = pool.submit(serve_once, config(link, 0), deepcopy(document),
                                             registry(configs[link]['keys']), ready=ready.set_result)
                        port = ready.result(timeout=5)[1]
                        digest = dialer(config(left, port))(document, keys)
                        self.assertEqual(server.result(timeout=5), digest)
                        return digest
                one, two = socket.socketpair()
                with one, two, ThreadPoolExecutor(2) as pool:
                    server = pool.submit(attempt, link, two, server=True, other=left)
                    client = pool.submit(attempt, left, one, server=False, other=link)
                    failing, remote = (server, client) if mismatch else (client, server)
                    with self.assertRaisesRegex(ValueError, 'capability signature' if mismatch else
                                                'capability signer unavailable'):
                        failing.result(timeout=5)
                    with self.assertRaises((OSError, http.TLSFailure, ProtocolError)):
                        remote.result(timeout=5)
                    return None

            if not control:
                self.assertEqual(bilateral(candidate, registry(configs[left]['keys'])),
                                 None if missing or mismatch else _digest(candidate))
                return
            if postgres is not None:
                (base / link / 'registry-probe.json').write_text(json.dumps(configs[link]['keys']))
            manager = (closing(sqlite3.connect(base / 'operator.db')) if postgres is None else
                       nullcontext(postgres[0]))
            with manager as db:
                if postgres is None:
                    db.executescript(SCHEMA)
                    salt, token = b'\x00' * 16, 'synthetic-probe-operator'
                    db.execute('INSERT INTO control_operators VALUES (?,?,?,1)', (
                        'operator', salt.hex(),
                        hashlib.scrypt(token.encode(), salt=salt, n=16384, r=8, p=1).hex()))
                    actor, placeholder = 'operator', '?'
                else:
                    _, actor, token = postgres
                    placeholder = '%s'
                ctl = Control(db, actor=actor, token=token, bilateral_probe=bilateral,
                              placeholders=placeholder)
                for row in configs[left]['keys']:
                    ctl.register_key(row)
                initial = deepcopy(candidate)
                initial.update(version=1, previousVersion=0)
                for direction in initial['directions'].values():
                    direction.update(wireProfile='legacy', tlsGroup='X25519')
                    for name in ('signingKeyIds', 'trustedKeyIds'):
                        direction[name] = direction[name][:1]
                ctl.install_initial(initial)
                if mismatch or missing:
                    with self.assertRaisesRegex(ValueError, 'bilateral capability/ACK'):
                        ctl.prepare(candidate)
                    self.assertEqual(ctl._sql('SELECT count(*) FROM control_acks WHERE integration_id=?',
                                              (link,)).fetchone(), (0,))
                    self.assertEqual(ctl.resolve(link, 'request', PARTICIPANTS[left]).emission.version, 1)
                else:
                    ctl.prepare(candidate)
                    ctl.schedule(link, 2)
                    self.assertEqual(ctl._sql('SELECT count(*) FROM control_acks WHERE integration_id=?',
                                              (link,)).fetchone(), (4,))
                    self.assertEqual(ctl._sql('SELECT state FROM control_policies WHERE '
                                              'integration_id=? AND version=2', (link,)).fetchone(), ('SCHEDULED',))

    def test_bilateral_proof_in_each_link(self):
        for link, profile in (('platform', 'jws-dual'), ('custodian', 'jws-ml65'),
                              ('administrator', 'wsse-es256')):
            with self.subTest(link=link):
                self.trial(link, profile)

    def test_divergent_policy_and_missing_dual_key(self):
        self.trial('platform', 'jws-dual', mismatch=True, control=True)
        self.trial('platform', 'jws-dual', missing=True, control=True)

    def test_real_probe_is_required_before_scheduling(self):
        self.trial('platform', 'jws-dual', control=True)
