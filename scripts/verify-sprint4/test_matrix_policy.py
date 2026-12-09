"""Bilateral proofs for locally generated matrix keys. No financial effect is exercised here."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import socket
import subprocess
import sys
from time import monotonic
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from c1.control import _valid
from c1.control_probe import Endpoint
from c1.policy import LINKS
from c1.runtime import connect
from c1.security import registry
from deploy.platform.identity import provision_link
from matrix_policy import CELLS, MatrixPolicies, first_line, probe_process, selection
import policy_lab


class MatrixPolicyTest(unittest.TestCase):
    def test_probe_deadline_kills_only_its_own_container(self):
        # A real child writes a partial marker and stays alive. No Docker resources are required.
        launch = subprocess.Popen
        def slow_child(_docker, **kwargs):
            return launch([sys.executable, '-u', '-c', "import time; print('RE', end=''); time.sleep(30)"], **kwargs)
        removed = subprocess.CompletedProcess([], 0, '', '')
        start = monotonic()
        with (patch('matrix_policy.subprocess.Popen', side_effect=slow_child) as create,
              patch('matrix_policy.subprocess.run', return_value=removed) as cleanup,
              self.assertRaises(subprocess.TimeoutExpired)):
            with probe_process(['docker', 'run', '--rm', 'image']) as child:
                first_line(child, .2)
        self.assertLess(monotonic() - start, 5)
        self.assertIsNotNone(child.returncode)
        command, = create.call_args.args
        self.assertEqual(command[:3], ['docker', 'run', '--name'])
        self.assertRegex(command[3], r'^cafi-probe-[0-9a-f]{32}$')
        self.assertEqual(cleanup.call_args.args[0], ['docker', 'rm', '--force', command[3]])
        self.assertGreater(cleanup.call_args.kwargs['timeout'], 0)

    def test_soap_cells_and_synthetic_unsupported_config(self):
        for cell in CELLS[1:]:
            wire, profile, group = selection(cell, 'administrator')
            self.assertEqual((wire, profile), ('wsse-es256', 'ECDSA'))
            self.assertEqual(group, 'X25519' if cell in ('C1', 'C2', 'C3') else 'X25519MLKEM768')
        with self.assertRaisesRegex(ValueError, 'rotation must preserve'):
            MatrixPolicies(None, 'C1', 'C2', rotate=True)
        with self.assertRaisesRegex(ValueError, 'ineligible'):
            MatrixPolicies(None, 'C1', 'legacy')

    def test_keys_and_tls_proofs(self):
        for link, target, rotate in [('platform', 'C3', True), ('custodian', 'C5', False),
                                     ('administrator', 'C4', True)]:
            with self.subTest(link=link), TemporaryDirectory() as tmp:
                base = Path(tmp)
                roles = (LINKS[link][0], link)
                for role in roles:
                    (base / role).mkdir()
                provision_link(*roles, base)
                cells = (target if rotate else 'C1', target)
                rows = []
                for role, side in zip(roles, ('client', 'server'), strict=True):
                    with (patch.object(policy_lab, 'IDENTITY', base / role),
                          patch.object(policy_lab, 'CATALOG', base), patch.object(policy_lab.os, 'chown')):
                        policy_lab.matrix_keys(link, side, cells, rotate)
                    rows += json.loads((base / f'{link}-{side}.json').read_bytes())
                keys = registry(rows)
                activation = (datetime.now(UTC) + timedelta(seconds=25)).isoformat()
                current = policy_lab.matrix_document(link, cells[0], activation, 1, 1)
                target = policy_lab.matrix_document(link, cells[1], activation, 2, 2 if rotate else 1)
                _valid(current, keys, initial=True)
                _valid(target, keys)
                def prove(index, sock):
                    server = bool(index)
                    local, peer = roles[index], roles[1-index]
                    direction = 'response' if server else 'request'
                    expected = target['directions'][direction]
                    ids = expected['signingKeyIds']
                    if rotate:
                        self.assertTrue(set(ids).isdisjoint(current['directions'][direction]['signingKeyIds']))
                    private = {kid: base / local / 'message/by-id' / (kid + '.pem') for kid in ids}
                    self.assertTrue(all(path.is_file() for path in private.values()))
                    self.assertFalse(any((base / peer / 'message/by-id' / path.name).exists() for path in private.values()))
                    endpoint = Endpoint(target, keys, private, server=server)
                    with sock, connect(base / local, local, sock, server=server, peer_dns=peer + '.cafi.test',
                                       group=expected['tlsGroup'], timeout=5) as session:
                        return endpoint.exchange(session)
                sockets = socket.socketpair()
                with ThreadPoolExecutor(max_workers=2) as pool:
                    left, right = pool.map(prove, (0, 1), sockets)
                self.assertEqual(left, right)
