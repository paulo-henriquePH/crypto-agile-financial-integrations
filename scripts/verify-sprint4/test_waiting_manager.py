"""Focused dispatch and deadline tests. The local stub replaces only the financial operation."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from matrix import client, prepared_clients

# Install guards before CLI import. No client has an identity, database or peer in this test.
CHILD = """
import json, os, sys
def audit(event, args):
    if event == 'socket.connect' or (event == 'open' and isinstance(args[0], str)
            and args[0].startswith(('/identity/', '/credentials/'))):
        raise AssertionError('financial I/O before dispatch')
sys.addaudithook(audit)
from tests.platform import activation_manager, waiting_manager
def observe():
    with open(os.path.join(os.environ['MARKERS'], str(os.getpid())), 'x') as marker:
        json.dump(sys.argv[1:], marker)
    print(json.dumps(dict(argv=sys.argv[1:], pid=os.getpid())))
    print(json.dumps(dict(observed=True)))
activation_manager.main = observe
waiting_manager.main()
"""


class PreparedManagerTests(unittest.TestCase):
    def test_two_dispatches_and_one_unoffered_process(self):
        with TemporaryDirectory() as path:
            dest = Path(path)
            env = dict(os.environ, MARKERS=path, CAFI_LIVE_POLICY='1')
            gate = SimpleNamespace(name='focused')
            with prepared_clients([sys.executable, '-B', '-c', CHILD], env, 3) as ready:
                self.assertEqual(list(dest.iterdir()), [])
                def offer(identity):
                    return client(gate, identity, 2, 'second', dest, prepared=ready)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    a, b = pool.map(offer, ('first', 'second'))
                self.assertNotEqual(a['pid'], b['pid'])
                self.assertEqual(a['argv'], ['create', 'first'])
                self.assertEqual(b['argv'], ['create', 'second', '2026-11-24'])
                self.assertEqual(a['metrics'], b['metrics'])
                unused = ready.get_nowait()
            self.assertEqual(unused.returncode, 0)
            self.assertEqual({p.name for p in dest.iterdir()}, {str(a['pid']), str(b['pid'])})

    def test_partial_ready_aborts_and_reaps_children(self):
        with TemporaryDirectory() as path:
            script = ("import os,sys; from pathlib import Path; "
                      "Path(sys.argv[1],str(os.getpid())).touch(); "
                      "print('REA',end='',flush=True); sys.stdin.read()")
            with self.assertRaises(subprocess.TimeoutExpired):
                with prepared_clients([sys.executable, '-c', script, path], None, 2, ready_timeout=.4):
                    self.fail('partial READY cannot start the load')
            pids = [int(p.name) for p in Path(path).iterdir()]
            self.assertEqual(len(pids), 2)
            for pid in pids:
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

    def test_timeout_is_measured_from_dispatch_and_recorded(self):
        script = "import sys,time; print('READY',flush=True); sys.stdin.readline(); time.sleep(10)"
        with TemporaryDirectory() as path:
            dest = Path(path)
            with prepared_clients([sys.executable, '-c', script], None, 1) as ready:
                now = monotonic()
                with self.assertRaises(subprocess.TimeoutExpired):
                    client(SimpleNamespace(name='slow'), 'id', .15, None, dest, prepared=ready)
                self.assertLess(monotonic() - now, 2)
            evidence = json.loads((dest / 'slow-id-client-error.json').read_text())
            self.assertEqual(evidence['type'], 'TimeoutExpired')

    def test_direct_invocations_keep_compose_dispatch(self):
        gate = SimpleNamespace(name='direct', composed=['compose'], env={})
        for resident, dispatch in [(False, ['run', '--rm', '-T', '--no-deps']), (True, ['exec', '-T'])]:
            with patch('matrix.subprocess.run', return_value=SimpleNamespace(stdout='{}\n{}\n')) as run:
                self.assertEqual(client(gate, 'id', 12, None, None, resident=resident), {'metrics': {}})
                self.assertEqual(run.call_args.args[0], ['compose', *dispatch, 'manager', 'python', '-m',
                                                          'tests.platform.activation_manager', 'create', 'id'])


if __name__ == '__main__':
    unittest.main()
