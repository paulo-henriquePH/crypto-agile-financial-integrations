"""Scenario control for the eligible financial links, using endpoint-local credentials."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
from queue import Empty, Queue
import subprocess
from threading import Thread
from time import monotonic
from uuid import uuid4


CELLS = ('legacy', 'C1', 'C2', 'C3', 'C4', 'C5', 'C6')
LINKS = ('platform', 'custodian', 'administrator')
ENDS = [(link, side) for link in LINKS for side in ('client', 'server')]
DATABASES = [end for end in ENDS if end != ('platform', 'server')]


def selection(cell, link):
    if cell not in CELLS or link not in LINKS:
        raise ValueError('unknown cell or link')
    hybrid = cell in ('C4', 'C5', 'C6')
    group = 'X25519MLKEM768' if hybrid else 'X25519'
    if cell == 'legacy':
        return 'legacy', 'ECDSA', group
    if link == 'administrator':
        return 'wsse-es256', 'ECDSA', group
    if cell in ('C2', 'C5'):
        return 'jws-ml65', 'ML_DSA', group
    if cell in ('C3', 'C6'):
        return 'jws-dual', 'DUAL', group
    return 'jws-es256', 'ECDSA', group


@contextmanager
def probe_process(command, *, capture_errors=False):
    """Own both the Docker CLI process and its uniquely named disposable container."""
    if command[:2] != ['docker', 'run'] or '--rm' not in command:
        raise ValueError('expected disposable Docker probe')
    name = 'cafi-probe-' + uuid4().hex
    proc = subprocess.Popen([*command[:2], '--name', name, *command[2:]], text=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE if capture_errors else None)
    try:
        yield proc
    finally:
        try:
            if proc.poll() != 0:
                try:
                    if proc.returncode is None:
                        proc.kill()
                        proc.wait(timeout=5)
                finally:
                    # Killing docker run alone does not stop a process already started by the daemon.
                    removed = subprocess.run(['docker', 'rm', '--force', name], text=True,
                                             capture_output=True, timeout=8)
                    if removed.returncode and 'No such container' not in removed.stderr:
                        raise RuntimeError(f'failed to remove probe {name}: {removed.stderr.strip()}')
        finally:
            if proc.poll() is not None:
                proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()


def first_line(proc, timeout):
    """A pipe may be readable with only a partial line; bound the whole read on any OS."""
    result = Queue(maxsize=1)
    def read():
        try:
            result.put(proc.stdout.readline())
        except (OSError, ValueError) as exc:
            result.put(exc)
    Thread(target=read, daemon=True).start()
    try:
        line = result.get(timeout=timeout)
    except Empty as exc:
        raise subprocess.TimeoutExpired(proc.args, timeout) from exc
    if isinstance(line, Exception):
        raise line
    return line


class MatrixPolicies:
    """Bootstrap, prove all candidates, then schedule their common activation."""
    def __init__(self, gate, initial, target, rotate=False):
        if initial not in CELLS or target not in CELLS or target == 'legacy':
            raise ValueError('unknown cell or ineligible target')
        if rotate and initial != target:
            raise ValueError('rotation must preserve the profile and TLS group')
        self.gate = gate
        self.cells = (initial, target)
        self.rotate = rotate
        self.catalog = gate.token.parent / 'public-catalog'

    def command(self, action, link, side, at=None):
        from verify_activation_recovery import IMAGE, ROOT, VOLUMES, db
        if action == 'keygen':
            volume = VOLUMES[link][side == 'server']
            return ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none',
                    '-v', f'{db.project(self.gate.project)}_{volume}:/identity',
                    '-v', f'{self.catalog}:/catalog', '-v', f'{ROOT}:/work:ro', '-e', 'PYTHONPATH=/work',
                    '-w', '/work', IMAGE, 'python', '-B', 'scripts/verify-sprint4/policy_lab.py',
                    'keygen', link, side, '--matrix', *self.cells, *(['--rotate'] if self.rotate else [])]
        args = self.gate.lab(action, link, side, at)
        index = args.index(IMAGE)
        args[index:index] = ['-v', f'{self.catalog}:/catalog:ro']
        return args + ['--matrix', *self.cells, *(['--rotate'] if self.rotate else [])]

    def each(self, ends, action, at=None):
        def run(end):
            subprocess.run(self.command(action, *end, at), check=True, timeout=55)
        # GRANT CONNECT updates one shared PostgreSQL catalog row per database.
        if action == 'bootstrap':
            for end in ends:
                run(end)
            return
        with ThreadPoolExecutor(max_workers=len(ends)) as pool:
            list(pool.map(run, ends))

    def bootstrap(self):
        self.catalog.mkdir(mode=0o700)
        self.each(ENDS, 'keygen')
        now = datetime.fromisoformat(self.gate.sql('SELECT clock_timestamp()'))
        self.each(ENDS, 'bootstrap', now)

    def prove(self, link, at):
        deadline = monotonic() + 42
        with probe_process(self.command('probe', link, 'server', at)) as server:
            if first_line(server, 16).strip() != 'READY':
                raise RuntimeError(f'{link}: probe listener unavailable')
            with probe_process(self.command('probe', link, 'client', at), capture_errors=True) as client:
                client_out, errors = client.communicate(timeout=max(0, deadline - monotonic()))
                if client.returncode:
                    raise RuntimeError(f'{link}: capability failed: {errors[-500:]}')
            server_out, _ = server.communicate(timeout=max(0, deadline - monotonic()))
            if server.returncode:
                raise RuntimeError(f'{link}: probe listener exited {server.returncode}')
        sides = [json.loads(client_out), json.loads(server_out)]
        expected_group = selection(self.cells[1], link)[2]
        if (sides[0]['digest'] != sides[1]['digest'] or
                any(row['group'].casefold() != expected_group.casefold() for row in sides)):
            raise ValueError(f'{link}: bilateral capability differs')
        for row in sides:
            print(json.dumps({'link': link, 'capability': row}), flush=True)
        return sides[0]['digest']

    def activate(self, lead_seconds=25):
        now = datetime.fromisoformat(self.gate.sql('SELECT clock_timestamp()'))
        at = now + timedelta(seconds=lead_seconds)
        with ThreadPoolExecutor(max_workers=len(LINKS)) as pool:
            digests = dict(zip(LINKS, pool.map(lambda link: self.prove(link, at), LINKS), strict=True))
        for link, side in DATABASES:
            database = link if side == 'server' else 'platform'
            row = self.gate.sql(f"""SELECT p.digest,count(*),p.state FROM control_policies p
                JOIN control_acks a USING(integration_id,version,digest)
                WHERE integration_id='{link}' AND version=2 GROUP BY p.digest,p.state""", database)
            if row.split('|') != [digests[link], '4', 'PREPARED']:
                raise RuntimeError(f'{link}/{database}: missing durable proof')
        self.each(DATABASES, 'schedule')
        now = datetime.fromisoformat(self.gate.sql('SELECT clock_timestamp()'))
        if now >= at:
            raise RuntimeError('preparation or scheduling consumed activation lead time')
        print(json.dumps(dict(activateAt=at.isoformat(), scheduledBy=now.isoformat(),
                              preparedDigests=digests, databases=len(DATABASES), acksPerDatabase=4)), flush=True)
        return at
