"""S4-08 open-loop financial traffic across an authenticated policy change."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import platform
from queue import SimpleQueue
from secrets import token_hex
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, perf_counter_ns, sleep

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'deploy/platform'))
from bench import load
from verify_activation_recovery import Gate, VOLUMES, db
from financial_trace import FinancialTrace, reconcile, counterproof
from matrix_policy import MatrixPolicies, first_line

CASES = {
    'binding': ('legacy', 'C1', False),
    **{f'C1-{target}': ('C1', target, False) for target in ('C2', 'C3', 'C4', 'C5', 'C6')},
    **{f'rotate-{profile}': (profile, profile, True) for profile in ('C1', 'C2', 'C3')},
}
WORKERS = ('worker', 'administrator-worker', 'reconciliation-worker')


class MatrixGate(Gate):
    prefix = 's408'
    files = (*Gate.files, 'tests/platform/matrix.compose.yaml')

    def run_finance(self, *args):
        return json.loads(self.compose('exec', '-T', 'runner', 'python', '-m', 'services.custodian.runner',
                                       *args, capture=True))

    def runner(self, *args, day='2026-11-20', transitions=0):
        result = self.run_finance(*args)
        assert (result['financialDay'], result['transitions']) == (day, transitions), result


def build_images():
    ids = {}
    for role in ('platform', 'custodian', 'administrator'):
        tag = f'cafi-{role}:s4-live'
        parent = ['--build-arg', 'PLATFORM_IMAGE=cafi-platform:s4-live'] if role != 'platform' else []
        subprocess.run(['docker', 'build', '--platform', 'linux/amd64', '-f', f'deploy/{role}/Dockerfile',
                        '-t', tag, *parent, '.'], cwd=ROOT, check=True, timeout=900)
        ids[role] = subprocess.check_output(['docker', 'image', 'inspect', '--format', '{{.Id}}', tag], text=True).strip()
    return ids


def source_state():
    paths = subprocess.check_output(['git', 'ls-files', '-co', '--exclude-standard', '-z'],
                                    cwd=ROOT).split(b'\0')
    source_hash = sha256()
    for name in sorted(p for p in paths if p and p.startswith((b'bench/', b'c1/', b'contracts/', b'deploy/',
                                                               b'fixtures/', b'scripts/', b'services/',
                                                               b'spikes/', b'tests/'))):
        source_hash.update(name + b'\0' + sha256((ROOT / name.decode()).read_bytes()).digest())
    return dict(revision=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                dirty=bool(subprocess.check_output(['git','status','--porcelain'], cwd=ROOT)),
                inputsSHA256=source_hash.hexdigest())


def write(path, data):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def step_until(gate, stopped, activation):
    # Only the operator advances the financial calendar, independently of TLS time.
    financial_day = '2026-11-23'
    while not stopped.is_set():
        if financial_day == '2026-11-23' and datetime.now(UTC) >= activation:
            financial_day = '2026-11-24'
            gate.runner('advance', financial_day, day=financial_day)
        result = gate.run_finance('step')
        if result['financialDay'] != financial_day:
            raise ValueError('unexpected financial date')
        stopped.wait(.25)


@contextmanager
def prepared_clients(command, env, count, *, ready_timeout=60):
    """Each process waits for one scheduler dispatch. All must be ready before scheduling A."""
    procs = []
    ready = SimpleQueue()
    try:
        deadline = monotonic() + ready_timeout
        for _ in range(count):
            procs.append(subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True, env=env))
        for proc in procs:
            line = first_line(proc, max(0, deadline - monotonic()))
            if line != 'READY\n':
                raise RuntimeError(f'manager CLI failed before READY (exit {proc.poll()})')
            ready.put(proc)
        yield ready
    finally:
        # EOF cancels idle remote interpreters without assigning an order. Bound host cleanup
        # even on a broken Docker attachment; the remote wrapper has its own watchdog.
        for proc in procs:
            if not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except BrokenPipeError:
                    pass
        end = monotonic() + 3
        for proc in procs:
            try:
                proc.wait(timeout=max(0, end - monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()


def client(gate, identity, timeout, crossing_id, dest, *, resident=False, prepared=None, diagnostic_text=True):
    args = ['create', identity]
    if identity == crossing_id:
        args.append('2026-11-24')
    try:
        if prepared is None:
            dispatch = ['exec', '-T'] if resident else ['run', '--rm', '-T', '--no-deps']
            cmd = [*gate.composed, *dispatch, 'manager', 'python', '-m', 'tests.platform.activation_manager', *args]
            stdout = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                    env=gate.env, check=True).stdout
        else:
            proc = prepared.get_nowait()
            try:
                stdout, stderr = proc.communicate(json.dumps([timeout, args]) + '\n', timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if proc.returncode:
                raise subprocess.CalledProcessError(proc.returncode, proc.args, stdout, stderr)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        diagnostic = (exc.stderr or '') if diagnostic_text else ''
        if isinstance(diagnostic, bytes):
            diagnostic = diagnostic.decode(errors='replace')
        detail = dict(clientOrderId=identity, type=type(exc).__name__, error=diagnostic[-4000:])
        if not diagnostic_text:
            detail['exit'] = getattr(exc, 'returncode', None)
        write(dest / (gate.name + '-' + identity + '-client-error.json'), detail)
        raise
    response, measured = map(json.loads, stdout.splitlines())
    return dict(**response, metrics=measured)


def balances(gate):
    return json.loads(gate.sql(
        "SELECT jsonb_build_object('cash',(SELECT jsonb_agg(to_jsonb(c)) FROM (SELECT portfolio_id,currency,"
        "balance::text FROM settlement_cash ORDER BY 1,2) c),'positions',(SELECT jsonb_agg(to_jsonb(p)) "
        "FROM (SELECT portfolio_id,asset_id,quantity::text FROM settlement_positions ORDER BY 1,2) p))", 'custodian'))


def financial_case(gate, name, seed, dest, images):
    initial, target, rotate = CASES[name]
    gate.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db')
    db.migrate(gate.project)
    gate.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
    gate.compose('up', '-d', '--no-deps', 'runner')
    gate.runner('init', 'acceptance')
    initial_balances = balances(gate)
    gate.runner('advance', '2026-11-23', day='2026-11-23')
    for init in ('manager-identity-init', 'identity', 'administrator-identity-init'):
        gate.compose('run', '--rm', '-T', init)
    policies = MatrixPolicies(gate, initial=initial, target=target, rotate=rotate)
    policies.bootstrap()
    gate.compose('up', '-d', '--wait', '--wait-timeout', '90', 'manager', *VOLUMES, *WORKERS)
    observed_images = {}
    for service in (*VOLUMES, *WORKERS):
        container = gate.compose('ps', '-q', service, capture=True).strip()
        observed = subprocess.check_output(['docker', 'inspect', '--format', '{{.Image}}', container], text=True).strip()
        if observed != images[service if service in VOLUMES else 'platform']:
            raise RuntimeError(f'{service}: running image differs from the candidate build')
        observed_images[service] = observed
    rate, duration, drain = .2, 65, 90
    container = gate.compose('ps', '-q', 'manager', capture=True).strip()
    command = ['docker', 'exec', '-i', container, 'python', '-B', '-m', 'tests.platform.waiting_manager']
    with prepared_clients(command, gate.env, int(rate * duration)) as prepared:
        activation = policies.activate(lead_seconds=65)
        # Schedule slots on both sides of A, with time for pre-activation SOAP settlement.
        delay = (activation - datetime.now(UTC)).total_seconds() - 42.5
        if delay <= 0:
            raise RuntimeError('preparation consumed the pre-activation observation period')
        sleep(delay)
        start = perf_counter_ns()
        deadline = start + int(((int(rate * duration) - 1) / rate + drain) * 1e9)
        stopped = Event()
        with ThreadPoolExecutor(max_workers=1) as executor:
            financial = executor.submit(step_until, gate, stopped, activation)
            try:
                def submit(identifier, timeout):
                    return client(gate, identifier, timeout, f'synthetic-{seed}-1', dest, prepared=prepared)
                offers = load.run(run_id=gate.project, seed=seed, rate=rate, duration=duration,
                                  clients=2, queue_limit=2, timeout=12, drain=drain, submit=submit)
                if not load.quiesce(12):
                    raise RuntimeError('manager driver did not return')
                while perf_counter_ns() < deadline:
                    if financial.done():
                        financial.result()
                    matched = gate.sql("SELECT count(*) FROM operations WHERE reconciliation_status='MATCHED'")
                    if int(matched) == offers['counts']['completed']:
                        break
                    sleep(.5)
                drained = perf_counter_ns()
            finally:
                stopped.set()
                financial.result()
    offers.update(activateAt=activation.isoformat(), drainDeadlineNs=deadline, drainedNs=drained,
                  maxArrivalLagNs=250_000_000, initial=initial, target=target, rotate=rotate,
                  seed=seed, rate=rate, durationSeconds=duration, drainSeconds=drain, requireInflight=True, images=observed_images)
    write(dest / (name + '-offers.json'), offers)
    client_rows = []
    for service in WORKERS:
        lines = gate.compose('logs', '--no-log-prefix', service, capture=True).splitlines()
        client_rows.extend(json.loads(line) for line in lines if line.strip())
    trace = FinancialTrace(gate, gate.project).collect(offers, client_rows)
    trace['accountBalances'] = dict(before=initial_balances, after=balances(gate))
    write(dest / (name + '-trace.json'), trace)
    return reconcile(trace)


def replay_runs(manifests, dest):
    """Recheck all nine real cells, allowing only a single capture revision, image set and schedule."""
    capture = None
    results = {}
    run_ids = set()
    verifier = source_state()
    for path in manifests:
        data = json.loads(path.read_bytes())
        if data['git'] != data['gitAfter'] or data['skips'] != 0:
            raise ValueError(f'invalidated capture: {path}')
        for case, previous in data['cases'].items():
            if case in results or previous.get('schema') != 'cafi-s4-08-result/1' or previous['skips'] != 0:
                raise ValueError(f'duplicate cell or missing financial report: {case}')
            name = case + '-trace.json'
            raw = (path.parent / name).read_bytes()
            digest = sha256(raw).hexdigest()
            if digest != data['sha256'][name]:
                raise ValueError(f'trace changed: {case}')
            trace = json.loads(raw)
            offers = trace['offers']
            identity = (data['git'], data['host'], data['imageIds'], data['seed'], offers['rate'],
                        offers['durationSeconds'], offers['drainSeconds'], offers['maxArrivalLagNs'])
            if capture is not None and capture != identity:
                raise ValueError(f'mixed capture inputs: {case}')
            capture = identity
            images = {s: data['imageIds'][s if s in VOLUMES else 'platform'] for s in (*VOLUMES, *WORKERS)}
            rid = trace['runId']
            if (rid != previous['runId'] or rid in run_ids or not rid.startswith('s408-matrix-' + case.lower() + '-')
                    or (offers['initial'], offers['target'], offers['rotate']) != CASES[case]
                    or offers['images'] != images or offers['seed'] != data['seed'] or offers['requireInflight'] is not True):
                raise ValueError(f'capture identity differs: {case}')
            run_ids.add(rid)
            result = reconcile(trace)
            results[case] = dict(result, captureResult=previous['result'], traceSHA256=digest,
                                 manifestSHA256=sha256(path.read_bytes()).hexdigest())
    missing = sorted(CASES.keys() - results.keys())
    passed = not missing and all(r['result'] == 'PASSED' and r['skips'] == 0 for r in results.values())
    passed = passed and verifier == source_state()
    write(dest / 'matrix.json', dict(result='PASSED' if passed else 'FAILED', cases=results, verifier=verifier,
                                     capture=capture, missingNominalCells=missing, allNominalCellsPassed=passed,
                                     qualification='financial-trace-replay', skips=0))
    return int(not passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cases', nargs='+', choices=CASES, default=list(CASES))
    parser.add_argument('--seed', type=int, default=408)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--replay', type=Path, nargs='+', metavar='MATRIX_JSON', help='verify a complete set of captured cells')
    mode.add_argument('--counterproof', type=Path, help='frozen real trace from a successful run')
    args = parser.parse_args()
    if len(args.cases) != len(set(args.cases)):
        parser.error('each cell must appear once')
    dest = args.output.resolve()
    if not __debug__ or dest.is_relative_to(ROOT):
        parser.error('enable assertions and choose a new directory outside the checkout')
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.replay:
        return replay_runs(args.replay, dest)
    if args.counterproof:
        trace = json.loads(args.counterproof.read_bytes())
        original = reconcile(trace)
        if original['result'] != 'PASSED':
            raise RuntimeError('counterproof requires a passing source trace')
        report = counterproof(trace)
        write(dest / 'counterproof.json', report)
        print(json.dumps(report, ensure_ascii=False))
        return 1 if report['result'] == 'FAILED' else 0
    before = source_state()
    images = build_images()
    results = {}
    for name in args.cases:
        gate = MatrixGate('matrix-' + name.lower(), False)
        gate.env['CAFI_CONNECTION_REGIME'] = 'persistent'
        gate.env['CAFI_ADMINISTRATOR_IMAGE'] = 'cafi-administrator:s4-live'
        with TemporaryDirectory(prefix='cafi-s408-', dir='/tmp') as area:
            gate.token = Path(area) / 'token'
            gate.token.write_text(token_hex(32))
            gate.token.chmod(0o600)
            started = monotonic()
            try:
                results[name] = financial_case(gate, name, args.seed, dest, images)
            except Exception as error:
                results[name] = dict(result='FAILED', problems=[f'{type(error).__name__}: {error}'])
            finally:
                try:
                    if results.get(name, {}).get('result') != 'PASSED':
                        proc = subprocess.run([*gate.composed, 'logs', '--no-color', *VOLUMES, *WORKERS],
                                              env=gate.env, text=True, capture_output=True, timeout=30)
                        (dest / (name + '-services.log')).write_text(proc.stdout + proc.stderr)
                finally:
                    gate.compose('--profile', 'tools', 'down', '--volumes')
            results[name].update(runId=gate.project, elapsedSeconds=round(monotonic()-started, 2))
        write(dest / (name + '-result.json'), results[name])
        print(name, results[name]['result'], results[name]['problems'][:4], flush=True)
    summary = dict(cases=results, required=args.cases, seed=args.seed, host=platform.platform(),
                   git=before,
                   sha256={p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(dest.glob('*.json'))})
    after = source_state()
    summary['gitAfter'] = after
    success = before == after and list(results) == args.cases and all(r['result'] == 'PASSED' for r in results.values())
    missing = sorted(set(CASES) - set(results))
    write(dest / 'matrix.json', dict(**summary, result='PASSED' if success else 'FAILED',
                                     qualification='focused' if set(args.cases) != set(CASES) else 'nominal-matrix',
                                     missingNominalCells=missing, allNominalCellsPassed=success and not missing,
                                     imageIds=images, skips=0))
    return int(not success)


if __name__ == '__main__':
    sys.exit(main())
