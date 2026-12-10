"""Real open-loop manager traffic during two post-commit response losses and restarts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from decimal import Decimal
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import sys
import tempfile
from threading import Event
from time import monotonic, sleep
from uuid import UUID

from verify_activation_recovery import Gate, ROOT, VOLUMES, db
from verify_administrator import FINANCIAL

sys.path.insert(0, str(ROOT / 'scripts/verify-sprint4'))
from bench import load
from financial_trace import FinancialTrace, check_authenticated_request, check_exchange, check_financial, local_request_evidence, digest, grouped, index, same, timestamp, verify_resends
from matrix import client, source_state, write

SERVICES = {'custodian': 'worker', 'administrator': 'administrator-worker'}


class Loaded(Gate):
    prefix = 's408'

    def accepted(self, logical, timeout):
        result = client(self, logical, timeout, None, self.dest)
        result['confirmedBefore'] = datetime.now(UTC).isoformat()
        assert result['clientOrderId'] == logical and result['status'] == 201
        return result

    def background(self, seed):
        run = load.run(run_id=self.project, seed=seed, rate=.5, duration=16, clients=3, queue_limit=2,
                       timeout=15, drain=18, submit=self.accepted)
        assert load.quiesce(15)
        run.update(seed=seed, rate=.5, durationSeconds=16, clients=3, queueLimit=2)
        return run

    def in_flight(self, link, barrier):
        activation = self.activate(link)
        assert barrier == 'drop-at-activation'
        self.compose('exec', '-T', link, 'sh', '-ec', 'echo "$1" > /tmp/drop-at-activation', 'marker', self.operation)
        delay = (activation - timestamp(self.sql('SELECT clock_timestamp()'))).total_seconds() - 7
        assert delay > 0, 'prospective activation missed'
        sleep(delay)
        # Fixed monotonic slots start before the intended request. Sending clients
        # continue independently while the focal worker waits for its lost reply.
        self.traffic = self.executor.submit(self.background, self.seed + list(SERVICES).index(link))

    def once(self, *args, expected, service='worker'):
        rows = super().once('--only-target', *args, expected=expected, service=service)
        self.target_logs.extend(rows)
        return rows

    def remote_started(self, service):
        container = self.compose('ps', '-q', service, capture=True).strip()
        return subprocess.check_output(['docker', 'inspect', '-f', '{{.State.StartedAt}}', container], text=True).strip()

    def inject(self, link):
        service = SERVICES[link]
        previous = self.remote_started(link)
        held = self.loss(link)
        restarted = self.remote_started(link)
        assert timestamp(restarted) > timestamp(previous)
        run = self.traffic.result()
        write(self.dest / (link + '-offers.json'), run)
        assert run['valid'] and run['counts']['offered'] == run['counts']['completed'] == 8
        if link == 'custodian':
            self.wait(lambda: self.sql(f"""SELECT event->>'state' FROM instruction_events
                WHERE operation_id='{self.operation}' ORDER BY sequence DESC LIMIT 1""", link) == 'SETTLED', timeout=60)
        recovered = self.once(service=service, expected=(0,))[-1]
        command, query, outcome, table = (
            ('SUBMIT_INSTRUCTION', 'QUERY_INSTRUCTION', 'PROJECTED', 'custody_attempts') if link == 'custodian'
            else ('REGISTER_OPERATION', 'QUERY_ADMIN_RECORD', 'CONFIRMED', 'administrator_attempts'))
        assert recovered['result'] == outcome
        self.verify_link(link, recovered)
        self.check_journal(link, command, query, held)
        timed_out = timestamp(self.sql(f"""SELECT finished_at FROM {table}
            WHERE operation_id='{self.operation}' AND action='{command}' AND code='TIMEOUT'"""))
        committed = timestamp(held['committedBefore'])
        assert committed < timestamp(held['activateAt']) < timed_out <= timestamp(restarted)
        concurrent = [e['id'] for e in run['events']
                      if committed <= timestamp(e['result']['metrics']['connection']['admittedAt'])
                      <= timestamp(e['result']['confirmedBefore']) < timed_out]
        assert concurrent, 'no complete manager confirmation within the observed loss interval'
        report = dict(link=link, target=self.operation, witness=held, timeoutAt=timed_out.isoformat(),
                      startedBefore=previous, restartedAt=restarted, concurrentConfirmations=concurrent,
                      recovered=recovered)
        write(self.dest / (link + '-recovery.json'), report)
        return run, report

    def step(self, stop):
        while not stop.is_set():
            result = json.loads(self.compose('run', '--rm', '-T', '--no-deps', 'runner', 'step', capture=True))
            assert result['financialDay'] == '2026-11-23'
            stop.wait(.25)

    def prepare(self, area):
        # Bind only test code so lab images can be reused without rebuilding their financial paths.
        base = ROOT / 'tests/platform'
        helpers = {s: dict(volumes=[f'{base}/activation_peer.py:/repo/tests/platform/activation_peer.py:ro'])
                   for s in VOLUMES}
        for service in SERVICES:
            helpers[service]['environment'] = {'CAFI_TEST_OBSERVE_COMMIT': '1'}
        helpers['manager'] = dict(volumes=[f'{base}/activation_manager.py:/repo/tests/platform/activation_manager.py:ro',
                                           f'{base}/setup_refusal.py:/repo/tests/platform/setup_refusal.py:ro'])
        for link, service in SERVICES.items():
            helpers[service] = dict(volumes=[f'{base}/loaded_worker.py:/tmp/loaded_worker.py:ro',
                                             f'{base}/write_witness.py:/repo/tests/platform/write_witness.py:ro',
                                             f'{base}/setup_refusal.py:/repo/tests/platform/setup_refusal.py:ro'],
                                    environment={'S4_FOCUS_OPERATION': '${S4_FOCUS_OPERATION:-}'},
                                    entrypoint=['python', '-B', '/tmp/loaded_worker.py', link])
        overlay = area / 'helpers.json'
        overlay.write_text(json.dumps(dict(services=helpers)))
        self.composed += ['-f', str(overlay)]
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db')
        db.migrate(self.project)
        self.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
        self.runner('init', 'acceptance')
        self.runner('advance', '2026-11-23', day='2026-11-23')
        initial_at = timestamp(self.sql('SELECT clock_timestamp()'))
        for init, link in zip(('manager-identity-init', 'identity', 'administrator-identity-init'), VOLUMES):
            self.compose('run', '--rm', '-T', init)
            for side in ('client', 'server'):
                subprocess.run(self.lab('bootstrap', link, side, initial_at), check=True, timeout=30)
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', *VOLUMES)
        self.baseline = self.sql(FINANCIAL, 'custodian').split('|')
        assert self.baseline[-1] == ''
        target = self.accepted('loaded-target-' + str(self.seed), 15)
        self.operation = str(UUID(target['operationId']))
        self.env['S4_FOCUS_OPERATION'] = self.operation
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', *SERVICES.values())
        return target

    def exercise_loaded(self, area):
        target = self.prepare(area)
        self.target_logs = []
        waves, faults = [], []
        stop = Event()
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.executor = pool
            finance = pool.submit(self.step, stop)
            try:
                for link in SERVICES:
                    run, report = self.inject(link)
                    waves.append(run)
                    faults.append(report)
                self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'reconciliation-worker')
                expected = 1 + sum(run['counts']['offered'] for run in waves)
                deadline = monotonic() + 100
                while monotonic() < deadline:
                    if finance.done():
                        finance.result()
                    matched = int(self.sql("SELECT count(*) FROM operations WHERE reconciliation_status='MATCHED'"))
                    if matched == expected:
                        break
                    sleep(.5)
                drained = matched == expected
            finally:
                stop.set()
                finance.result()
        clients = list(self.target_logs)
        for service in (*SERVICES.values(), 'reconciliation-worker'):
            clients.extend(map(json.loads, self.compose('logs', '--no-log-prefix', service, capture=True).splitlines()))
        trace = FinancialTrace(self, self.project).collect(dict(target=target, waves=waves, faults=faults), clients)
        trace['startingBalance'] = self.baseline
        trace['endingBalance'] = self.sql(FINANCIAL, 'custodian').split('|')
        write(self.dest / 'trace.json', trace)
        if not drained:
            raise TimeoutError(f'open-loop recovery drained {matched}/{expected} operations within 100 seconds')
        return verify(trace)


def delivery_policies(trace, link):
    def versions(database):
        return {r['version']: r['doc'] for r in database['policies'] if r['integration_id'] == link}
    docs = versions(trace['databases'][link])
    assert docs and docs == versions(trace['databases']['platform']), f'{link}: policy copies differ'
    return docs


def verify_held_request(link, trace, row, held, timeout):
    req = row['request_id']
    assert held['requestMessageId'] == req and (held['operationId'], held['action']) == (row['operation_id'], row['action'])
    assert local_request_evidence(row, timeout, received=True) == 'written'
    cm, sm = timeout['metrics'], held['requestMetrics']
    check_authenticated_request(link, req, cm, sm, delivery_policies(trace, link))
    admission = sm['connection']
    assert (held['connectionId'], held['admittedAt'], admission['admittedPolicyVersion']) == (
        admission['connectionId'], admission['admittedAt'], row['policy_version'])
    assert timestamp(held['admittedAt']) <= timestamp(held['committedBefore']) < timestamp(held['activateAt'])
    assert timestamp(timeout['requestWrite']['afterWrite']) < timestamp(held['activateAt'])


def verify_deliveries(link, trace, operations, receipts, lost_request):
    """Account for reserved, prepared, remotely received and verified messages separately."""
    platform = trace['databases']['platform']
    attempts = platform[link + '_attempts']
    requests = index(trace['databases'][link]['receipts'], 'message_id', link + ' remote receipts')
    inbox = index(trace['databases'][link]['inbox'], 'operation_id', link + ' intent origins')
    same(grouped(attempts, 'operation_id'), operations, link + ' attempt origins')
    kind, worker = (('CUSTODY_RESPONSE', 'platform-custody') if link == 'custodian'
                    else ('ADMINISTRATOR_RESPONSE', 'platform-administrator'))
    log = [r for r in trace['clients'] if r['service'] == worker]
    sending = ('SENT', 'QUERY', 'SENDING')
    prepared = index((r for r in log if r['result'] in sending), 'attemptId', link + ' send log')
    outcomes = index((r for r in log if r['result'] not in sending), 'attemptId', link + ' outcome log')
    same(outcomes, index(attempts, 'id', link + ' attempts'), link + ' completion origins')
    same(prepared, [r['id'] for r in attempts if r['request_id']], link + ' pre-write origins')
    docs = delivery_policies(trace, link)
    client_by_req = index((r for r in outcomes.values() if r.get('correlationId')), 'correlationId', 'local request outcome')
    verify_resends(link, attempts, platform['absence_proofs'], requests, client_by_req)
    observed_requests, observed_responses = set(), set()
    peers = index((r for r in trace['peers'][link] if r.get('messageId') and r.get('responseBytes') is not None),
                  'correlationId', link + ' completed server exchanges')
    commits = index((r for r in trace['peers'][link] if r.get('event') == 'authenticated-commit'),
                    'requestId', link + ' authenticated commits')
    completed = set()
    for a in attempts:
        aid, op, req, res = a['id'], a['operation_id'], a['request_id'], a['response_id']
        end = outcomes[aid]
        assert (a['integration_id'], a['direction'], a['instruction_version']) == (link, 'request', 1)
        assert digest(a['business_digest']) and a['business_digest'] == inbox[op]['digest']
        assert (end['operationId'], end['action'], end.get('correlationId'), end.get('messageId')) == (
            op, a['action'], req, res), f'{link}: attempt outcome identity {aid}'
        assert (req is None) == (a['correlation_id'] is None) and a['correlation_id'] == req
        assert timestamp(a['started_at']) <= timestamp(a['finished_at'])
        if req is not None:
            sent = prepared[aid]
            assert (sent['operationId'], sent['action'], sent['correlationId']) == (op, a['action'], req)
            local_request_evidence(a, end, received=req in requests)
        if res is None:
            assert a['response_hash'] is a['response_binding'] is a['response_policy_version'] is None
            assert (a['outcome'], end['result'], end['code']) == ('RETRY', 'FAILED', a['code'])
            assert a['code'] in ('TIMEOUT', 'CONNECTION_LOST', 'NETWORK_UNAVAILABLE', 'EMISSION_POLICY_CHANGED',
                                 'ADMISSION_REFUSED', 'PREPARATION_EXPIRED'), f'{link}: unknown failure {aid}'
            if req != lost_request:
                if req not in requests:
                    assert req not in peers and req not in commits
                    continue
                # A restart can also interrupt a concurrent operation after the receiver commits.
                witness = commits[req]
                assert a['code'] in ('TIMEOUT', 'CONNECTION_LOST') and a['authority_id'] is None
                assert (witness['operationId'], witness['action'], witness['requestHash']) == (
                    op, a['action'], requests[req]['digest']) and a['request_hash'] == witness['requestHash']
                check_authenticated_request(link, req, end['metrics'], witness['metrics'], docs)
                assert timestamp(end['requestWrite']['beforeWrite']) <= timestamp(witness['committedBy'])
                query = 'QUERY_INSTRUCTION' if link == 'custodian' else 'QUERY_ADMIN_RECORD'
                expected = 'PROJECTED' if link == 'custodian' else 'CONFIRMED'
                following = sorted((r for r in attempts if r['operation_id'] == op and r['id'] > aid),
                                   key=lambda r: r['id'])
                assert following and all(r['action'] == query for r in following)
                assert any(r['outcome'] == expected and r['policy_version'] == r['response_policy_version'] == 2
                           and r['authority_id'] is None for r in following)
                assert req not in peers, f'{link}: remote response needs separate attribution {aid}'
                observed_requests.add(req)
                continue
            assert a['code'] == 'TIMEOUT'
        else:
            assert req is not None and res not in observed_responses and digest(a['response_hash'])
            check_exchange(link, end, peers[req], docs)
            measure = end['metrics']['policy']
            for side, binding, version in (('outbound','binding','policy_version'),
                                           ('inbound','response_binding','response_policy_version')):
                assert a[binding] == ('v1' if measure[side]['wireFormat'] == 'legacy' else 'v2')
                assert a[version] == measure[side]['version']
            assert (peers[req]['operationId'], peers[req]['action'], peers[req]['messageId']) == (op, a['action'], res)
            assert a['outcome'] == end['result'] or (a['outcome'] == 'RETRY' and end['result'] == 'FAILED')
            r = receipts[res]
            assert (r['kind'], r['operation_id'], r['correlation'], r['digest']) == (kind, op, req, a['response_hash'])
            observed_responses.add(res)
            completed.add(req)
        assert requests[req]['digest'] == a['request_hash']
        observed_requests.add(req)
    if link == 'administrator':
        # Reconciliation queries use this link but have their own durable outcomes.
        reconciled = index(platform['reconciliations'], 'administrator_response_id', 'reconciliation results')
        entries = index((r for r in trace['clients'] if r['service'] == 'platform-reconciliation'),
                        'messageId', 'reconciliation client outcomes')
        same(entries, reconciled, 'reconciliation response origins')
        for res, end in entries.items():
            req, op = end['correlationId'], end['operationId']
            assert req not in observed_requests and res not in observed_responses and req in requests
            assert (reconciled[res]['operation_id'], reconciled[res]['status']) == (op, end['result'])
            assert (peers[req]['operationId'], peers[req]['action'], peers[req]['messageId']) == (op, 'QUERY_ADMIN_RECORD', res)
            check_exchange(link, end, peers[req], docs)
            r = receipts[res]
            assert (r['kind'], r['operation_id'], r['correlation']) == (kind, op, req)
            observed_requests.add(req)
            observed_responses.add(res)
            completed.add(req)
    same(requests, observed_requests, link + ' remote receipt origins')
    same(peers, completed, link + ' completed server origins')
    same((mid for mid, r in receipts.items() if r['kind'] == kind), observed_responses, link + ' verified receipt origins')
    return observed_responses


def verify(trace):
    dbs, plan = trace['databases'], trace['offers']
    platform, custody, admin = (dbs[s] for s in VOLUMES)
    offered = [plan['target']]
    for wave in plan['waves']:
        for n, e in enumerate(wave['events']):
            assert e['state'] == 'completed' and e['id'] == f"synthetic-{wave['seed']}-{n}"
            assert e['id'] == e['result']['clientOrderId'] and e['runId'] == trace['runId']
            offered.append(e['result'])
    ops = index(platform['operations'], 'id', 'persisted operation')
    orders = index(offered, 'clientOrderId', 'offered business')
    assert {identity: row['operationId'] for identity, row in orders.items()} == {
        op['client_order_id']: op['id'] for op in ops.values()}
    same(index(offered, 'operationId', 'manager result'), ops, 'operation IDs')
    creates = index((r for r in trace['peers']['platform'] if r.get('action') == 'CREATE_OPERATION'),
                    'correlationId', 'manager requests at platform')
    same(creates, [r['correlationId'] for r in offered], 'manager admissions')
    platform_docs = {r['version']: r['doc'] for r in platform['policies'] if r['integration_id'] == 'platform'}
    manager_receipts = index(platform['receipts'], 'message_id', 'platform receipts')
    for r in offered:
        # Only the downstream links rotate in this scenario; no manager setup retry has a corresponding activation.
        assert not r.get('preWriteStops'), 'unexpected manager setup retry on the fixed link'
        check_exchange('platform', r, creates[r['correlationId']], platform_docs)
        assert manager_receipts[r['correlationId']]['digest'] == r['requestHash']
    source = []
    for database, names in ((platform, ('history','facts','jobs')), (custody, ('history','inbox')),
                            (admin, ('snapshots','inbox'))):
        lookup = {name: index(database[name], 'operation_id', name) for name in names}
        for name, table in lookup.items():
            same(table, ops, name)
        source.append(lookup)
    groups = {name: grouped(platform[name], 'operation_id') for name in ('outbox','reconciliations','custody_snapshots')}
    effects = grouped(custody['entries'], 'operation_id')
    for name, table in {'effects': effects, **groups}.items():
        same(table, ops, name)
    for op, record in ops.items():
        local, remote, published = [{name: lookup[op] for name, lookup in s.items()} for s in source]
        entries = index(effects[op], 'kind', 'settlement effects')
        same(entries, ('CASH_DEBIT', 'ASSET_CREDIT'), 'economic postings')
        check_financial(record, local, {**remote, **entries}, {k: rows[op] for k, rows in groups.items()}, published)

    cash, position, _ = trace['startingBalance']
    final_cash, final_position, _ = trace['endingBalance']
    assert Decimal(final_cash) == Decimal(cash) - sum(Decimal(r['boleta']['grossAmount']) for r in ops.values())
    assert Decimal(final_position) == Decimal(position) + sum(Decimal(r['boleta']['quantity']) for r in ops.values())
    target = plan['target']['operationId']
    overlaps = {}
    accounted = set(creates)
    assert all(p['link'] in ('custody', 'administrator') for p in platform['absence_proofs'])
    for link, command, query in (('custodian','SUBMIT_INSTRUCTION','QUERY_INSTRUCTION'),
                                 ('administrator','REGISTER_OPERATION','QUERY_ADMIN_RECORD')):
        loss, = [r for r in plan['faults'] if r['link'] == link]
        rows = [r for r in platform[link + '_attempts'] if r['operation_id'] == target]
        assert [(r['action'], r['policy_version']) for r in rows] == [(command,1), (query,2)]
        first, recovery = rows
        assert first['code'] == 'TIMEOUT' and first['response_id'] is None
        assert recovery['response_policy_version'] == 2 and recovery['response_id'] == loss['recovered']['messageId']
        assert first['request_id'] == loss['witness']['requestMessageId'] and loss['concurrentConfirmations']
        # No second command may have reached the remote, including one missing from the local journal.
        requests = index(dbs[link]['receipts'], 'message_id', 'remote receipts')
        peers = trace['peers'][link]
        done = [p for p in peers if p.get('action') == command and p.get('responseBytes') is not None]
        grants = [r for r in platform['absence_proofs'] if r['operation_id'] == target]
        assert not grants and all(p['operationId'] != target for p in done)
        held, = [p for p in peers if p.get('event') == 'response-withheld']
        assert held == loss['witness'] and held['operationId'] == target
        timeout, = [c for c in trace['clients'] if c.get('correlationId') == first['request_id'] and c['result'] == 'FAILED']
        verify_held_request(link, trace, first, held, timeout)
        committed, finished = timestamp(held['committedBefore']), timestamp(first['finished_at'])
        overlap = {identity for identity, r in orders.items() if r['operationId'] != target and
                   committed <= timestamp(r['metrics']['connection']['admittedAt']) <=
                   timestamp(r['confirmedBefore']) < finished}
        assert overlap and overlap == set(loss['concurrentConfirmations'])
        assert timestamp(loss['startedBefore']) < committed < timestamp(held['activateAt']) < finished
        assert finished <= timestamp(loss['restartedAt']) <= timestamp(recovery['started_at'])
        overlaps[link] = sorted(overlap)
        ids = verify_deliveries(link, trace, ops, manager_receipts, first['request_id'])
        assert not ids.intersection(accounted)
        accounted.update(ids)
        assert requests[first['request_id']]['digest'] == first['request_hash']
        assert requests[recovery['request_id']]['digest'] == recovery['request_hash']
        docs = {r['version']: r['doc'] for r in dbs[link]['policies'] if r['integration_id'] == link}
        peer, = [p for p in peers if p.get('messageId') == recovery['response_id']]
        check_exchange(link, loss['recovered'], peer, docs)
        assert manager_receipts[recovery['response_id']]['digest'] == recovery['response_hash']
    same(manager_receipts, accounted, 'all platform receipt origins')
    return dict(result='PASSED', offered=len(offered), settled=len(ops), matched=len(ops),
                effectRows=len(custody['entries']), finalCash=final_cash, finalPosition=final_position,
                focusedOperation=target, concurrentConfirmations=overlaps, skipped=0)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path, help='new evidence directory, outside the checkout')
    parser.add_argument('--seed', type=int, default=8408)
    args = parser.parse_args()
    dest = args.output.resolve()
    if dest.is_relative_to(ROOT):
        parser.error('choose an output outside the checkout')
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    gate = Loaded('loaded', False)
    gate.seed, gate.dest = args.seed, dest
    gate.env.update(CAFI_CONNECTION_REGIME='new', CAFI_ADMINISTRATOR_IMAGE='cafi-administrator:s4-live')
    summary = dict(result='FAILED', runId=gate.project, source=source_state())
    try:
        with tempfile.TemporaryDirectory(prefix='cafi-s408-', dir='/tmp') as tmp:
            area = Path(tmp)
            gate.token = area / 'token'
            gate.token.write_text(token_hex(32))
            gate.token.chmod(0o600)
            try:
                summary.update(gate.exercise_loaded(area))
            finally:
                gate.compose('--profile', 'tools', 'down', '--volumes')
    except Exception as exc:
        summary.update(result='FAILED', problem=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        write(dest / 'result.json', summary)
    print(json.dumps(summary), flush=True)
