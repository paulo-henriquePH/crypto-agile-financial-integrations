"""Validate S4-05 focused fixtures or an independently collected S4-08 financial trace."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
from time import monotonic_ns, sleep
from uuid import UUID, uuid5


KINDS = ('offered', 'sent', 'attempt', 'admitted', 'receipt', 'debit', 'credit',
         'history', 'snapshot', 'reconciliation')
REQUIRED = {
    'offered': ('operationId', 'at', 'dueMs', 'lagMs', 'generatorMiss'),
    'sent': ('operationId', 'attemptId', 'messageId', 'at'),
    'attempt': ('operationId', 'attemptId', 'messageId', 'policyVersion', 'at'),
    'admitted': ('operationId', 'attemptId', 'messageId', 'connectionId', 'policyVersion',
                 'link', 'direction', 'tlsClientGroup', 'tlsServerGroup', 'at'),
    'receipt': ('operationId', 'attemptId', 'messageId', 'requestMessageId', 'at', 'result'),
    'debit': ('operationId', 'effectId', 'at'),
    'credit': ('operationId', 'effectId', 'at'),
    'history': ('operationId', 'sequence', 'state', 'at'),
    'snapshot': ('operationId', 'state', 'at'),
    'reconciliation': ('operationId', 'status', 'at'),
}
LINKS = ('manager->platform', 'platform->custodian', 'platform->administrator')


def identifier(run_id, kind, n):
    return str(uuid5(UUID('5e7bea1a-fbc6-4e41-916c-cdf5a93218d1'), f'{run_id}:{kind}:{n}'))


def schedule(run_id, count, interval_ms, activate_ms, drain_ms):
    if not run_id or count < 2 or interval_ms <= 0 or activate_ms <= 0 or drain_ms <= 0:
        raise ValueError('runId, count>=2, positive interval/activation/drain required')
    if activate_ms >= (count - 1) * interval_ms:
        raise ValueError('activation must be inside offered traffic')
    return dict(schema='cafi-s4-05-schedule/1', runId=run_id, case='synthetic-continuity',
                intervalMs=interval_ms, activateMs=activate_ms, drainMs=drain_ms,
                operations=[dict(operationId=identifier(run_id, 'operation', n),
                                 logicalId=identifier(run_id, 'logical', n),
                                 dueMs=n * interval_ms, link=LINKS[n % len(LINKS)])
                            for n in range(count)])


def reconcile(plan, rows):
    """Fail closed: every expected operation and each observation must be witnessed."""
    problems = []
    if plan.get('schema') != 'cafi-s4-05-schedule/1':
        problems.append('invalid schedule schema')
    ops = plan.get('operations', [])
    if not ops:
        problems.append('empty schedule: no planned operations')
    expected = {o['operationId']: o for o in ops}
    if len(expected) != len(ops):
        problems.append('duplicate planned operationId')
    grouped = defaultdict(lambda: defaultdict(list))
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            problems.append(f'row {index}: not an object')
            continue
        kind = row.get('kind')
        op = row.get('operationId')
        if row.get('runId') != plan.get('runId') or kind not in KINDS or op not in expected:
            problems.append(f'row {index}: unexpected run/kind/operation')
            continue
        missing = [key for key in REQUIRED[kind] if row.get(key) is None or row.get(key) == '']
        if missing:
            problems.append(f'{op}: {kind} missing witness {",".join(missing)}')
            continue
        if not isinstance(row['at'], int) or isinstance(row['at'], bool) or row['at'] < 0:
            problems.append(f'{op}: {kind} invalid at')
            continue
        grouped[op][kind].append(row)
    horizon = (ops[-1]['dueMs'] if ops else 0) + plan.get('drainMs', 0)
    for op, spec in expected.items():
        events = grouped[op]
        for kind in KINDS:
            n = len(events[kind])
            if n != 1:
                problems.append(f'{op}: {kind} expected 1 observed {n}')
        for kind in KINDS:
            for row in events[kind]:
                if row['at'] > horizon:
                    problems.append(f'{op}: {kind} after drain deadline')
        if events['offered']:
            offered = events['offered'][0]
            if (type(offered['dueMs']) is not int or type(offered['lagMs']) is not int or
                    offered['dueMs'] != spec['dueMs'] or
                    offered['lagMs'] != offered['at'] - spec['dueMs'] or offered['lagMs'] < 0):
                problems.append(f'{op}: offered timing inconsistent')
            if type(offered['generatorMiss']) is not bool or offered['generatorMiss']:
                problems.append(f'{op}: generator missed deadline')
        attempts = events['attempt']
        if len(attempts) == 1:
            witness = attempts[0]
            for kind in ('sent', 'admitted', 'receipt'):
                for row in events[kind]:
                    if (row['attemptId'], row['messageId']) != (witness['attemptId'], witness['messageId']):
                        problems.append(f'{op}: {kind} attempt/message mismatch')
            for kind in ('sent', 'admitted', 'receipt'):
                for row in events[kind]:
                    if row['at'] < witness['at'] and kind != 'sent':
                        problems.append(f'{op}: {kind} before persisted attempt')
        if events['receipt'] and events['receipt'][0]['requestMessageId'] != events['receipt'][0]['messageId']:
            problems.append(f'{op}: receipt correlation mismatch')
        if events['admitted'] and attempts:
            admission = events['admitted'][0]
            if admission['policyVersion'] != attempts[0]['policyVersion']:
                problems.append(f'{op}: admission policy mismatch')
            if admission['link'] != spec['link'] or admission['direction'] != 'request':
                problems.append(f'{op}: admission link/direction mismatch')
            if admission['tlsClientGroup'] != admission['tlsServerGroup']:
                problems.append(f'{op}: TLS endpoints disagree')
            if admission['at'] >= plan['activateMs'] and admission['policyVersion'] != 'target':
                problems.append(f'{op}: old policy admitted after activation')
        if events['sent'] and events['offered'] and events['sent'][0]['at'] < events['offered'][0]['at']:
            problems.append(f'{op}: sent before offered')
        if events['receipt'] and events['admitted'] and events['receipt'][0]['at'] < events['admitted'][0]['at']:
            problems.append(f'{op}: receipt before admission')
        for kind in ('debit', 'credit'):
            if events[kind] and events[kind][0]['effectId'] != op:
                problems.append(f'{op}: {kind} effect identity mismatch')
        if events['history'] and (events['history'][0]['sequence'] != 1 or events['history'][0]['state'] != 'SETTLED'):
            problems.append(f'{op}: invalid ordered terminal history')
        if events['snapshot'] and events['snapshot'][0]['state'] != 'SETTLED':
            problems.append(f'{op}: nonterminal snapshot')
        if events['reconciliation'] and events['reconciliation'][0]['status'] != 'MATCHED':
            problems.append(f'{op}: reconciliation not MATCHED')
        if events['receipt'] and events['receipt'][0]['result'] != 'SETTLED':
            problems.append(f'{op}: receipt not SETTLED')
    # Global ID collisions (including attempts sharing one message across operations).
    for kind, key in (('attempt', 'attemptId'), ('attempt', 'messageId')):
        counts = Counter(row[key] for per_op in grouped.values() for row in per_op[kind])
        for value, n in counts.items():
            if n > 1:
                problems.append(f'{kind}: {key} {value} reused {n} times')
    return dict(result='PASSED' if not problems else 'FAILED',
                offered=len(ops), observed=sum(len(v['offered']) for v in grouped.values()),
                problems=sorted(set(problems)), skips=0,
                qualification='preparatory oracle; not S4-08')


def read_trace(path):
    with path.open(encoding='utf-8') as stream:
        return [json.loads(line) for line in stream if line.strip()]


def emit(plan, max_lag_ms):
    """Pace arrivals regardless of outcomes; adapter consumes JSONL stdout."""
    if max_lag_ms < 0:
        raise ValueError('max lag must be nonnegative')
    origin = monotonic_ns()
    for op in plan['operations']:
        due = op['dueMs']
        remaining = (origin + due * 1_000_000 - monotonic_ns()) / 1_000_000_000
        if remaining > 0:
            sleep(remaining)
        elapsed = max(due, (monotonic_ns() - origin + 999_999) // 1_000_000)
        lag = elapsed - due
        print(json.dumps(dict(kind='offered', runId=plan['runId'], operationId=op['operationId'],
                              at=elapsed, dueMs=due, lagMs=lag,
                              generatorMiss=lag > max_lag_ms)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    generate = sub.add_parser('schedule')
    generate.add_argument('--run-id', required=True)
    generate.add_argument('--count', type=int, default=9)
    generate.add_argument('--interval-ms', type=int, default=100)
    generate.add_argument('--activate-ms', type=int, default=350)
    generate.add_argument('--drain-ms', type=int, default=1000)
    check = sub.add_parser('reconcile')
    check.add_argument('--schedule', type=Path, required=True)
    check.add_argument('--trace', type=Path, required=True)
    financial = sub.add_parser('financial', help='reconcile a complete S4-08 observation from a dedicated project')
    financial.add_argument('--trace', type=Path, required=True)
    financial.add_argument('--counterproof', action='store_true', help='remove a real TLS witness from a passing trace')
    pacing = sub.add_parser('emit', help='pace offered events to stdout; no network adapter')
    pacing.add_argument('--schedule', type=Path, required=True)
    pacing.add_argument('--max-lag-ms', type=int, required=True)
    args = parser.parse_args()
    try:
        if args.command == 'schedule':
            result = schedule(args.run_id, args.count, args.interval_ms, args.activate_ms, args.drain_ms)
        elif args.command == 'emit':
            emit(json.loads(args.schedule.read_text(encoding='utf-8')), args.max_lag_ms)
            return 0
        elif args.command == 'financial':
            import financial_trace
            trace = json.loads(args.trace.read_text(encoding='utf-8'))
            result = financial_trace.counterproof(trace) if args.counterproof else financial_trace.reconcile(trace)
        else:
            result = reconcile(json.loads(args.schedule.read_text(encoding='utf-8')), read_trace(args.trace))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'invalid input: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return int(result.get('result') == 'FAILED')


if __name__ == '__main__':
    sys.exit(main())
