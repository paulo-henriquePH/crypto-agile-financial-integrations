"""S3-08: one command for the Sprint 3 matrix, its measures and the C1 regression.

Nominal run: focused unit tests and vectors, C1–C6 REST and C1/C4 SOAP on real
services (fresh Compose project per cell, seeded order), the four SOAP PQ
compatibility blocks, measure validation per cell and link, and the S2-15
financial regression. ``--counterproof`` removes the observed TLS group witness
from one record of C1-REST and must exit non-zero.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import re
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import measures as M  # noqa: E402

RFC9964 = '8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf'
CELLS = [('REST', f'C{n}') for n in range(1, 7)] + [('SOAP', 'C1'), ('SOAP', 'C4')]
BLOCKED = {'C2': 'ML_DSA', 'C3': 'DUAL', 'C5': 'ML_DSA', 'C6': 'DUAL'}
LINKS = {'manager->platform': ('platform',),
         'platform->custodian': ('platform-custody', 'custodian'),
         'platform->administrator': ('platform-administrator', 'platform-reconciliation', 'administrator')}
UNIT = (('cafi-transport:s2-03', ('tests.c1.test_static_policy', 'tests.c1.test_boundary',
                                  'tests.c1.test_tls_groups', 'tests.c1.test_metrics')),
        ('cafi-migration-peer:v2', ('tests.c1.test_standard_signatures',)))
DUAL_CASES = {f'{kind}-{alg}' for kind in ('missing', 'invalid') for alg in (M.ECDSA, M.ML_DSA)}


def command(argv, timeout, **kwargs):
    try:
        out = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace',
                             stdin=subprocess.DEVNULL, timeout=timeout, **kwargs)
        return out.returncode, out.stdout, out.stderr
    except subprocess.TimeoutExpired:
        return 124, '', ''


def git_state():
    head = command(['git', 'rev-parse', 'HEAD'], 30)[1].strip()
    status = command(['git', 'status', '--porcelain=v1', '--untracked-files=all'], 30)[1]
    return dict(revision=head, treeDirty=bool(status.strip()), statusSHA256=sha256(status.encode()).hexdigest())


def unit_tests():
    results = []
    for image, modules in UNIT:
        argv = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none',
                '--mount', f'type=bind,source={ROOT},target=/work,readonly', '-w', '/work',
                '-e', 'PYTHONPATH=/work', '-e', 'PYTHONDONTWRITEBYTECODE=1', image,
                'python', '-B', '-m', 'unittest', *modules, '-v']
        started = monotonic()
        rc, out, err = command(argv, 1800)
        ran = re.search(r'Ran (\d+) tests?', err)
        ok = rc == 0 and ran and re.search(r'^OK$', err, re.M) and not re.search(r'skipped|expected failure', err, re.I)
        results.append(dict(image=image, modules=list(modules), exit=rc, tests=int(ran.group(1)) if ran else 0,
                            seconds=round(monotonic() - started, 1), result='PASSED' if ok else 'FAILED'))
    return results


def vectors(rfc):
    base = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--read-only',
            '-e', 'PYTHONDONTWRITEBYTECODE=1']
    image = 'cafi-migration-peer:v2'
    result = {}
    for name, extra, args in (('versions', [], ['versions']), ('contracts', [], ['contracts']),
                              ('officialRFC9964', ['--mount', f'type=bind,source={rfc},target=/rfc,readonly'],
                               ['official', '/rfc'])):
        rc, out, _ = command([*base, *extra, image, 'python', 'peer.py', *args], 300)
        result[name] = dict(exit=rc, output=json.loads(out) if rc == 0 else None)
    return result


def links(records, required):
    summary, problems = {}, []
    for link, services in LINKS.items():
        rows = [l['metrics'] for s, _, l in records if s in services and isinstance(l.get('metrics'), dict)]
        if not rows:
            if link in required:
                problems.append(f'{link}: no measured record')
            continue
        policies = {json.dumps(p, sort_keys=True) for m in rows for p in (m.get('policy') or {}).values()}
        summary[link] = dict(
            records=len(rows),
            observedGroups=sorted({str((m.get('observed') or {}).get('group')).upper() for m in rows}),
            policies=[json.loads(p) for p in sorted(policies)],
            algorithms=sorted({i['algorithm'] for m in rows for k in ('signed', 'verified')
                               for i in (m.get('mechanisms') or {}).get(k, [])}))
        if len(summary[link]['observedGroups']) != 1 or len(policies) != 1:
            problems.append(f'{link}: more than one effective regime')
    return summary, problems


def dual_witness(witness):
    negatives = witness['negatives']
    seen = {'manager requests': set(negatives['manager']['requests']),
            'manager responses': set(negatives['manager']['responses']),
            'custodian absent requests': set(negatives['custodianAbsent']['requests']),
            'custodian absent responses': set(negatives['custodianAbsent']['responses']),
            'custodian result responses': set(negatives['custodianResult']['responses']),
            'custodian submit': set(negatives['custodianSubmit']['rejected'])}
    return [f'DUAL: {where} lacks {sorted(DUAL_CASES - cases)}' for where, cases in seen.items()
            if not DUAL_CASES <= cases]


def run_cell(protocol, name, *, counterproof=False):
    rest = M.load('cafi_s3_rest', 'scripts/verify-sprint3-rest/verify.py')
    soap = M.load('cafi_s3_soap', 'scripts/verify-sprint3-soap/verify.py')
    cell = M.measured(rest.RestCell if protocol == 'REST' else soap.SoapCell)(name)
    group = rest.CASES[name][1] if protocol == 'REST' else soap.CASES[name]
    profile = rest.CASES[name][0] if protocol == 'REST' else 'jws-es256'
    table = M.expectations(group, profile, protocol == 'SOAP')
    services = ('platform', 'custodian') if protocol == 'REST' else M.LISTENERS
    required = ('manager->platform', 'platform->custodian') + (('platform->administrator',) if protocol == 'SOAP' else ())
    item = dict(protocol=protocol, cell=name, runId=cell.project, tlsGroup=group,
                restProfile=profile, soapProfile='wsse-es256' if protocol == 'SOAP' else None, result='FAILED')

    def exercise(c):
        started = monotonic()
        witness = c.progress()
        listeners = c.listener_lines(services)
        if counterproof:
            for line in listeners['platform']:
                if line.get('status', 500) < 400 and isinstance(line.get('metrics'), dict):
                    line['metrics']['observed'].pop('group')
                    break
        records, problems, pairs, counts = M.evaluate(listeners, c.client_lines, table)
        for kind_ in ('success', 'refusal'):
            for proto in ({'REST'} if protocol == 'REST' else {'REST', 'SOAP'}):
                if not any(k.startswith(proto + '/') and kind_ in k for k in counts):
                    problems.append(f'{proto}: no {kind_} measured')
        if not pairs:
            problems.append('no client/listener pair measured')
        summary, found = links(records, required)
        problems += found
        if protocol == 'REST' and profile == 'jws-dual':
            problems += dual_witness(witness)
        item.update(financial=witness.get('result') or witness.get('financial'), operationId=witness['operationId'],
                    links=summary, mixedFlow=protocol == 'SOAP' and profile != 'jws-es256',
                    measures=dict(valid=not problems, records=len(records), pairs=pairs, counts=counts,
                                  tcpInfo=sorted({str(s.get('tcpInfo')) for _, _, l in records
                                                  for s in ((l.get('metrics') or {}).get('tls') or {}).values()
                                                  if isinstance(s, dict)}),
                                  problems=problems),
                    witness=witness, seconds=round(monotonic() - started, 1),
                    result='PASSED' if not problems else 'FAILED')
    try:
        cell.run(exercise)
    except Exception as exc:  # conserve the failure for the cell; the run fails
        text = str(exc)  # keep both ends: the command and the traceback's final cause
        item.update(result='FAILED', error=f'{type(exc).__name__}: ' + (
            text if len(text) <= 1600 else f'{text[:400]} … {text[-1200:]}'))
    return item


def regression(directory):
    path = Path(directory) / 'cafi-s3-08-sprint2.json'
    started = monotonic()
    rc, out, err = command([sys.executable, '-B', 'scripts/verify-sprint2/verify.py', '--report', str(path)],
                           14400, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    report = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
    suites = {s['suite']: (s['exit'], s['result']) for s in report.get('scenarios', [])}
    ok = rc == 0 and report.get('result') == 'PASSED' and len(suites) == 7 and all(
        v == (0, 'PASSED') for v in suites.values())
    return dict(command='python3 -B scripts/verify-sprint2/verify.py --report <externo>', exit=rc,
                result='PASSED' if ok else 'FAILED', suites=suites, seconds=round(monotonic() - started, 1),
                reportSHA256=sha256(path.read_bytes()).hexdigest() if path.exists() else None,
                diagnostic=report.get('diagnostic'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--rfc9964', type=Path, help='RFC Editor plain text (nominal run)')
    parser.add_argument('--seed', type=int, help='cell order; random and recorded when omitted')
    parser.add_argument('--counterproof', action='store_true',
                        help='C1-REST with the observed group witness removed; must exit 1')
    args = parser.parse_args()
    if not __debug__ or args.report.resolve().is_relative_to(ROOT):
        parser.error('enable assertions and place the report outside the checkout')
    if not args.counterproof and (args.rfc9964 is None or
                                  sha256(args.rfc9964.read_bytes()).hexdigest() != RFC9964):
        parser.error('nominal run requires the official RFC 9964 text (SHA-256 checked)')
    rest = M.load('cafi_s3_rest', 'scripts/verify-sprint3-rest/verify.py')
    seed = args.seed if args.seed is not None else secrets.randbelow(2**31)
    order = [CELLS[0]] if args.counterproof else random.Random(seed).sample(CELLS, len(CELLS))
    before, digest = git_state(), M.inputs(rest.inputs_digest)
    started = monotonic()
    report = dict(task='S3-08', mode='counterproof' if args.counterproof else 'nominal', git=before,
                  inputsSHA256=digest, parameters=dict(seed=seed, order=[f'{c}-{p}' for p, c in order],
                                                       fixture='acceptance', regime=M.REGIME, clock=M.CLOCK,
                                                       composeCommandTimeoutSeconds=120,
                                                       regressionTimeoutSeconds=14400),
                  cells={}, blocked={}, result='FAILED', skips=0)
    problems = []
    try:
        M.build(rest.run)
        report['environment'] = M.environment(rest.run)
        if not args.counterproof:
            report['unitTests'] = unit_tests()
            problems += [f"unit {u['modules']}: {u['result']}" for u in report['unitTests'] if u['result'] != 'PASSED']
            report['vectors'] = vectors(args.rfc9964)
            problems += [f'vectors {k}: exit {v["exit"]}' for k, v in report['vectors'].items() if v['exit']]
            dictionary = M.container(rest.run, 'python', '-m', 'c1.metrics', 'dictionary')
            if dictionary['segments'] != {k: list(v) for k, v in M.SEGMENTS.items()}:
                problems.append('runtime measure dictionary differs from checkout')
            report['primitives'], report['primitiveSizes'], found = M.primitives(rest.run, 20)
            problems += [f'primitives: {p}' for p in found]
        for protocol, name in order:
            item = run_cell(protocol, name, counterproof=args.counterproof)
            report['cells'][f'{name}-{protocol}'] = item
            if item['result'] != 'PASSED':
                problems.append(f"{name}-{protocol}: {item.get('error') or item['measures']['problems'][:5]}")
        if not args.counterproof:
            soap_cells = [report['cells'].get(f'{c}-SOAP', {}) for c in ('C1', 'C4')]
            for name, profile in BLOCKED.items():
                witnesses = [c.get('witness', {}).get('draft') for c in soap_cells]
                observed = all(w and w.get('signxml') == 'URI not recognized' for w in witnesses)
                report['blocked'][f'{name}-SOAP'] = dict(
                    status='compatibility-blocked', profile=profile, measured=False, imputed=False,
                    reason='draft-eastlake-rfc9231bis-xmlsec-uris-11 ML-DSA URI: rejected by SignXML 5.3.1 '
                           'and refused by the WS-Security connector', witnessObservedInC1C4=observed)
                if not observed:
                    problems.append(f'{name}-SOAP: block witness missing')
            with TemporaryDirectory() as tmp:
                report['regression'] = regression(tmp)
            if report['regression']['result'] != 'PASSED':
                problems.append(f"C1 regression: {report['regression']}")
    except Exception as exc:
        problems.append(f'runner: {type(exc).__name__}: {str(exc)[:400]}')
    sources = {v for cell in report['cells'].values() for v in (cell.get('measures') or {}).get('tcpInfo', [])}
    if len(sources) > 1:
        problems.append(f'TCP_INFO availability differs between cells: {sorted(map(str, sources))}')
    report['limits'] = ['functional synthetic verification: no warm-up, sampling, load or emulated network; '
                        'no comparative statistics',
                        'SOAP ML_DSA/DUAL cells are compatibility-blocked, not measured nor imputed']
    if sources != {'kernel'}:
        report['limits'].append('TCP segment counters unavailable (TCP_INFO truncated by amd64 user-mode '
                                'emulation); TLS bytes from OpenSSL BIOs measured and paired on both ends')
    if (report.get('environment') or {}).get('host', 'x86_64').split()[-1] not in ('x86_64', 'AMD64'):
        report['limits'].append('amd64 images emulated on this host: absolute times are not reference timings')
    after = git_state()
    if after != before or M.inputs(rest.inputs_digest) != digest:
        problems.append('checkout or inputs changed during verification')
    report.update(gitAfter=after, seconds=round(monotonic() - started, 1), problems=problems,
                  result='FAILED' if problems else 'PASSED')
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps(dict(result=report['result'], mode=report['mode'], seed=seed,
                          cells={k: v['result'] for k, v in report['cells'].items()},
                          blocked=list(report['blocked']), problems=problems[:10], skips=0,
                          reportSHA256=sha256(args.report.read_bytes()).hexdigest())))
    return 0 if not problems else 1


if __name__ == '__main__':
    raise SystemExit(main())
