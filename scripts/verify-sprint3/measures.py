"""S3-07: validate layer measures emitted by the real services (no benchmark).

As a command, runs one REST and one SOAP cell with success and refusal, the
out-of-flow primitives and an induced expected/observed discrepancy. As a module,
provides the checks reused by the S3-08 integrated runner.
"""
import argparse
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/verify-migration'), str(ROOT), str(ROOT / 'deploy/platform')]
from c1.metrics import (CLOCK, MEASURES, PROCESS_FIELDS, REGIME, SCHEMA, SEGMENTS, SIZES, TCP_FIELDS,  # noqa: E402
                        TLS_FIELDS)

TLS = ('TLSv1.3', 'TLS_AES_256_GCM_SHA384')
GROUPS = ('X25519', 'X25519MLKEM768')
ECDSA, ML_DSA = 'ECDSA-P256-SHA256', 'ML-DSA-65'
SIGNATURES = {('jws', 'ECDSA'): ((ECDSA, 64),), ('jws', 'ML_DSA'): ((ML_DSA, 3309),),
              ('jws', 'DUAL'): ((ECDSA, 64), (ML_DSA, 3309)), ('wsse', 'ECDSA'): ((ECDSA, 64),)}
SPKI = {ECDSA: 91, ML_DSA: 1974}
PROFILES = {'jws-es256': 'ECDSA', 'jws-ml65': 'ML_DSA', 'jws-dual': 'DUAL'}
# Client worker → listener of the same link.
PAIRS = {'platform-custody': 'custodian', 'platform-administrator': 'administrator',
         'platform-reconciliation': 'administrator'}
LISTENERS = ('platform', 'custodian', 'administrator')


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def natural(value):
    return type(value) is int and value >= 0


def check(line, expected):
    """Return problems of one log line carrying ``metrics``; empty means valid."""
    problems = []

    def need(condition, what):
        if not condition:
            problems.append(what)
        return condition

    m = line.get('metrics')
    if not need(isinstance(m, dict), 'missing measures'):
        return problems
    need((m.get('schema'), m.get('clock')) == (SCHEMA, CLOCK), 'schema or clock')
    if not need(natural(m.get('totalNs')) and natural(m.get('threadCpuNs')), 'total or thread CPU'):
        return problems
    timings = m.get('timings') or {}
    need(set(timings) <= set(SEGMENTS), f'segment outside dictionary: {sorted(set(timings) - set(SEGMENTS))}')
    if need(all(isinstance(t, dict) and type(t.get('count')) is int and t['count'] > 0 and natural(t.get('ns'))
                for t in timings.values()), 'segment value'):
        need(sum(t['ns'] for t in timings.values()) <= m['totalNs'], 'exclusive segments exceed total')
    need(m['threadCpuNs'] <= m['totalNs'] + 2_000_000, 'thread CPU above wall time')
    sizes = m.get('sizes') or {}
    need(set(sizes) <= set(SIZES) and all(isinstance(v, list) and all(natural(n) for n in v) for v in sizes.values()),
         'size outside dictionary')
    connection = m.get('connection') or {}
    need(connection.get('regime') == REGIME and connection.get('role') in ('client', 'server')
         and natural(connection.get('localPort')) and natural(connection.get('peerPort')), 'connection witness')
    need((timings.get('tls.handshake') or {}).get('count') == 1, 'exactly one TLS handshake')
    tls = m.get('tls') or {}
    if need(set(tls) == {'handshake', 'final'} and all(
            isinstance(s, dict) and set(s) == set(TLS_FIELDS) and natural(s['bytesRead'])
            and natural(s['bytesWritten']) and s['bytesRead'] > 0 and s['bytesWritten'] > 0
            and (all(natural(s[k]) for k in TCP_FIELDS) if s['tcpInfo'] == 'kernel' else
                 s['tcpInfo'] == 'unavailable' and all(s[k] is None for k in TCP_FIELDS))
            for s in tls.values()), 'TLS byte/segment witness'):
        first, last = tls['handshake'], tls['final']
        need(first['tcpInfo'] == last['tcpInfo'], 'TCP_INFO availability changed within a connection')
        counted = [k for k in TLS_FIELDS if k != 'tcpInfo' and first[k] is not None]
        need(all(last[k] >= first[k] for k in counted), 'TLS counters decreased')
        need(first['tcpInfo'] == 'unavailable' or all(
            s['tcpBytesReceived'] >= s['bytesRead'] and s['tcpBytesAcked'] <= s['bytesWritten']
            for s in (first, last)), 'TLS bytes inconsistent with kernel TCP counters')
    process = m.get('process') or {}
    need(set(process) == set(PROCESS_FIELDS) and all(natural(v) for v in process.values())
         and process['pid'] > 0 and process['maxRssKiB'] > 0 and process['rssKiB'] > 0
         and process['exchanges'] >= 1 and process['uptimeNs'] >= m['totalNs'], 'process resources')

    group, wire, profile = expected['group'], expected['wire'], expected['profile']
    observed = m.get('observed') or {}
    need((observed.get('protocol'), observed.get('ciphersuite')) == TLS
         and str(observed.get('group')).upper() == group.upper(),
         f'observed TLS {observed.get("protocol")}/{observed.get("group")} differs from required {group}')
    policies = m.get('policy') or {}
    need(bool(policies) and all(p == dict(wireFormat=wire, signatureProfile=profile, version=1, tlsGroup=group)
                                for p in policies.values()), f'local policy differs from expected {wire}/{profile}')
    signatures = SIGNATURES[(wire, profile)]
    mechanisms = m.get('mechanisms') or {}
    refused = line.get('event') == 'exchange_refused'
    for direction in ('signed', 'verified'):
        items = mechanisms.get(direction, [])
        # Only successful verifications are recorded: an unsigned refusal may stop after the first DUAL
        # signature, so its list is a prefix of the profile order; everything else is whole profiles.
        partial = direction == 'verified' and refused and len(items) < len(signatures)
        need((partial or len(items) % len(signatures) == 0) and all(
            (i.get('algorithm'), i.get('signatureBytes')) == signatures[n % len(signatures)]
            and i.get('publicKeyBytes') == SPKI.get(i.get('algorithm')) for n, i in enumerate(items)),
            f'{direction} algorithms or widths differ from {profile}')
    if refused:
        need(not mechanisms.get('signed'), 'unsigned refusal carries a signature')
    if kind(line) == 'success':
        need(all(len(mechanisms.get(k, [])) == len(signatures) for k in ('signed', 'verified')),
             'success without exactly one signed request and one signed response')
    if 'requestBytes' in line:  # listener line: logged sizes are the measured bodies
        need(sizes.get('http.bodyReceived', [None])[0] == line['requestBytes']
             and sizes.get('http.bodySent', [None])[-1] == line['responseBytes'], 'logged bytes differ from bodies')
    return problems


def pair(client, server):
    """Both ends of one connection, measured independently, must agree."""
    c, s = client['metrics'], server['metrics']
    problems = []
    if (c['connection']['localPort'], c['connection']['peerPort']) != (
            s['connection']['peerPort'], s['connection']['localPort']):
        problems.append('connection ports do not pair')
    for stage in ('handshake', 'final'):
        if (c['tls'][stage]['bytesWritten'], s['tls'][stage]['bytesWritten']) != (
                s['tls'][stage]['bytesRead'], c['tls'][stage]['bytesRead']):
            problems.append(f'TLS {stage} bytes differ between ends')
    if (c['sizes'].get('http.bodySent', [None])[-1], s['sizes'].get('http.bodySent', [None])[-1]) != (
            s['sizes'].get('http.bodyReceived', [None])[0], c['sizes'].get('http.bodyReceived', [None])[-1]):
        problems.append('HTTP bodies differ between ends')
    width = [(i['algorithm'], i['signatureBytes']) for i in c['mechanisms'].get('signed', [])]
    if width != [(i['algorithm'], i['signatureBytes']) for i in s['mechanisms'].get('verified', [])]:
        problems.append('request signatures differ between ends')
    width = [(i['algorithm'], i['signatureBytes']) for i in s['mechanisms'].get('signed', [])]
    if width != [(i['algorithm'], i['signatureBytes']) for i in c['mechanisms'].get('verified', [])]:
        problems.append('response signatures differ between ends')
    return problems


def expectations(group, rest_profile, soap):
    rest = dict(group=group, wire='jws', profile=PROFILES[rest_profile])
    table = {name: rest for name in ('platform', 'custodian', 'platform-custody')}
    if soap:
        table.update({name: dict(group=group, wire='wsse', profile='ECDSA') for name in
                      ('administrator', 'platform-administrator', 'platform-reconciliation')})
    return table


def kind(line):
    if line.get('event') == 'exchange_refused':
        return 'refusal-unsigned'
    return 'refusal-signed' if line.get('status', 0) >= 400 or line.get('result') == 'FAILED' else 'success'


def evaluate(listeners, clients, table):
    """Validate every measured line of one cell and pair client attempts with listeners."""
    problems, records, pairs = [], [], 0
    for service, lines in listeners.items():
        for line in lines:
            if 'status' in line or line.get('event') == 'exchange_refused':
                records.append((service, 'listener', line))
    unmeasured = 0
    for line in clients:
        if not isinstance(line.get('metrics'), dict):
            unmeasured += 1  # e.g. preflight failures that never opened a connection; counted, not hidden
        if 'metrics' in line:
            records.append((line['service'], 'client', line))
    for service, role, line in records:
        label = f"{service}:{line.get('correlationId') or line.get('error')}"
        problems += [f'{label}: {p}' for p in check(line, table[service])]
    for service, role, line in records:
        if role != 'client' or not line.get('correlationId') or not isinstance(line.get('metrics'), dict):
            continue
        matches = [l for s, r, l in records if s == PAIRS[service] and r == 'listener'
                   and l.get('correlationId') == line['correlationId']]
        if len(matches) != 1:
            problems.append(f'{service}:{line["correlationId"]}: {len(matches)} listener records for attempt')
            continue
        try:
            problems += [f'{service}:{line["correlationId"]}: {p}' for p in pair(line, matches[0])]
        except (KeyError, TypeError, IndexError):
            problems.append(f'{service}:{line["correlationId"]}: incomplete pair witness')
        pairs += 1
    sources = {s.get('tcpInfo') for _, _, l in records if isinstance(l.get('metrics'), dict)
               for s in (l['metrics'].get('tls') or {}).values() if isinstance(s, dict)}
    if len(sources) > 1:
        problems.append(f'TCP_INFO availability differs between records: {sorted(map(str, sources))}')
    counts = {}
    for service, role, line in records:
        protocol = 'SOAP' if table[service]['wire'] == 'wsse' else 'REST'
        key = f'{protocol}/{role}/{kind(line)}'
        counts[key] = counts.get(key, 0) + 1
    counts['client/unmeasured'] = unmeasured
    return records, problems, pairs, counts


def summarize(line):
    """Sanitized selection: identifiers, mechanisms and measures only; never payloads."""
    m = line['metrics']
    keep = ('service', 'event', 'action', 'status', 'result', 'code', 'httpStatus', 'refusal', 'error',
            'operationId', 'messageId', 'correlationId', 'attemptId', 'policyVersion', 'requestBytes',
            'responseBytes')
    return {**{k: line[k] for k in keep if k in line},
            'measure': MEASURES.get(line.get('action')), 'metrics': m}


def probe(records, table):
    """Induce expected ≠ observed on a valid record; the run must be marked invalid."""
    service, _, line = next((s, r, l) for s, r, l in records if r == 'listener' and kind(l) == 'success')
    flipped = dict(table[service], group=GROUPS[1 - GROUPS.index(table[service]['group'])])
    missing = deepcopy(line)
    del missing['metrics']['tls']
    cases = {'expectedGroupFlipped': check(line, flipped), 'tlsWitnessRemoved': check(missing, table[service])}
    return {name: dict(valid=not found, problems=found) for name, found in cases.items()}


def measured(base):
    class Measured(base):
        def __init__(self, name):
            super().__init__(name)
            self.client_lines = []

        def once(self, *args, **kwargs):
            lines = super().once(*args, **kwargs)
            self.client_lines.extend(lines)
            return lines

        def listener_lines(self, services):
            return {service: [json.loads(line) for line in self.compose(
                'logs', '--no-log-prefix', service, capture=True).splitlines()] for service in services}
    return Measured


def build(_run=None):
    """Same images and tags as S3-05/06; a finite but longer limit for emulated amd64 hosts."""
    import subprocess
    for image in ('platform', 'custodian', 'administrator', 'peer'):
        dockerfile = f'deploy/{image}/Dockerfile' if image != 'peer' else 'scripts/verify-migration/Dockerfile'
        tag = f'cafi-{image}:migration' if image != 'peer' else 'cafi-migration-peer:v2'
        extra = ['--build-arg', 'PLATFORM_IMAGE=cafi-platform:migration'] if image in (
            'custodian', 'administrator') else []
        subprocess.run(['docker', 'build', '--platform', 'linux/amd64', '-t', tag, '-f', dockerfile, *extra, '.'],
                       cwd=ROOT, check=True, capture_output=True, timeout=3600)


def container(run, *command):
    return json.loads(run('docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--read-only',
                          '-e', 'PYTHONDONTWRITEBYTECODE=1', 'cafi-platform:migration', *command, capture=True))


def primitives(run, iterations):
    result = container(run, 'python', '-m', 'c1.metrics', 'primitives', '--iterations', str(iterations))
    sizes = {alg: {k: v for k, v in item.items() if not k.endswith('Ns')} for alg, item in result['algorithms'].items()}
    expected = {ECDSA: dict(publicKeySpkiBytes=91, publicKeyRawBytes=65, signatureWireBytes=[64]),
                ML_DSA: dict(publicKeySpkiBytes=1974, publicKeyRawBytes=1952, signatureWireBytes=[3309])}
    problems = [f'{alg}: sizes differ from specification' for alg, want in expected.items()
                if {k: sizes[alg][k] for k in want} != want]
    problems += [f'{alg}: {key} samples' for alg, item in result['algorithms'].items()
                 for key in ('keygenNs', 'signNs', 'verifyNs')
                 if len(item[key]) != iterations or not all(natural(v) and v > 0 for v in item[key])]
    return result, sizes, problems


def environment(run):
    images = {tag: run('docker', 'image', 'inspect', tag, '--format', '{{.Id}}', capture=True).strip()
              for tag in ('cafi-transport:s2-03', 'cafi-platform:migration', 'cafi-custodian:migration',
                          'cafi-administrator:migration', 'cafi-migration-peer:v2')}
    engine = run('docker', 'version', '--format', '{{.Server.Os}}/{{.Server.Arch}} {{.Server.Version}}',
                 capture=True).strip()
    return dict(host=f'{platform.system()} {platform.machine()}', hostPython=platform.python_version(),
                dockerEngine=engine, imagePlatform='linux/amd64', images=images)


def inputs(digest):
    own = sorted((ROOT / 'scripts/verify-sprint3').glob('*.py'))
    manifest = ''.join(f'{p.name} {sha256(p.read_bytes()).hexdigest()}\n' for p in own)
    return sha256((digest() + manifest).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--iterations', type=int, default=20)
    args = parser.parse_args()
    if not __debug__ or args.report.resolve().is_relative_to(ROOT) or not 1 <= args.iterations <= 1000:
        parser.error('enable assertions, place the report outside the checkout, iterations in [1, 1000]')
    rest = load('cafi_s3_rest', 'scripts/verify-sprint3-rest/verify.py')
    soap = load('cafi_s3_soap', 'scripts/verify-sprint3-soap/verify.py')
    run, digest = rest.run, rest.inputs_digest
    before = inputs(digest)
    build(run)
    report = dict(task='S3-07', revision=run('git', 'rev-parse', 'HEAD', capture=True).strip(),
                  treeDirty=bool(run('git', 'status', '--porcelain', capture=True).strip()),
                  inputsSHA256=before, environment=environment(run),
                  parameters=dict(cells=['C6-REST', 'C4-SOAP'], fixture='acceptance', primitiveIterations=args.iterations,
                                  seed=None, order='fixed', regime=REGIME, clock=CLOCK),
                  dictionary=container(run, 'python', '-m', 'c1.metrics', 'dictionary'), cells={})
    problems = []
    if report['dictionary']['segments'] != {k: list(v) for k, v in SEGMENTS.items()}:
        problems.append('runtime dictionary differs from checkout')
    report['primitives'], report['primitiveSizes'], found = primitives(run, args.iterations)
    problems += [f'primitives: {p}' for p in found]
    selections = {}
    for label, module, name, base_services in (('C6-REST', rest, 'C6', ('platform', 'custodian')),
                                               ('C4-SOAP', soap, 'C4', LISTENERS)):
        Cell = measured(module.RestCell if module is rest else module.SoapCell)
        cell = Cell(name)
        group = module.CASES[name][1] if module is rest else module.CASES[name]
        profile = module.CASES[name][0] if module is rest else 'jws-es256'
        table = expectations(group, profile, module is soap)

        def exercise(c, label=label, table=table, services=base_services):
            witness = c.progress()
            records, found, pairs, counts = evaluate(c.listener_lines(services), c.client_lines, table)
            protocols = {'REST'} if label.endswith('REST') else {'REST', 'SOAP'}
            for protocol in protocols:
                for wanted in ('success', 'refusal'):
                    if not any(k.startswith(f'{protocol}/') and wanted in k for k in counts):
                        found.append(f'{protocol}: no {wanted} sample')
            if not pairs:
                found.append('no client/listener pair measured')
            selections[label] = records
            packets = {s.get('tcpInfo') for _, _, l in records for s in l['metrics'].get('tls', {}).values()
                       if isinstance(s, dict)}
            report['cells'][label] = dict(runId=c.project, expected=table, tcpInfo=sorted(map(str, packets)), financial=witness.get('result') or
                                          witness.get('financial'), records=len(records), pairs=pairs, counts=counts,
                                          valid=not found, problems=found,
                                          sample=[summarize(l) for _, _, l in records])
            problems.extend(f'{label}: {p}' for p in found)
        cell.run(exercise)
    first = next(iter(selections))
    report['discrepancyProbe'] = probe(selections[first], report['cells'][first]['expected'])
    if any(v['valid'] for v in report['discrepancyProbe'].values()):
        problems.append('induced discrepancy was not detected')
    if inputs(digest) != before:
        problems.append('inputs changed during verification')
    packets = sorted({v for cell in report['cells'].values() for v in cell.get('tcpInfo', [])})
    report['limits'] = ['functional synthetic sample: no warm-up, sampling, load or emulated network; '
                        'no comparative statistics']
    if packets != ['kernel']:
        report['limits'].append('TCP segment counters unavailable: TCP_INFO truncated by amd64 user-mode emulation; '
                                'TLS bytes from OpenSSL BIOs remain measured on both ends')
    if report['environment']['host'].split()[-1] not in ('x86_64', 'AMD64'):
        report['limits'].append('amd64 images emulated on this host: absolute times are not reference timings')
    report.update(result='FAILED' if problems else 'PASSED', valid=not problems, problems=problems, skips=0)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(result=report['result'], problems=problems[:20],
                          cells={k: dict(valid=v['valid'], records=v['records'], pairs=v['pairs'], counts=v['counts'])
                                 for k, v in report['cells'].items()},
                          probe={k: v['valid'] for k, v in report['discrepancyProbe'].items()},
                          reportSHA256=sha256(args.report.read_bytes()).hexdigest())))
    return 1 if problems else 0


if __name__ == '__main__':
    raise SystemExit(main())
