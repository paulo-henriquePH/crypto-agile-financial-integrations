"""S4-08 isolated control failures with normal, authenticated query clients."""
import argparse
import base64
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'deploy/platform'))
SCOPE = ('GESTORA-ALFA', 'FUNDO-ALFA')


def until(at, offset=0):
    sleep(max(0, (at - datetime.now(UTC)).total_seconds() + offset))


def capture_manager(operation):
    from c1.financial_transport import client_session
    from c1.transport import receive_response_wire, send_request
    from services.platform.messages import CREDENTIAL, SECRET, boundary, envelope
    out = boundary(False)
    route = out.route('QUERY_OPERATION', operation)
    with client_session(CREDENTIAL, 'manager', 'platform.cafi.test', 4, 10) as session:
        query = send_request(session, out, route, envelope(out.policy, 'QUERY_OPERATION', {}, operation),
                             SECRET, lookup=lambda _: SCOPE)
        status, message, wire = receive_response_wire(
            session, lambda a, received: boundary(True, admission=a, received=received), route, query)
        admission = session.link.last_admission
        assert status == 404 and message['payload']['code'] == 'NOT_FOUND'
        assert query.message == message['protected']['requestMessageId'] and admission.policy_version == 1
        return dict(admittedAt=admission.admitted_at.isoformat(), operation=operation,
                    expiresAt=message['protected']['expiresAt'],
                    peerSpki=base64.b64encode(session.peer_spki).decode(), wire=base64.b64encode(wire).decode())


def check_archive(action):
    # Recheck the *already verified* signature and its local key grant, without replaying a financial request.
    from types import SimpleNamespace
    from c1 import ecdsa_wire, live_policy
    from c1.runtime import ECDSA
    from c1.security import utc
    from c1.standard import StandardBoundary
    archived = json.loads(Path('/sample').read_bytes())
    wire = base64.b64decode(archived['wire'], validate=True)
    admitted_at = datetime.fromisoformat(archived['admittedAt'])
    peer = SimpleNamespace(peer_spki=base64.b64decode(archived['peerSpki'], validate=True))
    decision = live_policy.resolve(Path('/identity'), 'platform', True)
    if action == 'closed-archive':
        now = datetime.now(UTC)
        expires = utc(archived['expiresAt'])
        assert decision.state == 'PREVIOUS_CLOSED' and now >= decision.previous_until
        assert [direction.version for direction in decision.accepted] == [2]
        assert now > expires + timedelta(seconds=decision.skew_seconds)
        return dict(sampleSha256=sha256(wire).hexdigest(), state=decision.state, accepted=[2],
                    expiresAt=expires.isoformat(), skewSeconds=decision.skew_seconds,
                    observedAt=now.isoformat(), windowUntil=decision.previous_until.isoformat())
    revoked = action == 'deny-archive'
    current, old = decision.accepted
    assert current.version == 2 and old.version == 1
    b = StandardBoundary(old, decision.keys)
    parsed, protected, _ = b.parse_wire(wire, b.route('QUERY_OPERATION', archived['operation']))
    b._direction_time(protected, b.clock())
    b.check_previous(decision, protected, admitted_at=admitted_at)
    alg, kid, raw = parsed.signatures[0]
    key = decision.keys[kid]
    assert alg == ECDSA and b.crypto.verify(alg, key.spki, parsed.inputs[0], ecdsa_wire.to_der(b.crypto, raw))
    assert key.state == ('REVOKED' if revoked else 'VERIFY_ONLY')
    try:
        b._verify(parsed, peer, b.clock())
    except ValueError as exc:
        if not revoked or str(exc) != 'inactive key':
            raise
    else:
        assert not revoked, 'revoked historical signature still trusted'
    return dict(sampleSha256=sha256(wire).hexdigest(), keyId=kid, keyState=key.state,
                issuedAt=utc(protected['issuedAt']).isoformat(), windowUntil=decision.previous_until.isoformat(),
                observedAt=b.clock().isoformat(), archivedSignatureValid=True, oldKeyAuthorized=not revoked)


def custody_client(action, operation, activation):
    import socket
    from c1.runtime import http
    from c1.transport import AdmissionRefused
    from services.platform.custody import Client
    client = Client(Path('/identity'), exchange_timeout=8)
    if action == 'lag':
        assert client.out.policy.version == 2 and client.out.policy.tls_group == 'X25519MLKEM768'
        with patch.object(socket, 'create_connection', wraps=socket.create_connection) as opens:
            try:
                client.exchange(operation, None, lambda _: SCOPE)
            except http.TLSFailure as exc:
                assert exc.detail['stage'] == 'handshake' and opens.call_count == 1
                return dict(phase='handshake', requested='X25519MLKEM768', connects=opens.call_count,
                            sslError=exc.detail['sslError'], reason=exc.detail.get('reason'))
            raise AssertionError('incompatible peer accepted the connection')
    with client.connection() as session:
        route, wire, ctx = client.prepare(session, operation, None, lambda _: SCOPE)
        reply = client.send_verified(session, route, wire, ctx)
        assert reply.status == 404 and reply.content['payload']['code'] == 'NOT_FOUND'
        assert session.link.last_admission.policy_version == 1 and session.observation['group'].upper() == 'X25519'
        print(json.dumps(dict(oldQuery=ctx.message, connection=session.link.connection_id)), flush=True)
        until(datetime.fromisoformat(activation), .2)
        try:
            session.link.admit(None)
        except AdmissionRefused as exc:
            return dict(phase='local-admission', connection=session.link.connection_id, reason=str(exc))
        raise AssertionError('old financial session admitted another query')


def operator(action, link, side):
    from c1.control import Control
    from policy_lab import ACTOR, database, db_connection, matrix_document
    with db_connection('control_operator', database(link, side)) as conn:
        ctl = Control(conn, actor=ACTOR, token=Path('/token').read_text().strip(), placeholders='%s')
        if action == 'revoke':
            _, kid = ctl.resolve(link, 'response', 'PLATFORM').accepted[1].signers[0]
            ctl.revoke(kid)
            return dict(revoked=kid)
        at = (datetime.now(UTC) + timedelta(seconds=40)).isoformat()
        doc = matrix_document(link, 'C4', at, 2, 1)
        try:
            ctl.prepare(doc)
        except ValueError as exc:
            assert str(exc) == 'trusted bilateral probe unavailable'
        else:
            raise AssertionError('unprepared operator accepted without a verifier')
        try:
            ctl.schedule(link, 2)
        except ValueError as exc:
            assert str(exc) == 'not prepared'
        else:
            raise AssertionError('unproved policy scheduled')
        return dict(prepare='trusted bilateral probe unavailable', schedule='not prepared')


def node(action, link, side, value):
    if action in ('rejected', 'revoke'):
        result = operator(action, link, side)
    elif action == 'capture':
        result = capture_manager(value)
    elif action in ('verify-archive', 'deny-archive', 'closed-archive'):
        result = check_archive(action)
    elif action in ('old-session', 'lag'):
        result = custody_client(action, str(uuid4()), value)
    elif action == 'resolve':
        from c1.live_policy import resolve
        decision = resolve(Path('/identity'), link)
        result = dict(version=decision.emission.version, state=decision.state)
    else:
        raise ValueError('unknown control check')
    print(json.dumps(result), flush=True)


def node_command(gate, action, link='custodian', side='client', value='-', sample=None):
    from verify_activation_recovery import db, IMAGE, VOLUMES
    project = db.project(gate.project)
    volume = VOLUMES[link][side == 'server']
    args = ['docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', project + '_default',
            '-v', f'{ROOT}:/work:ro', '-w', '/work', '-e', 'PYTHONPATH=/work']
    if action in ('rejected', 'revoke'):
        args += ['-v', f'{project}_control_operator_key:/credentials/control_operator:ro',
                 '-v', f'{gate.token}:/token:ro']
    else:
        args += ['--user', '999:999', '-e', 'CAFI_LIVE_POLICY=1', '-v', f'{project}_{volume}:/identity:ro']
    if sample:
        args += ['-v', f'{sample}:/sample:ro']
    return args + [IMAGE, 'python', '-B', 'scripts/verify-sprint4/control_edges.py', 'node', action, link, side, value]


def run_node(gate, action, *args, **kwargs):
    proc = subprocess.run(node_command(gate, action, *args, **kwargs), text=True, capture_output=True, timeout=45)
    if proc.returncode:
        raise RuntimeError(f'{action}: {proc.stderr[-2000:]}')
    result = json.loads(proc.stdout)
    if action != 'capture':
        print(json.dumps(dict(action=action, observation=result)), flush=True)
    return result


TABLES = {'platform': ('operations', 'operation_events', 'outbox', 'message_receipts', 'reconciliation_results'),
          'custodian': ('inbox', 'message_receipts', 'instruction_events', 'settlement_entries',
                        'settlement_cash', 'settlement_positions'),
          'administrator': ('inbox', 'message_receipts', 'operation_snapshots')}


def fingerprints(gate):
    observed = {}
    for db, tables in TABLES.items():
        parts = [f"(SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)),'[]') FROM {table} t)"
                 for table in tables]
        data = gate.sql('SELECT jsonb_build_array(' + ','.join(parts) + ')::text', db)
        observed[db] = dict(rows={table: len(rows) for table, rows in zip(tables, json.loads(data), strict=True)},
                            sha256=sha256(data.encode()).hexdigest())
    return observed


def assert_state(gate, link, database, expected):
    actual = gate.sql(f"SELECT state FROM control_policies WHERE integration_id='{link}' AND version=2", database)
    assert actual == expected, (link, database, actual, expected)


def restart(gate):
    gate.compose('restart', 'db')
    gate.compose('up', '-d', '--wait', '--wait-timeout', '75', 'db')
    gate.compose('restart', 'platform', 'custodian')
    gate.compose('up', '-d', '--wait', '--wait-timeout', '60', 'platform', 'custodian')


def exercise(gate):
    from matrix_policy import MatrixPolicies, first_line, probe_process
    from verify_activation_recovery import db
    gate.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db')
    db.migrate(gate.project)
    gate.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
    gate.runner('init', 'acceptance')
    for service in ('manager-identity-init', 'identity'):
        gate.compose('run', '--rm', '-T', service)
    group = MatrixPolicies(gate, 'C1', 'C4')
    rotation = MatrixPolicies(gate, 'C1', 'C1', rotate=True)
    group.catalog.mkdir(mode=0o700)
    now = datetime.fromisoformat(gate.sql('SELECT clock_timestamp()'))
    for policies, link in ((group, 'custodian'), (rotation, 'platform')):
        ends = [(link, 'client'), (link, 'server')]
        policies.each(ends, 'keygen')
        policies.each(ends, 'bootstrap', now)
    gate.compose('up', '-d', '--wait', '--wait-timeout', '90', 'platform', 'custodian')
    before = fingerprints(gate)
    run_node(gate, 'rejected')
    assert gate.sql("SELECT count(*) FROM control_acks WHERE integration_id='custodian' AND version=2") == '0'
    assert gate.sql("SELECT count(*) FROM control_policies WHERE integration_id='custodian' AND version=2") == '0'
    assert gate.sql("SELECT string_agg(command,',' ORDER BY command) FROM control_audit "
                    "WHERE integration_id='custodian' AND version=2 AND result='REJECTED'") == 'prepare,schedule'
    assert run_node(gate, 'resolve')['version'] == 1 and before == fingerprints(gate)
    print(json.dumps(dict(case='prepare rejected', sameFinancialState=before)), flush=True)
    at = datetime.fromisoformat(gate.sql('SELECT clock_timestamp()')) + timedelta(seconds=90)
    for policies, link in ((group, 'custodian'), (rotation, 'platform')):
        digest = policies.prove(link, at)
        for dbname in (('platform', 'custodian') if link == 'custodian' else ('platform',)):
            assert_state(gate, link, dbname, 'PREPARED')
            assert gate.sql(f"SELECT count(*) FROM control_acks WHERE integration_id='{link}' AND digest='{digest}'",
                            dbname) == '4'
    restart(gate)
    for link, database in [('platform', 'platform'), ('custodian', 'platform'), ('custodian', 'custodian')]:
        assert_state(gate, link, database, 'PREPARED')
    group.each([('custodian', 'client')], 'schedule')
    rotation.each([('platform', 'client')], 'schedule')
    restart(gate)
    assert_state(gate, 'platform', 'platform', 'SCHEDULED')
    assert_state(gate, 'custodian', 'platform', 'SCHEDULED')
    assert_state(gate, 'custodian', 'custodian', 'PREPARED')
    assert run_node(gate, 'resolve', side='server')['version'] == 1
    assert datetime.now(UTC) < at - timedelta(seconds=20), 'restart consumed the pre-activation observation period'
    until(at, -18)
    captured = run_node(gate, 'capture', 'platform', value=str(uuid4()))
    sample = gate.token.parent / 'sample.json'
    sample.write_text(json.dumps(captured))
    sample.chmod(0o644)
    with probe_process(node_command(gate, 'old-session', value=at.isoformat())) as old:
        admitted = json.loads(first_line(old, 15))
        assert admitted['oldQuery']
        before = fingerprints(gate)
        outcome = json.loads(old.communicate(timeout=20)[0])
        assert old.returncode == 0 and outcome['connection'] == admitted['connection']
        print(json.dumps(dict(oldSession=admitted, refusal=outcome)), flush=True)
    assert run_node(gate, 'resolve')['version'] == 2
    assert run_node(gate, 'resolve', side='server')['version'] == 1
    run_node(gate, 'lag')
    assert before == fingerprints(gate)
    allowed = run_node(gate, 'verify-archive', 'platform', sample=sample)
    run_node(gate, 'revoke', 'platform')
    denied = run_node(gate, 'deny-archive', 'platform', sample=sample)
    restart(gate)
    assert_state(gate, 'platform', 'platform', 'ACTIVE')
    assert_state(gate, 'custodian', 'platform', 'ACTIVE')
    assert_state(gate, 'custodian', 'custodian', 'PREPARED')
    assert run_node(gate, 'resolve', side='server')['version'] == 1
    run_node(gate, 'lag')
    after = run_node(gate, 'deny-archive', 'platform', sample=sample)
    assert allowed['sampleSha256'] == denied['sampleSha256'] == after['sampleSha256']
    until(datetime.fromisoformat(allowed['windowUntil']), .1)
    closed = run_node(gate, 'closed-archive', 'platform', sample=sample)
    assert closed['sampleSha256'] == allowed['sampleSha256']
    assert_state(gate, 'platform', 'platform', 'PREVIOUS_CLOSED')
    assert before == fingerprints(gate)
    print(json.dumps(dict(case='lag, old channel and revocation', activateAt=at.isoformat(),
                          sameFinancialState=before, statesAfterRestart=['PREPARED', 'SCHEDULED', 'ACTIVE'])), flush=True)


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    if sys.argv[1:2] == ['node']:
        return node(*sys.argv[2:])
    argparse.ArgumentParser(description=__doc__).parse_args()
    from verify_activation_recovery import Gate
    gate = Gate('control-edges', False)
    gate.env.update(CAFI_CONNECTION_REGIME='persistent', CAFI_ADMINISTRATOR_IMAGE='cafi-administrator:s4-live')
    with TemporaryDirectory(prefix='cafi-edges-', dir='/tmp') as tmp:
        gate.token = Path(tmp) / 'token'
        gate.token.write_text(token_hex(32))
        gate.token.chmod(0o600)
        print('scenario', gate.project, flush=True)
        try:
            exercise(gate)
        finally:
            gate.compose('--profile', 'tools', 'down', '--volumes')
    print('PASS isolated control edges; 0 skips')


if __name__ == '__main__':
    main()
