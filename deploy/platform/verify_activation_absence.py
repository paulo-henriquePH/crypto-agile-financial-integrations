"""S4-08: recover an interrupted pre-write attempt through authenticated v2 absence."""
from datetime import datetime
import json
from pathlib import Path
from secrets import token_hex
import subprocess
import sys
import tempfile
from uuid import UUID

from verify_activation_recovery import Gate, ROOT, VOLUMES, db


sys.path.insert(0, str(ROOT / 'scripts/verify-sprint4'))
from financial_trace import local_request_evidence, signed_absence_expiry, timestamp


class Absence(Gate):
    prefix = 's408'

    def journal(self, table):
        return json.loads(self.sql(f"""
            SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM (
                SELECT id,action,request_id,correlation_id,response_id,authority_id,binding,policy_version,
                       response_binding,response_policy_version,recipient,instruction_version,
                       outcome,code,started_at,finished_at,
                       encode(sha256(request_wire),'hex') wire_hash,encode(business_digest,'hex') business_hash,
                       encode(sha256(response_wire),'hex') response_hash,
                       CASE WHEN outcome='NOT_FOUND' THEN encode(response_wire,'hex') END absence_wire
                FROM {table} WHERE operation_id='{self.operation}') a"""))

    def interrupt(self, link, service, table):
        helper = ROOT / 'tests/platform/interrupt_prepared.py'
        output = self.compose('run', '--rm', '-T', '--no-deps', '--volume', f'{helper}:/tmp/interrupt.py:ro',
                              '--entrypoint', 'python', service, '-B', '/tmp/interrupt.py', link, rc=78, capture=True)
        witness = json.loads(output.splitlines()[-1])
        assert witness['event'] == 'worker-exit-before-http-write' and witness['operationId'] == self.operation
        original, = self.journal(table)
        assert (original['binding'], original['policy_version'], original['outcome'], original['finished_at'],
                original['response_hash'], original['authority_id']) == ('v1', 1, None, None, None, None)
        assert original['request_id'] == original['correlation_id'] == witness['requestId']
        assert (original['wire_hash'], original['business_hash']) == (witness['wireHash'], witness['businessHash'])
        assert self.sql('SELECT count(*) FROM inbox', link) == '0'
        assert self.sql('SELECT count(*) FROM message_receipts', link) == '0'
        print(json.dumps(dict(link=link, project=self.project, original=original, **witness)), flush=True)
        return original

    def prove_reissue(self, table, link, old, command, query, success, activation, result):
        original, absence, replacement = self.journal(table)
        assert [a['action'] for a in (original, absence, replacement)] == [command, query, command]
        assert (original['outcome'], original['code'], original['response_id']) == ('RETRY', 'INTERRUPTED', None)
        assert all(original[k] == old[k] for k in old if k not in ('finished_at', 'code', 'outcome'))
        assert (absence['outcome'], replacement['outcome']) == ('NOT_FOUND', success)
        assert (original['authority_id'], absence['authority_id'], replacement['authority_id']) == (
            None, None, absence['response_id'])
        assert old['business_hash'] == replacement['business_hash'] and old['wire_hash'] != replacement['wire_hash']
        assert len({a['request_id'] for a in (original, absence, replacement)}) == 3
        for a in (absence, replacement):
            assert a['request_id'] == a['correlation_id'] and a['instruction_version'] == 1
            assert a['recipient'] == old['recipient'] and datetime.fromisoformat(a['started_at']) >= activation
            assert (a['binding'], a['policy_version'], a['response_binding'], a['response_policy_version']) == (
                'v2', 2, 'v2', 2)
            request, response = UUID(a['request_id']), UUID(a['response_id'])
            assert self.sql(f"SELECT encode(digest,'hex') FROM message_receipts WHERE message_id='{request}'", link) == a['wire_hash']
            receipt = json.loads(self.sql(f"""SELECT jsonb_build_array(encode(digest,'hex'),result)
                FROM message_receipts WHERE message_id='{response}'"""))
            assert receipt[0] == a['response_hash'] and receipt[1]['operationId'] == self.operation
            assert receipt[1]['requestMessageId'] == a['request_id']
            if a is absence:
                assert (receipt[1]['messageType'], receipt[1]['code'], receipt[1]['status']) == (
                    'ERROR', 'NOT_FOUND', 404 if link == 'custodian' else 400)
        grant = UUID(absence['response_id'])
        expiry = self.sql(f"""SELECT signed_expires_at FROM delivery_absence_proofs WHERE response_id='{grant}'
            AND operation_id='{self.operation}' AND query_attempt={absence['id']}
            AND request_id='{UUID(absence['request_id'])}' AND encode(response_digest,'hex')='{absence['response_hash']}'""")
        absence_row = dict(absence, operation_id=self.operation)
        verified_hash = self.sql(f"SELECT encode(digest,'hex') FROM message_receipts WHERE message_id='{grant}'")
        assert signed_absence_expiry(link, absence_row, verified_hash) == timestamp(expiry)
        evidence = dict(replacement, operation_id=self.operation, request_hash=replacement['wire_hash'])
        assert local_request_evidence(evidence, result, received=True, expires=timestamp(expiry)) == 'written'
        assert self.sql(f"SELECT count(*) FROM {table} WHERE authority_id='{grant}'") == '1'
        assert self.sql(f"""SELECT attempts,absence_id IS NULL FROM outbox WHERE
            operation_id='{self.operation}' AND message_type='{command}'""") == '2|t'
        assert self.sql(f"SELECT count(*) FROM message_receipts WHERE message_id='{UUID(old['request_id'])}'", link) == '0'
        assert self.sql(f"""SELECT encode(digest,'hex') FROM inbox WHERE operation_id='{self.operation}'
            AND instruction_version=1 AND message_type='{command}'""", link) == old['business_hash']
        print(json.dumps(dict(link=link, operationId=self.operation, activateAt=activation.isoformat(),
                              attempts=[{k:v for k,v in a.items() if k != 'absence_wire'}
                                        for a in (original, absence, replacement)], grantUses=1, signedExpiresAt=expiry,
                              requestWrite=result['requestWrite'])), flush=True)

    def recover(self, link, service, table, command, query, success):
        old = self.interrupt(link, service, table)
        before = datetime.fromisoformat(self.sql('SELECT clock_timestamp()'))
        activation = self.activate(link)
        assert datetime.fromisoformat(old['started_at']) <= before < activation
        self.wait(lambda: datetime.fromisoformat(self.sql('SELECT clock_timestamp()')) >= activation, timeout=35)
        stopped = self.once(service=service, expected=(1,))[-1]
        assert stopped['attemptId'] == old['id'] and stopped['code'] == 'INTERRUPTED'
        assert stopped['deliveryStatus'] == 'UNKNOWN'
        self.wait(lambda: self.sql(f"""SELECT next_attempt_at<=now() FROM outbox WHERE
            operation_id='{self.operation}' AND message_type='{command}'""") == 't')
        missing = self.once(service=service, expected=(0,))[-1]
        assert missing['result'] == 'NOT_FOUND'
        self.verify_link(link, missing)
        assert self.sql(f"""SELECT absence_id FROM outbox WHERE operation_id='{self.operation}'
            AND message_type='{command}'""") == missing['messageId']
        assert self.sql('SELECT count(*) FROM inbox', link) == '0'
        result = self.once(service=service, expected=(0,))[-1]
        assert result['result'] == success
        self.verify_link(link, result)
        self.prove_reissue(table, link, old, command, query, success, activation, result)

    def run(self):
        base = ROOT / 'tests/platform'
        overlay = self.token.parent / 'write-observer.json'
        services = {service: dict(entrypoint=['python', '-B', '/tmp/loaded_worker.py', link],
                                  volumes=[f'{base}/loaded_worker.py:/tmp/loaded_worker.py:ro',
                                           f'{base}/write_witness.py:/repo/tests/platform/write_witness.py:ro',
                                           f'{base}/setup_refusal.py:/repo/tests/platform/setup_refusal.py:ro'])
                    for link, service in [('custodian', 'worker'), ('administrator', 'administrator-worker')]}
        overlay.write_text(json.dumps(dict(services=services)))
        self.composed += ['-f', str(overlay)]
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'db')
        db.migrate(self.project)
        self.compose('exec', '-T', 'db', 'sh', '/opt/provision-runner.sh')
        self.runner('init', 'acceptance')
        for init, link in zip(('manager-identity-init', 'identity', 'administrator-identity-init'), VOLUMES):
            self.compose('run', '--rm', '-T', init)
            for side in ('client', 'server'):
                subprocess.run(self.lab('bootstrap', link, side), check=True, timeout=30)
        self.compose('up', '-d', '--wait', '--wait-timeout', '90', 'platform', 'custodian', 'administrator')
        self.operation = str(UUID(self.manager_exchange((1, 1), 'create')['operationId']))
        self.recover('custodian', 'worker', 'custody_attempts', 'SUBMIT_INSTRUCTION', 'QUERY_INSTRUCTION', 'RECEIVED')
        self.remote_terminal()
        assert self.poll()[-1]['result'] == 'PROJECTED'
        self.recover('administrator', 'administrator-worker', 'administrator_attempts', 'REGISTER_OPERATION',
                     'QUERY_ADMIN_RECORD', 'CONFIRMED')
        self.effects()


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    gate = Absence('absence', False)
    gate.env.update(CAFI_CONNECTION_REGIME='new', CAFI_ADMINISTRATOR_IMAGE='cafi-administrator:s4-live')
    with tempfile.TemporaryDirectory(prefix='cafi-s408-', dir='/tmp') as tmp:
        gate.token = Path(tmp) / 'token'
        gate.token.write_text(token_hex(32))
        gate.token.chmod(0o600)
        print('scenario', gate.project, flush=True)
        try:
            gate.run()
        finally:
            gate.compose('--profile', 'tools', 'down', '--volumes')
    print('PASS S4-08 pre-write interruption, verified v2 absence and single-use reissue on REST and SOAP; 0 skips')
