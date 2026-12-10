"""Check single-use operator resume on both delivery queues of a disposable db."""

from uuid import uuid4

from verify_custody import db


def check(scenario):
    actor = 'resume-check'

    def sql(text, role='postgres'):
        return db.query(scenario, role, 'platform', text)

    sql("INSERT INTO control_operators VALUES ('resume-check',repeat('ab',16),repeat('ab',64),true)")
    for link, command, recipient, table in (
        ('custodian', 'SUBMIT_INSTRUCTION', 'C', 'custody_attempts'),
        ('administrator', 'REGISTER_OPERATION', 'A', 'administrator_attempts'),
    ):
        op = uuid4()
        status = 'NULL' if link == 'custodian' else "'BLOCKED'"
        attempt = int(
            sql(
                f"""BEGIN;
            INSERT INTO operations(id,manager_id,boleta,digest,delivery_status)
              VALUES ('{op}','GESTORA-ALFA',jsonb_build_object('clientOrderId','{op}'),sha256('test'::bytea),'BLOCKED');
            INSERT INTO outbox(operation_id,recipient,message_type,instruction_version,payload,administrator_status,attempts)
              VALUES ('{op}','{recipient}','{command}',1,'{{}}',{status},1);
            INSERT INTO {table}(operation_id,recipient,action,outcome,finished_at)
              VALUES ('{op}','{recipient}','{command}','BLOCKED',now()) RETURNING id;
            COMMIT;"""
            )
        )
        sql(f"INSERT INTO control_resume_requests VALUES ('{link}','{attempt}','{actor}',now())")
        assert sql(f"SELECT apply_delivery_resumes('{link}')", 'platform') == '1'
        assert sql(f"SELECT apply_delivery_resumes('{link}')", 'platform') == '0'
        state = sql(
            f"""SELECT CASE WHEN '{link}'='custodian' THEN o.delivery_status ELSE q.administrator_status END,
              q.attempts,q.absence_id IS NULL FROM operations o JOIN outbox q ON q.operation_id=o.id WHERE o.id='{op}'"""
        )
        assert state == 'UNKNOWN|1|t'
        print(link, 'BLOCKED -> UNKNOWN once, zero resend grants')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    scenario = 's407-resume-' + uuid4().hex[:8]
    try:
        db.up(scenario)
        check(scenario)
    finally:
        db.down(scenario)
