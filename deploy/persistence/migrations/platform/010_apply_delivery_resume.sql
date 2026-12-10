-- The financial worker can consume only a request issued by an authenticated
-- operator for the attempt that actually blocked this outbox.
CREATE TABLE applied_delivery_resumes (
    integration_id catalog_id NOT NULL,
    attempt_id text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (integration_id,attempt_id),
    FOREIGN KEY (integration_id,attempt_id) REFERENCES control_resume_requests
);
CREATE FUNCTION apply_delivery_resumes(link text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    changed integer := 0;
    pending record;
BEGIN
    IF session_user <> 'platform' OR link NOT IN ('custodian','administrator') THEN
        RAISE EXCEPTION 'invalid resume consumer';
    END IF;
    FOR pending IN
        SELECT q.operation_id,q.recipient,q.message_type,r.attempt_id
        FROM control_resume_requests r
        JOIN (
            SELECT id,operation_id,recipient FROM custody_attempts
              WHERE link='custodian' AND outcome='BLOCKED'
            UNION ALL SELECT id,operation_id,recipient FROM administrator_attempts
              WHERE link='administrator' AND outcome='BLOCKED'
        ) a ON a.id::text=r.attempt_id
        JOIN operations o ON o.id=a.operation_id
        JOIN outbox q ON q.operation_id=a.operation_id AND q.recipient=a.recipient
        WHERE r.integration_id=link AND q.instruction_version=1
          AND ((link='custodian' AND q.message_type='SUBMIT_INSTRUCTION'
                AND o.delivery_status='BLOCKED' AND NOT EXISTS (
                    SELECT FROM custody_attempts n WHERE n.operation_id=q.operation_id
                    AND n.recipient=q.recipient AND n.id>a.id))
            OR (link='administrator' AND q.message_type='REGISTER_OPERATION'
                AND q.administrator_status='BLOCKED' AND NOT EXISTS (
                    SELECT FROM administrator_attempts n WHERE n.operation_id=q.operation_id
                    AND n.recipient=q.recipient AND n.id>a.id)))
          AND NOT EXISTS (SELECT FROM applied_delivery_resumes x WHERE
                          (x.integration_id,x.attempt_id)=(r.integration_id,r.attempt_id))
        FOR UPDATE OF q SKIP LOCKED
    LOOP
        INSERT INTO applied_delivery_resumes(integration_id,attempt_id)
            VALUES (link,pending.attempt_id) ON CONFLICT DO NOTHING;
        IF FOUND THEN
            UPDATE outbox SET absence_id=NULL,absence_expires_at=NULL,recovery_failures=0,
                next_attempt_at=clock_timestamp(),
                administrator_status=CASE WHEN link='administrator' THEN 'UNKNOWN' ELSE administrator_status END
              WHERE operation_id=pending.operation_id AND recipient=pending.recipient AND
                    message_type=pending.message_type AND instruction_version=1;
            IF link='custodian' THEN
                UPDATE operations SET delivery_status='UNKNOWN',updated_at=clock_timestamp()
                  WHERE id=pending.operation_id;
            END IF;
            changed := changed+1;
        END IF;
    END LOOP;
    RETURN changed;
END $$;
REVOKE ALL ON FUNCTION apply_delivery_resumes(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION apply_delivery_resumes(text) TO platform;
