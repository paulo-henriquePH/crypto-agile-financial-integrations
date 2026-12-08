-- 007 is reserved for the administrative policy migration (S4-02).
-- No backfill from the v1 envelope extractor: legacy attempts keep their
-- original bytes and NULL metadata until independently verified.
ALTER TABLE custody_attempts
    ADD COLUMN integration_id text,
    ADD COLUMN direction text CHECK (direction IN ('request','response')),
    ADD COLUMN binding text CHECK (binding IN ('v1','v2')),
    ADD COLUMN policy_version integer CHECK (policy_version > 0),
    ADD COLUMN business_digest bytea CHECK (business_digest IS NULL OR octet_length(business_digest)=32),
    ADD COLUMN request_wire bytea,
    ADD COLUMN response_wire bytea CHECK (response_wire IS NULL OR response_id IS NOT NULL),
    ADD COLUMN response_binding text CHECK (response_binding IN ('v1','v2')),
    ADD COLUMN response_policy_version integer CHECK (response_policy_version > 0),
    ADD COLUMN correlation_id uuid,
    ADD CHECK ((integration_id IS NULL AND direction IS NULL AND binding IS NULL
                AND policy_version IS NULL AND business_digest IS NULL)
               OR (integration_id IS NOT NULL AND direction IS NOT NULL AND binding IS NOT NULL
                   AND policy_version IS NOT NULL AND business_digest IS NOT NULL)),
    ADD CHECK (request_wire IS NULL OR request_id IS NOT NULL),
    ADD CHECK ((response_wire IS NULL AND response_binding IS NULL AND response_policy_version IS NULL)
               OR (response_wire IS NOT NULL AND response_binding IS NOT NULL
                   AND response_policy_version IS NOT NULL AND finished_at IS NOT NULL));
ALTER TABLE administrator_attempts
    ADD COLUMN integration_id text,
    ADD COLUMN direction text CHECK (direction IN ('request','response')),
    ADD COLUMN binding text CHECK (binding IN ('v1','v2')),
    ADD COLUMN policy_version integer CHECK (policy_version > 0),
    ADD COLUMN business_digest bytea CHECK (business_digest IS NULL OR octet_length(business_digest)=32),
    ADD COLUMN request_wire bytea,
    ADD COLUMN response_wire bytea CHECK (response_wire IS NULL OR response_id IS NOT NULL),
    ADD COLUMN response_binding text CHECK (response_binding IN ('v1','v2')),
    ADD COLUMN response_policy_version integer CHECK (response_policy_version > 0),
    ADD COLUMN correlation_id uuid,
    ADD CHECK ((integration_id IS NULL AND direction IS NULL AND binding IS NULL
                AND policy_version IS NULL AND business_digest IS NULL)
               OR (integration_id IS NOT NULL AND direction IS NOT NULL AND binding IS NOT NULL
                   AND policy_version IS NOT NULL AND business_digest IS NOT NULL)),
    ADD CHECK (request_wire IS NULL OR request_id IS NOT NULL),
    ADD CHECK ((response_wire IS NULL AND response_binding IS NULL AND response_policy_version IS NULL)
               OR (response_wire IS NOT NULL AND response_binding IS NOT NULL
                   AND response_policy_version IS NOT NULL AND finished_at IS NOT NULL));

-- One authenticated absence witness per verified response. Its signed deadline
-- is copied from the already verified protected content, not an API argument.
CREATE TABLE delivery_absence_proofs (
    response_id uuid PRIMARY KEY REFERENCES message_receipts(message_id),
    link text NOT NULL CHECK (link IN ('custody','administrator')),
    query_attempt bigint NOT NULL,
    request_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    recipient catalog_id NOT NULL,
    response_digest bytea NOT NULL CHECK (octet_length(response_digest)=32),
    signed_expires_at timestamptz NOT NULL,
    UNIQUE (link,query_attempt)
);
GRANT SELECT,INSERT ON delivery_absence_proofs TO platform;

-- Even a privileged UPDATE via the application role cannot rewrite a prepared
-- request or change the policy snapshot after the first preparation.
CREATE FUNCTION delivery_attempt_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.integration_id IS NOT NULL AND OLD.finished_at IS NOT NULL
       AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'finished versioned delivery attempt is immutable';
    END IF;
    IF OLD.request_id IS NOT NULL AND
       (NEW.request_id,NEW.prepared_envelope,NEW.request_wire,NEW.integration_id,
        NEW.direction,NEW.binding,NEW.policy_version,NEW.business_digest,NEW.correlation_id)
       IS DISTINCT FROM
       (OLD.request_id,OLD.prepared_envelope,OLD.request_wire,OLD.integration_id,
        OLD.direction,OLD.binding,OLD.policy_version,OLD.business_digest,OLD.correlation_id)
    THEN
        RAISE EXCEPTION 'prepared delivery attempt is immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER custody_attempt_immutable BEFORE UPDATE ON custody_attempts
    FOR EACH ROW EXECUTE FUNCTION delivery_attempt_immutable();
CREATE TRIGGER administrator_attempt_immutable BEFORE UPDATE ON administrator_attempts
    FOR EACH ROW EXECUTE FUNCTION delivery_attempt_immutable();
GRANT UPDATE (integration_id,direction,binding,policy_version,business_digest,request_wire,
              correlation_id,response_wire,response_binding,response_policy_version)
    ON custody_attempts,administrator_attempts TO platform;
