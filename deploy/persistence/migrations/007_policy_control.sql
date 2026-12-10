-- S4-02: independent operator-owned control data in each participant database.
-- No service grants: financial identities cannot mutate policy, keys or audit.
CREATE TABLE control_operators (
    actor catalog_id PRIMARY KEY,
    salt text NOT NULL CHECK (salt ~ '^[0-9a-f]{32,}$'),
    token_hash text NOT NULL CHECK (token_hash ~ '^[0-9a-f]{128}$'),
    enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE control_keys (
    key_id catalog_id PRIMARY KEY,
    spki text NOT NULL UNIQUE,
    record text NOT NULL,
    state text NOT NULL CHECK (state IN ('ACTIVE', 'VERIFY_ONLY', 'REVOKED'))
);
CREATE TABLE control_policies (
    integration_id catalog_id NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    previous_version integer NOT NULL CHECK (previous_version >= 0 AND previous_version < version),
    document text NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    state text NOT NULL CHECK (state IN ('PREPARED', 'SCHEDULED', 'ACTIVE', 'PREVIOUS_CLOSED')),
    PRIMARY KEY (integration_id, version)
);
CREATE TABLE control_acks (
    integration_id catalog_id NOT NULL,
    version integer NOT NULL,
    peer catalog_id NOT NULL,
    direction text NOT NULL CHECK (direction IN ('request', 'response')),
    digest text NOT NULL,
    at_utc text NOT NULL,
    PRIMARY KEY (integration_id, version, peer, direction),
    FOREIGN KEY (integration_id, version) REFERENCES control_policies
);
CREATE TABLE control_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at_utc text NOT NULL,
    actor text NOT NULL,
    command text NOT NULL,
    integration_id text NOT NULL,
    version integer,
    result text NOT NULL CHECK (result IN ('OK', 'DENIED', 'REJECTED')),
    detail text NOT NULL
);
CREATE TABLE control_resume_requests (
    integration_id catalog_id NOT NULL,
    attempt_id text NOT NULL CHECK (attempt_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    actor catalog_id NOT NULL REFERENCES control_operators(actor),
    requested_at text NOT NULL,
    PRIMARY KEY (integration_id, attempt_id)
);
CREATE FUNCTION control_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'immutable control record';
END $$;
CREATE TRIGGER control_no_policy_delete BEFORE DELETE ON control_policies
    FOR EACH ROW EXECUTE FUNCTION control_immutable();
CREATE TRIGGER control_no_policy_rewrite BEFORE UPDATE OF document, digest, version,
    previous_version, integration_id ON control_policies
    FOR EACH ROW EXECUTE FUNCTION control_immutable();
CREATE TRIGGER control_no_ack_change BEFORE UPDATE OR DELETE ON control_acks
    FOR EACH ROW EXECUTE FUNCTION control_immutable();
CREATE TRIGGER control_no_audit_change BEFORE UPDATE OR DELETE ON control_audit
    FOR EACH ROW EXECUTE FUNCTION control_immutable();
CREATE TRIGGER control_no_resume_change BEFORE UPDATE OR DELETE ON control_resume_requests
    FOR EACH ROW EXECUTE FUNCTION control_immutable();
CREATE FUNCTION control_state_forward() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'control_keys' THEN
        IF NEW.key_id <> OLD.key_id OR NEW.spki <> OLD.spki OR NEW.record <> OLD.record
           OR OLD.state = 'REVOKED'
           OR (OLD.state = 'VERIFY_ONLY' AND NEW.state <> 'REVOKED')
           OR (OLD.state = 'ACTIVE' AND NEW.state NOT IN ('VERIFY_ONLY', 'REVOKED')) THEN
            RAISE EXCEPTION 'key mutation is not monotonic';
        END IF;
    ELSIF (OLD.state = 'PREPARED' AND NEW.state <> 'SCHEDULED')
       OR (OLD.state = 'SCHEDULED' AND NEW.state <> 'ACTIVE')
       OR (OLD.state = 'ACTIVE' AND NEW.state <> 'PREVIOUS_CLOSED')
       OR OLD.state = 'PREVIOUS_CLOSED' THEN
        RAISE EXCEPTION 'policy state is not monotonic';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER control_key_forward BEFORE UPDATE ON control_keys
    FOR EACH ROW EXECUTE FUNCTION control_state_forward();
CREATE TRIGGER control_policy_forward BEFORE UPDATE OF state ON control_policies
    FOR EACH ROW EXECUTE FUNCTION control_state_forward();
-- Administrative tables are never writable by financial service roles.
GRANT SELECT ON control_operators TO control_operator;
GRANT SELECT,INSERT ON control_keys,control_policies,control_acks,control_audit
    TO control_operator;
GRANT INSERT ON control_resume_requests TO control_operator;
GRANT UPDATE (state) ON control_keys,control_policies TO control_operator;
GRANT USAGE ON SEQUENCE control_audit_id_seq TO control_operator;
