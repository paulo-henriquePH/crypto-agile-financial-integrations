-- Include the next scheduled activation in the same locked, time-stamped policy snapshot.
CREATE OR REPLACE FUNCTION public.resolve_link_policy(link text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    chosen control_policies%ROWTYPE;
    observed timestamptz;
    next_state text;
    rows jsonb;
    keys jsonb;
    emission_until timestamptz;
BEGIN
    IF link NOT IN ('platform','custodian','administrator') OR
       session_user NOT IN ('s4_' || link || '_client', 's4_' || link || '_server') THEN
        RAISE EXCEPTION 'policy reader scope';
    END IF;
    PERFORM 1 FROM control_policies WHERE integration_id=link ORDER BY version FOR UPDATE;
    observed := clock_timestamp();
    SELECT * INTO STRICT chosen FROM control_policies WHERE integration_id=link AND
        (state IN ('ACTIVE','PREVIOUS_CLOSED') OR
        (state='SCHEDULED' AND (document::jsonb->>'activateAt')::timestamptz <= observed))
        ORDER BY version DESC LIMIT 1;
    FOR next_state IN SELECT unnest(ARRAY['ACTIVE','PREVIOUS_CLOSED']) LOOP
        IF (next_state='ACTIVE' AND chosen.state='SCHEDULED') OR
           (next_state='PREVIOUS_CLOSED' AND chosen.version>1 AND chosen.state='ACTIVE'
            AND observed >= (chosen.document::jsonb->>'acceptPreviousUntil')::timestamptz) THEN
            UPDATE control_policies SET state=next_state
              WHERE integration_id=link AND version=chosen.version;
            INSERT INTO control_audit(at_utc,actor,command,integration_id,version,result,detail)
              VALUES (observed,session_user,'advance',link,chosen.version,'OK',next_state);
            chosen.state := next_state;
        END IF;
    END LOOP;
    SELECT jsonb_agg(jsonb_build_array(version,document,state) ORDER BY version)
      INTO rows FROM control_policies
      WHERE integration_id=link AND version IN (chosen.previous_version,chosen.version);
    SELECT jsonb_agg(record::jsonb || jsonb_build_object('state',state)) INTO keys
      FROM control_keys WHERE key_id IN (
        SELECT jsonb_array_elements_text(d.value->'trustedKeyIds') FROM
        control_policies p CROSS JOIN LATERAL jsonb_each(p.document::jsonb->'directions') d
        WHERE p.integration_id=link AND p.version IN (chosen.previous_version,chosen.version));
    SELECT min((document::jsonb->>'activateAt')::timestamptz)
      INTO emission_until FROM control_policies
      WHERE integration_id=link AND previous_version=chosen.version AND state='SCHEDULED';
    RETURN jsonb_build_object('policies',rows,'keys',keys,'now',observed,'emissionUntil',emission_until);
END $$;
REVOKE ALL ON FUNCTION resolve_link_policy(text) FROM PUBLIC;
