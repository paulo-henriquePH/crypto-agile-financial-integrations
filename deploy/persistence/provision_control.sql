-- Dedicated database login; token-based actor authentication remains separate.
-- Only the trusted lab initializer reads this password; never print it.
SELECT 'CREATE ROLE control_operator LOGIN'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='control_operator') \gexec
DO $$
BEGIN
    EXECUTE format('ALTER ROLE control_operator PASSWORD %L',
        pg_read_file('/credentials/control_operator/password'));
END $$;
