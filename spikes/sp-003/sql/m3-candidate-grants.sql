-- CANDIDATE for M3 (Checkpoint A, A9). Runs after the M2 grants. psql variables: runtime, maintenance.
GRANT SELECT, INSERT, UPDATE ON identity.sessions, identity.refresh_tokens, identity.authentication_lockouts, identity.rejection_counts TO :"runtime";
GRANT SELECT, INSERT, UPDATE, DELETE ON identity.familiar_devices TO :"runtime";
GRANT DELETE ON identity.sessions, identity.familiar_devices, identity.rejection_counts TO :"maintenance";
GRANT SELECT (session_id, idle_expires_at) ON identity.sessions TO :"maintenance";
GRANT SELECT (device_id, expires_at) ON identity.familiar_devices TO :"maintenance";
GRANT SELECT (event_type, scope, minute) ON identity.rejection_counts TO :"maintenance";
