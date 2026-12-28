DO $operation$
DECLARE
    target_audience text := current_setting('nexusauth.legacy_audience', true);
    target_client text := current_setting('nexusauth.legacy_client', true);
    target_user_text text := current_setting('nexusauth.legacy_user', true);
    cutoff_text text := current_setting('nexusauth.legacy_cutoff', true);
    operation_mode text := current_setting('nexusauth.legacy_mode', true);
    target_user uuid;
    cutoff timestamptz;
    refresh_count integer;
    consent_count integer;
    code_count integer;
    device_count integer;
BEGIN
    IF operation_mode IS NULL OR operation_mode NOT IN ('preview', 'apply')
       OR target_audience IS NULL OR target_audience = ''
       OR length(target_audience) > 256 OR target_audience ~ '[[:space:]]'
       OR target_client IS NULL OR btrim(target_client) <> target_client OR target_client = ''
       OR length(target_client) > 128
       OR target_user_text IS NULL
       OR target_user_text !~ '^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$'
       OR cutoff_text IS NULL
       OR cutoff_text !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
    THEN
        RAISE EXCEPTION 'Invalid or missing legacy audience operation parameters';
    END IF;

    target_user := target_user_text::uuid;
    cutoff := cutoff_text::timestamptz;
    IF target_user = '00000000-0000-0000-0000-000000000000'::uuid OR cutoff > clock_timestamp() THEN
        RAISE EXCEPTION 'Invalid legacy audience operation user or cutoff';
    END IF;

    PERFORM set_config('lock_timeout', '5s', true);
    LOCK TABLE nexusauth.api_resources, nexusauth.oauth_clients, nexusauth.users,
        nexusauth.authorization_codes, nexusauth.consent_grants, nexusauth.consent_requests,
        nexusauth.device_authorizations, nexusauth.refresh_tokens IN SHARE ROW EXCLUSIVE MODE;

    IF NOT EXISTS (SELECT 1 FROM nexusauth.api_resources WHERE audience = target_audience)
       OR NOT EXISTS (SELECT 1 FROM nexusauth.oauth_clients WHERE client_id = target_client)
       OR NOT EXISTS (SELECT 1 FROM nexusauth.users WHERE id = target_user)
    THEN
        RAISE EXCEPTION 'Selected resource, client, or user does not exist';
    END IF;

    IF EXISTS (
        SELECT 1 FROM nexusauth.consent_requests
        WHERE user_id = target_user AND status IN ('Pending', 'Approved')
          AND expires_at > clock_timestamp()
    ) THEN
        RAISE EXCEPTION 'Unexpired consent requests exist for the selected user';
    END IF;

    SELECT count(*) INTO refresh_count FROM nexusauth.refresh_tokens
    WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
      AND NOT is_revoked AND target_audience = ANY(regexp_split_to_array(btrim(scope), '[[:space:]]+'));
    SELECT count(*) INTO consent_count FROM nexusauth.consent_grants
    WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
      AND target_audience = ANY(regexp_split_to_array(btrim(scope_normalized), '[[:space:]]+'));
    SELECT count(*) INTO code_count FROM nexusauth.authorization_codes
    WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
      AND NOT is_used AND target_audience = ANY(regexp_split_to_array(btrim(scope), '[[:space:]]+'));
    SELECT count(*) INTO device_count FROM nexusauth.device_authorizations
    WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
      AND status = 'Approved' AND target_audience = ANY(regexp_split_to_array(btrim(scope), '[[:space:]]+'));

    RAISE NOTICE 'mode=%, refresh_tokens=%, consent_grants=%, authorization_codes=%, approved_device_authorizations=%',
        operation_mode, refresh_count, consent_count, code_count, device_count;

    IF operation_mode = 'apply' THEN
        UPDATE nexusauth.refresh_tokens SET is_revoked = true
        WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
          AND NOT is_revoked AND target_audience = ANY(regexp_split_to_array(btrim(scope), '[[:space:]]+'));
        DELETE FROM nexusauth.consent_grants
        WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
          AND target_audience = ANY(regexp_split_to_array(btrim(scope_normalized), '[[:space:]]+'));
        UPDATE nexusauth.authorization_codes SET is_used = true
        WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
          AND NOT is_used AND target_audience = ANY(regexp_split_to_array(btrim(scope), '[[:space:]]+'));
        UPDATE nexusauth.device_authorizations SET status = 'Denied'
        WHERE user_id = target_user AND client_id = target_client AND created_at < cutoff
          AND status = 'Approved' AND target_audience = ANY(regexp_split_to_array(btrim(scope), '[[:space:]]+'));
    END IF;
END
$operation$;
