-- Re-runnable scrub after migration 0006 and the JWT-only cutover.
-- Retains service, URL path, method, status, timings and success. Pre-version logs also retain
-- extracted error metadata. Version 3 metadata is cleared along with its raw request.
-- Removes: query strings, headers, request/response bodies and error messages (they may hold the client secret,
-- install codes, launchCodes, Runtime/refresh tokens or api keys). Selects and prints no values. Rows written by
-- the current code (redaction_version = 2) are left as-is.
--   npx wrangler d1 execute stage-plugin-db --remote --file scripts/scrub-legacy-api-logs.sql
UPDATE external_api_calls SET
  error_code = COALESCE(error_code, CASE WHEN json_valid(response_body) THEN COALESCE(
    json_extract(response_body, '$.error.code'),
    CASE WHEN json_type(response_body, '$.error') = 'text' THEN json_extract(response_body, '$.error') END,
    json_extract(response_body, '$.Response.Error.Code')) END),
  trace_id = COALESCE(trace_id, CASE WHEN json_valid(response_body) THEN COALESCE(
    json_extract(response_body, '$.meta.traceId'), json_extract(response_body, '$.Response.Meta.TraceId')) END),
  request_url = CASE WHEN instr(request_url, '?') > 0 THEN substr(request_url, 1, instr(request_url, '?') - 1) || '?[REDACTED_LEGACY]' ELSE request_url END,
  request_headers = CASE WHEN request_headers IS NULL THEN NULL ELSE '[REDACTED_LEGACY]' END,
  request_body = CASE WHEN request_body IS NULL THEN NULL ELSE '[REDACTED_LEGACY]' END,
  response_headers = CASE WHEN response_headers IS NULL THEN NULL ELSE '[REDACTED_LEGACY]' END,
  response_body = CASE
    WHEN response_body IS NULL THEN NULL
    WHEN json_valid(response_body) THEN json_object(
      'legacyRedacted', json('true'),
      'succeeded', COALESCE(json_extract(response_body, '$.succeeded'), json_extract(response_body, '$.Response.Succeeded')),
      'error', json_object('code', COALESCE(
        json_extract(response_body, '$.error.code'),
        CASE WHEN json_type(response_body, '$.error') = 'text' THEN json_extract(response_body, '$.error') END,
        json_extract(response_body, '$.Response.Error.Code'))),
      'meta', json_object('traceId', COALESCE(json_extract(response_body, '$.meta.traceId'), json_extract(response_body, '$.Response.Meta.TraceId'))))
    ELSE '[REDACTED_LEGACY]' END,
  error_message = CASE WHEN error_message IS NULL THEN NULL ELSE '[REDACTED_LEGACY]' END,
  legacy_scrubbed_at = CURRENT_TIMESTAMP
WHERE redaction_version IS NULL AND legacy_scrubbed_at IS NULL;

UPDATE external_api_calls SET
  request_url = CASE WHEN instr(request_url, '?') > 0 THEN substr(request_url, 1, instr(request_url, '?') - 1) || '?[REDACTED_LEGACY]' ELSE request_url END,
  request_headers = NULL, request_body = NULL, response_headers = NULL, response_body = NULL,
  response_status_text = NULL, error_name = NULL, error_message = NULL, error_code = NULL, trace_id = NULL,
  legacy_scrubbed_at = CURRENT_TIMESTAMP
WHERE redaction_version = 3 AND legacy_scrubbed_at IS NULL;

-- Catch legacy session or rate-limit rows written between the migration and the cutover.
UPDATE runtime_refresh_tokens SET refresh_token_encrypted = NULL, status = 'ended', status_reason = 'JWT_LAUNCH_REQUIRED'
WHERE refresh_token_encrypted IS NOT NULL OR status = 'active';

UPDATE runtime_sessions SET
  header = NULL, payload = NULL, context_json = NULL, launch_code_hash = NULL,
  access_token_encrypted = NULL, refresh_token_encrypted = NULL,
  last_request_user_agent = NULL, status = 'expired', status_reason = 'JWT_LAUNCH_REQUIRED'
WHERE header IS NOT NULL OR payload IS NOT NULL OR context_json IS NOT NULL OR launch_code_hash IS NOT NULL
   OR access_token_encrypted IS NOT NULL OR refresh_token_encrypted IS NOT NULL OR last_request_user_agent IS NOT NULL
   OR status = 'active';

UPDATE rate_limits SET request_query = NULL, request_headers = NULL, request_user_agent = NULL, request_content_type = NULL
WHERE request_query IS NOT NULL OR request_headers IS NOT NULL OR request_user_agent IS NOT NULL OR request_content_type IS NOT NULL;
