CREATE TABLE app_launch_uses (
  jti_hash TEXT PRIMARY KEY NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_app_launch_uses_expires ON app_launch_uses (expires_at);

CREATE TABLE app_launch_sessions (
  session_id_hash TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('link', 'custom_modal', 'custom_panel', 'settings')),
  context_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_app_launch_sessions_expires ON app_launch_sessions (expires_at);

-- Retire obsolete launch credentials while retaining the legacy session metadata and installations.
UPDATE runtime_refresh_tokens SET refresh_token_encrypted = NULL, status = 'ended', status_reason = 'JWT_LAUNCH_REQUIRED';
UPDATE runtime_sessions SET
  header = NULL, payload = NULL, context_json = NULL, launch_code_hash = NULL,
  access_token_encrypted = NULL, refresh_token_encrypted = NULL,
  last_request_user_agent = NULL, status = 'expired', status_reason = 'JWT_LAUNCH_REQUIRED';

UPDATE rate_limits SET request_query = NULL, request_headers = NULL, request_user_agent = NULL, request_content_type = NULL;

-- Version 3 stored unredacted requests; version 2 redacts both directions.
UPDATE external_api_calls SET
  request_url = CASE WHEN instr(request_url, '?') > 0 THEN substr(request_url, 1, instr(request_url, '?') - 1) || '?[REDACTED_LEGACY]' ELSE request_url END,
  request_headers = NULL, request_body = NULL, response_headers = NULL, response_body = NULL,
  response_status_text = NULL, error_name = NULL, error_message = NULL, error_code = NULL, trace_id = NULL,
  legacy_scrubbed_at = CURRENT_TIMESTAMP
WHERE redaction_version = 3 AND legacy_scrubbed_at IS NULL;
