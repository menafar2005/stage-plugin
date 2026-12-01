CREATE TABLE app_launch_secrets (
  extension_kind TEXT PRIMARY KEY NOT NULL
    CHECK (extension_kind IN ('link', 'custom_modal', 'custom_panel', 'json_modal', 'json_panel', 'settings')),
  secret_encrypted TEXT NOT NULL CHECK (length(secret_encrypted) > 0),
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) WITHOUT ROWID;
