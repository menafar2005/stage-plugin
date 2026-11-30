ALTER TABLE extension_events ADD COLUMN response_body TEXT;

-- Large API log bodies can exceed D1's row limit even though the call succeeded.
CREATE TABLE external_api_call_body_parts (
  call_id INTEGER NOT NULL REFERENCES external_api_calls(id) ON DELETE CASCADE,
  body_kind TEXT NOT NULL CHECK (body_kind IN ('request', 'response')),
  part_index INTEGER NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY (call_id, body_kind, part_index)
) WITHOUT ROWID;
