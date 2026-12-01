# testAuth · Didar Marketplace

The `stage-plugin` Cloudflare Worker serves the testAuth extensions for Didar staging. The D1 database
is `stage-plugin-db`. Register these paths on the Worker's HTTPS origin in Developer Hub.

| Destination | Entry path | Method | Result |
|---|---|---|---|
| Link | `/didar/link` | GET | Opens the Hello DIDAR page in a tab |
| Custom modal | `/didar/custom-modal` | GET | Opens the Hello DIDAR iframe |
| Custom panel | `/didar/custom-panel` | GET | Opens the custom panel iframe |
| App Settings | `/didar/settings` | GET | Opens the `hello app setting` iframe |
| JSON modal | `/didar/json-modal` | POST | Validates the form against [its schema](didar/json-modal.schema.json) and saves an event |
| JSON panel | `/didar/json-panel` | POST | Returns the signed business's stats using [the panel structure](didar/json-panel.structure.json) |

## JWT launch

- Send `token`, `userId`, `companyId`, `id` and `target` in the query. Extension calls also send
  `location`, `resource`, `view` and `selectedIds`. Encode `selectedIds` as a JSON array of strings
  with URL query encoding. A record ID can contain commas or Unicode. Settings omit these four
  fields and use the public app ID as the runtime ID.
- The Worker verifies the HS256 signature and the exact JWT type `app-launch+jwt`, issuer
  `Didar.Marketplace.AppLaunch`, configured client audience, and purpose `app_launch`. It checks
  the required claim types and reads the app and runtime IDs from the verified JWT. Optional
  app and runtime bindings can restrict those IDs. `exp` is enforced as sent.
  The allowance for clock skew on `iat` and `nbf` is 5 seconds.
- The Worker matches each required query field against the signed identity and context. Locations
  2, 4, 6, 8 use `details`; 1, 3, 5, 7, 9 use `list`. The app obtains user and business IDs from
  the verified JWT. The old runtime launch, token exchange and refresh endpoints are unused.
- Page launches set a random, HttpOnly, Secure, SameSite=None, Partitioned session cookie and
  redirect with HTTP 303 to the same path with only `?session=1`. The session expires 30 minutes
  after creation. Reloads use the local session and recheck any configured ID restrictions. The link
  has its own cookie. The iframe cookie represents the most recently launched iframe destination
  in that browser partition. `GET /didar/session` reads that iframe session's context and absolute
  expiry. If the browser blocks partitioned cookies, the iframe cannot resume the local session.
- JSON destinations accept a direct JSON object with `Content-Type: application/json`. The Worker
  verifies `body_sha256` against the SHA-256 of the exact UTF-8 body before parsing and validating
  it. A change to whitespace or key order invalidates the hash. Use a JSON body for the panel as
  well, for example `{}`, signed over those exact bytes. CORS allows `POST` and `Content-Type`
  from the configured Didar origin. Accepted modal and panel events retain the original request body
  and the exact JSON response text in `extension_events.payload`
  and `extension_events.response_body`.
- Page session creation and accepted JSON operations atomically claim the hash of `jti` and write
  their event in D1. Replay before expiry returns 409. A token that expires before the write returns
  401. An invalid JWT, context, body or form never consumes the launch ID. A failed D1 batch rolls
  back the claim and the event. The Worker performs no
  automatic retry. The daily cron clears expired sessions and replay rows.

## Configuration

`src/config.ts` defines `DIDAR_ORIGIN`, `DIDAR_APP_URL`, `MARKETPLACE_URL`,
`RATE_LIMIT_PER_MINUTE` and `DIDAR_REDIRECT_URI`. The redirect URI must match the registered
install callback URL.

| Destination / purpose | Wrangler secret bindings |
|---|---|
| App identity | `DIDAR_CLIENT_ID`, optional restriction `DIDAR_APP_ID` |
| Link | Optional `DIDAR_RUNTIME_ID_LINK` and `JWT_SECRET_LINK` |
| Custom modal | Optional `DIDAR_RUNTIME_ID_CUSTOM_MODAL` and `JWT_SECRET_CUSTOM_MODAL` |
| Custom panel | Optional `DIDAR_RUNTIME_ID_CUSTOM_PANEL` and `JWT_SECRET_CUSTOM_PANEL` |
| JSON modal | Optional `DIDAR_RUNTIME_ID_JSON_MODAL` and `JWT_SECRET_JSON_MODAL` |
| JSON panel | Optional `DIDAR_RUNTIME_ID_JSON_PANEL` and `JWT_SECRET_JSON_PANEL` |
| Settings | Signed runtime ID equals the signed app ID, optional `JWT_SECRET_SETTINGS` |
| Installation and signature fallback | `DIDAR_CLIENT_SECRET`, `DIDAR_INSTALLATION_URL`, `ENCRYPTION_KEY` |

The Worker reads the signing key from the destination's row in D1 `app_launch_secrets`. Each row
stores a ciphertext bound to its destination and encrypted with the Worker's `ENCRYPTION_KEY`.
Destinations can be configured with the same launch signing key. The signed `app_id` and
`runtime_id` supply launch identity without separate ID bindings. Set an optional expected
runtime ID to constrain a route to that exact signed ID. Each launch still needs a fresh JWT with
its own `jti`, and Settings has its own signed `runtime_target`.

If a destination has no row, the Worker checks its optional `JWT_SECRET_*` binding and then
`DIDAR_CLIENT_SECRET` if that binding is absent or whitespace only. Using the shared client secret
requires the expected app and runtime bindings so another destination's token cannot authorize the
requested route. For Settings, `DIDAR_APP_ID` constrains both IDs. The selected key must match
the destination's Marketplace `JwtSecret` and contain at least 32 UTF-8 bytes. An unreadable or
invalid D1 key is a configuration error. A failed signature never triggers a retry with a fallback.
`ENCRYPTION_KEY` is the existing base64-encoded 32-byte AES key for both installation API keys and
launch signing keys in D1.

### Store or rotate one destination's key

After applying migration 0009, run the following from the project directory in PowerShell 7
with Node.js 24. Use `--local` for the local D1. Replace `link` with `custom_modal`, `custom_panel`,
`json_modal`, `json_panel` or `settings` for other destinations. Enter the matching Marketplace
JWT secret and the `ENCRYPTION_KEY` of the same Worker at the prompts.

```powershell
& {
  @{
    secret = Read-Host "Marketplace JWT secret" -MaskInput
    encryptionKey = Read-Host "Worker ENCRYPTION_KEY" -MaskInput
  } | ConvertTo-Json -Compress | node scripts/set-jwt-secret.mjs link --remote
}
```

Running the command again for the same destination replaces that row. A Worker running this code
uses the updated key for subsequent launches.

For local development, copy [.dev.vars.example](.dev.vars.example) to `.dev.vars` and fill in
local bindings there. Wrangler loads the git-ignored file. Move any existing local values from
`src/secrets.ts` to `.dev.vars` if you still use them.

```bash
npm ci
npm run db:migrate:local
npm run dev
npm run typecheck
npm test
```

Only in development, set both `APP_ENV=development` and `LAUNCH_DIAGNOSTICS=true` to show JWT
validation status, the signed user/business/app/installation/runtime IDs, target, and `exp`.
JSON responses also show the body hash check status. Credentials and raw tokens are excluded.

For an authorized remote rollout, configure values in the `stage-plugin` Worker's **Variables and
Secrets** as Secret bindings. To stage the code and secrets in one version with Wrangler, use the
following with a protected JSON file. The command uploads a version for later deployment.

```bash
npx wrangler versions upload --secrets-file <protected-json-file>
```

Apply pending migrations to the target D1 before activating the new version. Migration 0006 sets up the
JWT-only sessions and replay protection. Migration 0007 adds JSON response storage and the table for
large API log bodies. Migration 0008 adds request and response details to `rate_limits`.
Migration 0009 adds per-destination launch signing secrets.

```bash
npm run db:migrate:remote
```

To update one binding on an existing version, `npx wrangler versions secret put <BINDING_NAME>`
prompts for its value and stages a version. `wrangler secret put` deploys the change immediately.
[Cloudflare Workers secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

## Installation and OpenAPI

`/didar/install` sets the installation state cookie and redirects to the configured install link.
`/didar/callback` sends the original installation authorization code to
`POST {MARKETPLACE_URL}/install/auth/token` as a form-encoded OAuth request. A successful response
contains top-level `api_key` and `scope`. The Worker stores the installation's AES-GCM encrypted
API key. OpenAPI calls use the active installation's key for the business identified by the local
session. The launch JWT stays within the Worker authentication flow.

Existing installation assumptions to verify independently with Didar are the callback code shape
`{UserId-GUID}.{BizDomainId-GUID}.{UniqueKey}`, the unwrapped token response, and state validation
when the install-state cookie is present. The local session has a fixed 30-minute lifetime. The
launch contract provides no ongoing Marketplace permission check during that session.

## Logs and migration

The Worker records API request and response text as sent and received, including spacing, key order,
JSON number spelling, form encoding and any credentials present in those bodies.
New API log rows use `redaction_version = 5`.
Regular bodies are stored in `external_api_calls.request_body` and `external_api_calls.response_body`.
If the combined body size approaches D1's row limit, read the full text from
`external_api_call_body_parts` using the call ID and body kind, ordered by `part_index`, and join the
parts with no separator. The parts expire with their API call row. Historic rows retain their existing content.
[D1 size limits](https://developers.cloudflare.com/d1/platform/limits/)

The Worker masks credentials in separately logged URLs, headers and error metadata.
For each IP, route and one-minute window, `rate_limits` keeps a request count and the latest
completed exchange. The `logged_request_count` column identifies the request represented by the stored
details. The row contains request metadata, response status and headers, and both original UTF-8
bodies for registered paths, including error and rate-limit responses. CORS preflights and
unsupported methods use separate rows with `|preflight` and `|method-not-allowed` rate-key suffixes.
These requests preserve the GET or POST execution quota and the latest launch details.
Query parameters and headers use the credential masking rules. Missing metadata is an empty string.
The `request_body_status` and `response_body_status` fields distinguish a captured body from an absent,
unreadable, or oversized body. The capture limit is 512 KiB per body. The daily rate-limit cleanup
also deletes the exchange details.

Wrangler disables invocation logs and traces and enables query-string redaction. Migration 0006 removes old stored runtime
credentials and scrubs the version 3 log rows that used to capture raw requests. After the authorized
rollout, use the rerunnable scrub and counts-only check to cover rows the previous Worker may have
added during the rollout.

```bash
npx wrangler d1 execute stage-plugin-db --remote --file scripts/scrub-legacy-api-logs.sql
npx wrangler d1 execute stage-plugin-db --remote --file scripts/check-legacy-secrets.sql
```

D1 Time Travel snapshots and earlier Workers observability logs are outside the migration.

## Manual checks from Didar Marketplace staging

1. **Link.** Open the registered link from Didar, once from a list and once from a detail screen.
   Verify the page renders, the first request redirects with 303, and the final URL has only
   `?session=1`. Reload the final URL. In a disposable test launch, remove the token or change
   a context parameter before the first request and verify that it is rejected.
2. **Iframes.** Open the custom modal and panel from Didar. Verify each loads the existing page,
   and reload each while it is the active iframe. Check the final URL and the
   `Cache-Control: no-store` and `Referrer-Policy: no-referrer` response headers.
3. **Settings.** Open the app's settings from Marketplace. Check that the runtime ID is the app
   ID and the request omits the four extension-only query fields. Verify the settings iframe opens.
4. **JSON POST.** Submit the JSON modal with a valid form and open the JSON panel. Verify the
   request is a POST with `Content-Type: application/json` and the form fields are top-level keys.
   Verify the modal adds one event and the panel reads stats for the signed business. Also submit a
   schema-invalid form with a fresh valid JWT to check field errors.
5. **Tampered body.** In isolated staging, send a freshly signed test launch with a copy of the POST
   body that has one extra space. Keep the JWT and query unchanged. Expect HTTP 400 and no submission
   event. The original byte-for-byte body can still be accepted before expiry because the failed
   hash check did not consume its launch ID.
6. **Replay.** With a fresh test launch, send two copies of the original POST concurrently before
   expiry. Expect one HTTP 200, one HTTP 409 and one submission event. If testing an already
   accepted POST, expect another copy to return HTTP 409 before expiry.

Use test launches for steps 5 and 6 and keep raw Network URLs and request copies out of shared
logs or screenshots. Local tests use synthetic JWTs and apply the real migrations to SQLite.
