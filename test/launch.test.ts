import { createHmac } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { encryptSecret, launchSecretContext } from "../src/crypto";
import worker from "../src/index";
import { sha256Hex } from "../src/util";
import { APP_ID, BIZ, CLIENT_ID, CLIENT_SECRET, DESTINATIONS, fakeFetch, launchRequest, makeCtx, makeEnv, migratedDb, req, runCookie, USER_B } from "./helpers";

const ROUTES = Object.keys(DESTINATIONS) as (keyof typeof DESTINATIONS)[];
const SECRET = "  " + "ژ".repeat(16) + "  "; // over 32 UTF-8 bytes but fewer than 32 characters

describe("launch JWT", () => {
  it.each(ROUTES)("%s verifies independent HMACs over the original encoded segments", async (kind) => {
    const db = migratedDb();
    const runtimeBinding = kind === "settings" ? "DIDAR_APP_ID" : `DIDAR_RUNTIME_ID_${kind.toUpperCase()}`;
    const env = makeEnv(db, { DIDAR_APP_ID: undefined, [runtimeBinding]: undefined });
    const { ctx } = makeCtx();
    const secretWithBom = "\uFEFF" + SECRET;
    db.sqlite.prepare("INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES (?, ?)")
      .run(kind, await encryptSecret(env.ENCRYPTION_KEY, secretWithBom, launchSecretContext(kind)));

    const fixture = await launchRequest(kind);
    const header = '{\n  "typ": "app-launch+jwt",\n  "alg": "HS256"\n}';
    const payload = JSON.stringify(fixture.claims, null, 2);
    const base64url = (value: string) => Buffer.from(value, "utf8").toString("base64url");
    const hmac = (input: string) => createHmac("sha256", Buffer.from(secretWithBom, "utf8")).update(input).digest("base64url");
    const signingInput = `${base64url(header)}.${base64url(payload)}`;
    const signature = hmac(signingInput);
    const launch = (token: string) => {
      const request = fixture.request();
      const url = new URL(request.url);
      url.searchParams.set("token", token);
      return worker.fetch(req(url.pathname + url.search, {
        method: request.method, headers: request.headers, body: request.method === "POST" ? fixture.body : undefined,
      }), env, ctx);
    };

    const signatureOfDecodedJson = hmac(`${header}.${payload}`);
    expect((await launch(`${signingInput}.${signatureOfDecodedJson}`)).status).toBe(401);
    const reserializedPayload = base64url(JSON.stringify(fixture.claims));
    expect((await launch(`${base64url(header)}.${reserializedPayload}.${signature}`)).status).toBe(401);
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(0);
    const token = `${signingInput}.${signature}`;
    expect((await launch(token)).status).toBe(kind.startsWith("json_") ? 200 : 303);
    expect((await launch(token)).status).toBe(409);
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(1);
  });

  it("requires a distinct active key or a pinned runtime ID when extension signing keys are reused", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { DIDAR_APP_ID: undefined, DIDAR_RUNTIME_ID_LINK: undefined, JWT_SECRET_CUSTOM_PANEL: SECRET });
    const { ctx } = makeCtx();
    const insert = db.sqlite.prepare("INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES (?, ?)");
    insert.run("link", await encryptSecret(env.ENCRYPTION_KEY, SECRET, launchSecretContext("link")));
    const link = await launchRequest("link", { key: SECRET });
    expect((await worker.fetch(link.request(), env, ctx)).status).toBe(503);
    expect((await worker.fetch(link.request(), {
      ...env, DIDAR_RUNTIME_ID_LINK: DESTINATIONS.link.id, DIDAR_RUNTIME_ID_CUSTOM_PANEL: DESTINATIONS.link.id,
    }, ctx)).status).toBe(503);
    expect((await worker.fetch(link.request(), { ...env, DIDAR_RUNTIME_ID_LINK: DESTINATIONS.link.id }, ctx)).status).toBe(303);

    insert.run("custom_panel", await encryptSecret(env.ENCRYPTION_KEY, "different-panel-signing-secret-123456", launchSecretContext("custom_panel")));
    expect((await worker.fetch((await launchRequest("link", { key: SECRET })).request(), env, ctx)).status).toBe(303);
  });

  it.each(["link", "json_modal"] as const)("%s returns 401 if the token expires before the atomic write", async (kind) => {
    const db = migratedDb();
    const launch = await launchRequest(kind);
    db.sqlite.function("unixepoch", () => Number(launch.claims.exp));
    const result = await worker.fetch(launch.request(), makeEnv(db), makeCtx().ctx);
    expect(result.status).toBe(401);
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(0);
    expect(db.rows("SELECT * FROM app_launch_uses")).toHaveLength(0);
  });

  it("uses the signed app and runtime IDs for a Link launch and its session without ID bindings", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { DIDAR_APP_ID: undefined, DIDAR_RUNTIME_ID_LINK: undefined });
    const { ctx } = makeCtx();
    const ids = { app_id: USER_B, runtime_id: "runtime-from-signed-link" };
    const insert = db.sqlite.prepare("INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES ('link', ?)");
    insert.run(await encryptSecret(env.ENCRYPTION_KEY, SECRET, launchSecretContext("link")));

    const wrongSignature = await launchRequest("link", { claims: ids });
    expect((await worker.fetch(wrongSignature.request(), env, ctx)).status).toBe(401);
    const changedQuery = await launchRequest("link", {
      key: SECRET, claims: ids, query: (params) => params.set("id", "replacement-runtime"),
    });
    expect((await worker.fetch(changedQuery.request(), env, ctx)).status).toBe(400);

    const launch = await launchRequest("link", { key: SECRET, claims: ids });
    const response = await worker.fetch(launch.request(), env, ctx);
    expect(response.status).toBe(303);
    const [row] = db.rows("SELECT context_json FROM app_launch_sessions");
    expect(JSON.parse(row.context_json)).toMatchObject({ appId: ids.app_id, runtimeId: ids.runtime_id });
    const followUp = () => req(response.headers.get("Location")!, { cookie: runCookie(response)! });
    expect((await worker.fetch(followUp(), env, ctx)).status).toBe(200);
    expect((await worker.fetch(followUp(), { ...env, DIDAR_RUNTIME_ID_LINK: "another-runtime" }, ctx)).status).toBe(401);
  });

  it("checks signed identities without bindings and requires the Settings runtime to equal the app ID", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { DIDAR_APP_ID: "", JWT_SECRET_SETTINGS: SECRET });
    const { ctx } = makeCtx();
    for (const claims of [
      { app_id: "bad-app-id", runtime_id: "bad-app-id" },
      { app_id: USER_B, runtime_id: APP_ID },
      { app_id: USER_B, runtime_id: undefined },
    ]) {
      const launch = await launchRequest("settings", { key: SECRET, claims });
      expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(401);
    }
    const launch = await launchRequest("settings", { key: SECRET, claims: { app_id: USER_B, runtime_id: USER_B } });
    expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(303);
  });

  it("requires expected IDs when only a shared client signing key identifies the request", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { DIDAR_APP_ID: undefined, DIDAR_RUNTIME_ID_LINK: undefined, JWT_SECRET_LINK: CLIENT_SECRET });
    const launch = await launchRequest("link");
    expect((await worker.fetch(launch.request(), env, makeCtx().ctx)).status).toBe(503);
  });

  it("uses each destination's encrypted D1 secret before either Wrangler fallback", async () => {
    const db = migratedDb();
    const otherSecret = "different-panel-signing-secret-123456";
    const env = makeEnv(db, { JWT_SECRET_LINK: "worker-binding-for-link-test-123456" });
    const insert = db.sqlite.prepare("INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES (?, ?)");
    const { ctx } = makeCtx();
    insert.run("link", await encryptSecret(env.ENCRYPTION_KEY, SECRET, launchSecretContext("link")));
    insert.run("custom_panel", await encryptSecret(env.ENCRYPTION_KEY, otherSecret, launchSecretContext("custom_panel")));
    const cases = [
      ["link", SECRET, 303],
      ["custom_panel", otherSecret, 303],
      ["link", otherSecret, 401],
      ["custom_panel", SECRET, 401],
      ["link", env.JWT_SECRET_LINK!, 401],
      ["link", CLIENT_SECRET, 401],
      ["settings", CLIENT_SECRET, 303],
    ] as const;
    for (const [kind, signingSecret, status] of cases) {
      const launch = await launchRequest(kind, { key: signingSecret });
      expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(status);
    }
    const rows = db.dump(["app_launch_secrets"]);
    expect(rows).not.toContain(SECRET);
    expect(rows).not.toContain(otherSecret);
  });

  it("rejects a stored secret encrypted for another route or an unreadable D1 key without falling back", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { JWT_SECRET_LINK: CLIENT_SECRET });
    const { ctx } = makeCtx();
    const launch = await launchRequest("link");
    const insert = db.sqlite.prepare("INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES ('link', ?)");
    const update = db.sqlite.prepare("UPDATE app_launch_secrets SET secret_encrypted = ? WHERE extension_kind = 'link'");
    insert.run(await encryptSecret(env.ENCRYPTION_KEY, CLIENT_SECRET, launchSecretContext("custom_panel")));
    expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(503);
    update.run("unreadable-ciphertext");
    expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(503);
    update.run(await encryptSecret(env.ENCRYPTION_KEY, "too-short", launchSecretContext("link")));
    expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(503);
    expect(db.rows("SELECT * FROM app_launch_sessions")).toHaveLength(0);
  });

  it("uses the current D1 secret after a rotation", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const oldSecret = "previous-test-signing-secret-1234567890";
    const write = db.sqlite.prepare(`INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES ('link', ?)
      ON CONFLICT(extension_kind) DO UPDATE SET secret_encrypted = excluded.secret_encrypted`);
    write.run(await encryptSecret(env.ENCRYPTION_KEY, oldSecret, launchSecretContext("link")));
    expect((await worker.fetch((await launchRequest("link", { key: oldSecret })).request(), env, ctx)).status).toBe(303);
    write.run(await encryptSecret(env.ENCRYPTION_KEY, SECRET, launchSecretContext("link")));
    expect((await worker.fetch((await launchRequest("link", { key: oldSecret })).request(), env, ctx)).status).toBe(401);
    expect((await worker.fetch((await launchRequest("link", { key: SECRET })).request(), env, ctx)).status).toBe(303);
  });

  it.each(ROUTES)("%s uses only its route's secret and falls back only when it is unset or whitespace", async (kind) => {
    const db = migratedDb();
    const binding = DESTINATIONS[kind].secret;
    const allSecrets = Object.fromEntries(ROUTES.map((route) => [
      DESTINATIONS[route].secret, route === kind ? SECRET : `other-route-test-secret-123456789-${route}`,
    ]));
    const env = makeEnv(db, allSecrets);
    const { ctx } = makeCtx();
    const calls = fakeFetch(() => { throw new Error("unexpected external request"); });
    const success = kind.startsWith("json_") ? 200 : 303;
    expect((await worker.fetch((await launchRequest(kind, { key: SECRET })).request(), env, ctx)).status).toBe(success);
    for (const key of [CLIENT_SECRET, SECRET.trim(), "wrong-signature-test-secret-123456789"]) {
      expect((await worker.fetch((await launchRequest(kind, { key })).request(), env, ctx)).status).toBe(401);
    }
    const fallback = await launchRequest(kind);
    expect((await worker.fetch(fallback.request(), { ...env, [binding]: "too-short" }, ctx)).status).toBe(503);
    expect((await worker.fetch(fallback.request(), { ...env, [binding]: undefined }, ctx)).status).toBe(success);
    expect((await worker.fetch((await launchRequest(kind)).request(), { ...env, [binding]: " \t " }, ctx)).status).toBe(success);
    expect(calls).toHaveLength(0);
  });

  const now = Math.floor(Date.now() / 1000);
  it.each([
    ["expired", { exp: now - 1, iat: now - 300, nbf: now - 300 }],
    ["future nbf", { nbf: now + 90 }],
    ["future iat", { iat: now + 90 }],
    ["missing exp", { exp: undefined }],
    ["missing nbf", { nbf: undefined }],
    ["missing iat", { iat: undefined }],
    ["time as string", { iat: String(now) }],
    ["issuer", { iss: "issuer.other" }],
    ["audience", { aud: "client.other" }],
    ["audience type", { aud: [CLIENT_ID] }],
    ["purpose", { token_use: "other" }],
    ["app", { app_id: "33333333-3333-4333-8333-333333333333" }],
    ["runtime", { runtime_id: DESTINATIONS.custom_modal.id }],
    ["target", { runtime_target: "settings_page" }],
    ["installation type", { installation_id: 500 }],
    ["jti type", { jti: ["one"] }],
    ["jti missing", { jti: undefined }],
    ["subject", { sub: USER_B }],
    ["business type", { biz_domain_id: "text" }],
    ["location type", { location: 2 }],
    ["entity type", { entity_type: "contact" }],
    ["entity IDs type", { entity_id: ["d1", 12] }],
  ])("rejects %s even with a valid signature", async (_name, claims) => {
    const db = migratedDb();
    const launch = await launchRequest("link", { claims });
    const response = await worker.fetch(launch.request(), makeEnv(db), makeCtx().ctx);
    expect(response.status).toBe(401);
    expect(db.rows("SELECT * FROM app_launch_sessions")).toHaveLength(0);
  });

  it.each([
    { alg: "HS256", typ: "JWT" },
    { alg: "HS256", typ: "APP-LAUNCH+JWT" },
    { alg: "HS384", typ: "app-launch+jwt" },
  ])("rejects header %j", async (header) => {
    const db = migratedDb();
    const launch = await launchRequest("link", { header });
    expect((await worker.fetch(launch.request(), makeEnv(db), makeCtx().ctx)).status).toBe(401);
  });

  it.each(["token", "userId", "companyId", "id", "target", "location", "resource", "view", "selectedIds"])(
    "rejects missing or repeated %s", async (key) => {
      const db = migratedDb();
      const env = makeEnv(db);
      const { ctx } = makeCtx();
      const missing = await launchRequest("link", { query: (p) => p.delete(key) });
      const repeated = await launchRequest("link", { query: (p) => p.append(key, p.get(key)!) });
      for (const launch of [missing, repeated]) {
        expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(key === "token" ? 401 : 400);
      }
      expect(db.rows("SELECT * FROM app_launch_uses")).toHaveLength(0);
    },
  );

  it.each([
    ["userId", USER_B], ["companyId", USER_B], ["id", "unrelated"], ["target", "settings_page"],
    ["location", "3"], ["resource", "person"], ["view", "list"], ["selectedIds", '["another"]'], ["selectedIds", "deal-1,deal-2"],
  ])("rejects tampered %s=%s", async (key, value) => {
    const db = migratedDb();
    const launch = await launchRequest("link", { query: (p) => p.set(key, value) });
    expect((await worker.fetch(launch.request(), makeEnv(db), makeCtx().ctx)).status).toBe(400);
  });

  it("normalizes location and a scalar ID and preserves commas and Unicode in selected IDs", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const ids = ["معامله, ۱", "🔑–2"];
    const launch = await launchRequest("link", {
      claims: { location: " 02", entity_id: ids }, query: (p) => p.set("location", "2"),
    });
    expect((await worker.fetch(launch.request(), env, makeCtx().ctx)).status).toBe(303);
    const scalar = await launchRequest("link", { claims: { location: "9", entity_type: "activity", entity_id: ids[0] } });
    expect((await worker.fetch(scalar.request(), env, makeCtx().ctx)).status).toBe(303);
    const rows = db.rows("SELECT location, entity_ids FROM extension_events ORDER BY id");
    expect(rows).toEqual([{ location: 2, entity_ids: JSON.stringify(ids) }, { location: 9, entity_ids: JSON.stringify([ids[0]]) }]);
  });

  it("rejects extension query and claims on settings, whose runtime ID is its app ID", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    for (const key of ["location", "resource", "view", "selectedIds"]) {
      const launch = await launchRequest("settings", { query: (p) => p.set(key, "") });
      expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(400);
    }
    for (const claims of [{ location: null }, { entity_type: null }, { entity_id: null }, { runtime_id: DESTINATIONS.link.id }]) {
      expect((await worker.fetch((await launchRequest("settings", { claims })).request(), env, ctx)).status).toBe(401);
    }
    const result = await worker.fetch((await launchRequest("settings")).request(), env, ctx);
    expect(result.status).toBe(303);
    expect(db.rows("SELECT runtime_id, location FROM extension_events")).toEqual([{ runtime_id: APP_ID, location: null }]);
  });
});

describe("signed JSON", () => {
  it("accepts the payload directly and retains types, casing and whitespace in strings", async () => {
    const db = migratedDb();
    const payload = {
      assignedUserId: "rep-A", score: 40, updateRoundRobinPointer: false, followUpDate: null, note: "  سلام  ",
      MixedCase: { items: [1, true, null, "12", { Label: "x".repeat(64) }], userId: USER_B },
      userId: USER_B, companyId: USER_B,
    };
    const launch = await launchRequest("json_modal", { body: JSON.stringify(payload, null, 2) });
    const env = makeEnv(db, { APP_ENV: "development", LAUNCH_DIAGNOSTICS: "true" });
    const response = await worker.fetch(launch.request(), env, makeCtx().ctx);
    expect(response.status).toBe(200);
    const rawReply = await response.text();
    expect(JSON.parse(rawReply)).toMatchObject({ ok: true, close: true, diagnostics: { jwt: "verified", body_sha256: "matched" } });
    expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    const row = db.rows("SELECT * FROM extension_events")[0];
    expect(row.biz_domain_id).toBe(BIZ);
    expect(row.payload).toBe(launch.body);
    expect(row.response_body).toBe(rawReply);
  });

  it("rejects GET, missing or invalid signed hashes, absent body, changed whitespace, invalid UTF-8 and wrong media type", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { APP_ENV: "development", LAUNCH_DIAGNOSTICS: "true" });
    const { ctx } = makeCtx();
    const launch = await launchRequest("json_modal", { body: '{"assignedUserId":"رپ"}' });
    const utf8 = new TextEncoder().encode(launch.body);
    const malformed = Buffer.from('{"assignedUserId":"�"}').map((b) => b === 0xef ? 0xff : b);
    const invalidUtf8 = await launchRequest("json_modal", { body: '{"assignedUserId":"�"}' });
    const cases = [
      [req(launch.path), 405],
      [launch.request({ body: null }), 400],
      [launch.request({ body: launch.body + " " }), 400],
      [launch.request({ body: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), utf8]) }), 400],
      [invalidUtf8.request({ body: malformed }), 400],
      [launch.request({ headers: { "Content-Type": "text/plain" } }), 415],
      [(await launchRequest("json_modal", { claims: { body_sha256: undefined } })).request(), 400],
      [(await launchRequest("json_modal", { claims: { body_sha256: "A".repeat(64) } })).request(), 400],
      [(await launchRequest("json_modal", { body: "{" })).request(), 400],
    ] as const;
    for (const [request, status] of cases) expect((await worker.fetch(request, env, ctx)).status).toBe(status);
    const changed = await worker.fetch(launch.request({ body: launch.body + " " }), env, ctx);
    expect(await changed.json()).toMatchObject({ diagnostics: { jwt: "verified", body_sha256: "mismatch" } });
    expect(db.rows("SELECT * FROM app_launch_uses")).toHaveLength(0);
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(0);
  });

  it("checks JWT before even taking the request body stream, and validates schema after the hash", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const bad = await launchRequest("json_modal", { key: "different-test-signing-secret-for-jwt" });
    const invalid = bad.request();
    const stream = vi.spyOn(invalid, "body", "get");
    expect((await worker.fetch(invalid, env, ctx)).status).toBe(401);
    expect(stream).not.toHaveBeenCalled();
    const wrapper = await launchRequest("json_modal", { body: '{"values":{"assignedUserId":"rep"}}' });
    const result = await worker.fetch(wrapper.request(), env, ctx);
    expect(await result.json()).toMatchObject({ ok: false, errors: { assignedUserId: expect.any(String) } });
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(0);
  });

  it("atomically consumes jti across concurrent requests and different valid tokens with the same jti", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const first = await launchRequest("json_modal");
    const second = await launchRequest("json_modal", { body: '{"assignedUserId":"rep2"}', claims: { jti: first.claims.jti } });
    const responses = await Promise.all([first.request(), first.request(), second.request()].map((r) => worker.fetch(r, env, ctx)));
    expect(responses.map((r) => r.status).sort()).toEqual([200, 409, 409]);
    expect(db.rows("SELECT * FROM app_launch_uses")).toEqual([{
      jti_hash: await sha256Hex(first.claims.jti), expires_at: first.claims.exp,
    }]);
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(1);
  });

  it("rolls back the jti if the atomic event write fails and sends a generic error", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const launch = await launchRequest("json_modal");
    db.exec(`CREATE TRIGGER fail_event BEFORE INSERT ON extension_events BEGIN SELECT RAISE(ABORT, '${launch.token}'); END`);
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const failed = await worker.fetch(launch.request(), env, ctx);
      expect(failed.status).toBe(500);
      expect(await failed.text()).not.toContain(launch.token);
      expect(JSON.stringify(log.mock.calls)).not.toContain(launch.token);
      expect(db.rows("SELECT * FROM app_launch_uses")).toHaveLength(0);
      db.exec("DROP TRIGGER fail_event");
      expect((await worker.fetch(launch.request(), env, ctx)).status).toBe(200);
    } finally {
      log.mockRestore();
    }
  });

  it("reads JSON panel stats only for the signed business", async () => {
    const db = migratedDb();
    db.sqlite.prepare("INSERT INTO assignment_logs (biz_domain_id, deal_id, assigned_user_id) VALUES (?, 'a', 'rep-a'), (?, 'b', 'rep-b')")
      .run(BIZ, USER_B);
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const launch = await launchRequest("json_panel", { body: JSON.stringify({ companyId: USER_B }, null, 2) });
    const response = await worker.fetch(launch.request(), env, ctx);
    const rawReply = await response.text();
    expect(JSON.parse(rawReply)).toMatchObject({ ok: true, data: { values: { totalAssignments: "1", lastAssignment: expect.stringContaining("rep-a") } } });
    expect(db.rows("SELECT payload, response_body FROM extension_events")).toEqual([{ payload: launch.body, response_body: rawReply }]);
  });

  it("stores signed bodies containing credentials exactly and keeps headers, query and diagnostics separate", async () => {
    const db = migratedDb();
    const terms = ["old-launch-code", "short-api-key", "short-auth", "header-only-secret"];
    const otherToken = (await launchRequest("link")).token;
    const body = JSON.stringify({
      assignedUserId: "rep", note: `${terms[1]} ${terms[2]} ${terms[3]} ${otherToken} ${SECRET}`,
      values: { LaunchCode: terms[0], API_Key: terms[1], Authorization: terms[2], JWT: otherToken, ClientSecret: CLIENT_SECRET },
    }, null, 2) + "\r\n";
    const launch = await launchRequest("json_modal", { body, key: SECRET });
    const env = makeEnv(db, { JWT_SECRET_JSON_MODAL: SECRET, APP_ENV: "development", LAUNCH_DIAGNOSTICS: "true" });
    const { ctx, flush } = makeCtx();
    const response = await worker.fetch(launch.request({ headers: {
      "Content-Type": "application/json", Authorization: "header-only-bearer", Referer: launch.path, "User-Agent": CLIENT_SECRET,
    } }), env, ctx);
    expect(response.status).toBe(200);
    const rawReply = await response.text();
    await flush();
    const [{ payload, response_body }] = db.rows("SELECT payload, response_body FROM extension_events");
    expect(payload).toBe(body);
    expect(response_body).toBe(rawReply);
    const rateRows = db.rows("SELECT request_body, response_body, request_query, request_headers, request_user_agent FROM rate_limits");
    expect(rateRows[0]).toMatchObject({ request_body: body, response_body: rawReply });
    const { request_query, request_headers, request_user_agent } = rateRows[0];
    const metadata = [rawReply, request_query, request_headers, request_user_agent, db.dump(["app_launch_sessions", "app_launch_uses"])].join("\n");
    for (const term of [...terms, launch.token, otherToken, CLIENT_SECRET, SECRET, "header-only-bearer"]) expect(metadata).not.toContain(term);
  });
});
