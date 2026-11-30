import { beforeEach, describe, expect, it } from "vitest";
import { CONFIG } from "../src/config";
import { encryptSecret } from "../src/crypto";
import { DidarError, didarOpenApi } from "../src/didar";
import worker from "../src/index";
import { sessionOpenApi } from "../src/session";
import { BIZ, FakeD1, fakeFetch, jsonRes, launchRequest, makeCtx, makeEnv, migratedDb, req, runCookie } from "./helpers";

const OTHER_BIZ = "55555555-5555-4555-8555-555555555555";
const KEY_A = "installation-key-of-biz-aaaa";
const KEY_B = "installation-key-of-biz-bbbb";
let db: FakeD1;

async function install(biz: string, key: string, status = "active") {
  db.sqlite.prepare(`INSERT INTO installations (biz_domain_id, api_key_encrypted, scope, status) VALUES (?, ?, 'full api access', ?)`)
    .run(biz, await encryptSecret(makeEnv(db).ENCRYPTION_KEY, key), status);
}

beforeEach(async () => {
  db = migratedDb();
  await install(BIZ, KEY_A);
  await install(OTHER_BIZ, KEY_B);
});
describe("Didar OpenAPI with the installation's api_key (no DIDAR_API_KEY)", () => {
  it("stores credential-bearing bodies unchanged and masks the same values in logged metadata", async () => {
    const raw = '{\r\n  "error":{"code":"' + KEY_A + '"},"traceId":"' + KEY_A + '","api_key":"' + KEY_A + '"\r\n}\n';
    const calls = fakeFetch(() => new Response(raw, { status: 403, headers: { "X-Api-Key": KEY_A } }));
    const { ctx, flush } = makeCtx();
    await expect(didarOpenApi(makeEnv(db), ctx, "/api/Tag/GetTagList", { api_key: KEY_A }, BIZ))
      .rejects.toMatchObject({ code: "[REDACTED]" });
    await flush();
    const [{ request_body, response_body, ...metadata }] = db.rows("SELECT * FROM external_api_calls");
    expect(request_body).toBe(calls[0].init.body);
    expect(response_body).toBe(raw);
    expect(JSON.stringify(metadata)).not.toContain(KEY_A);
  });

  it("masks the apikey in the logged URL", async () => {
    fakeFetch(() => jsonRes(200, { Response: [] }));
    const { ctx, flush } = makeCtx();
    await didarOpenApi(makeEnv(db), ctx, "/api/Tag/GetTagList", undefined, BIZ);
    await flush();
    expect(db.dump(["external_api_calls"])).not.toContain(KEY_A);
    expect(db.rows("SELECT redaction_version v FROM external_api_calls")).toEqual([{ v: 5 }]);
  });

  it("stores verbatim request and response text including the BOM, duplicate keys and long business values", async () => {
    const raw = '\uFEFF{\r\n  "Response" : { "amount":1.2300e+4, "amount":-0, "State":"New", "Note":"'.concat("x".repeat(80), '" }\r\n}\n');
    const calls = fakeFetch(() => new Response(raw, { headers: { "Content-Type": "application/json" } }));
    const { ctx, flush } = makeCtx();
    await didarOpenApi(makeEnv(db), ctx, "/api/Deal/GetDeal", { BusinessToken: "a".repeat(80), filter: { ALL: true } }, BIZ);
    await flush();
    expect(db.rows("SELECT request_body, response_body FROM external_api_calls")).toEqual([
      { request_body: calls[0].init.body, response_body: raw },
    ]);
  });

  it("distinguishes an empty response body from an absent body", async () => {
    const { ctx, flush } = makeCtx();
    for (const body of [null, ""]) {
      fakeFetch(() => new Response(body, { status: 502 }));
      await expect(didarOpenApi(makeEnv(db), ctx, "/api/Deal/GetDeal", undefined, BIZ)).rejects.toMatchObject({ status: 502 });
    }
    await flush();
    expect(db.rows("SELECT request_body, response_body FROM external_api_calls ORDER BY id")).toEqual([
      { request_body: null, response_body: null }, { request_body: null, response_body: "" },
    ]);
  });

  it("stores oversized request and response bodies in ordered parts without splitting a Unicode character", async () => {
    const raw = " ".repeat(249_999) + "🔑" + "الف".repeat(350_000) + "\r\napi_key=" + KEY_A;
    const calls = fakeFetch(() => new Response(raw, { status: 502 }));
    const { ctx, flush } = makeCtx();
    await expect(didarOpenApi(makeEnv(db), ctx, "/api/Deal/GetDeal", { note: "x".repeat(90) }, BIZ)).rejects.toMatchObject({ status: 502 });
    await flush();
    const [parent] = db.rows("SELECT id, request_body, response_body FROM external_api_calls");
    expect(parent).toMatchObject({ request_body: null, response_body: null });
    const parts = db.rows("SELECT body_kind, body FROM external_api_call_body_parts WHERE call_id = ? ORDER BY part_index", parent.id);
    expect(parts.filter((p) => p.body_kind === "request").map((p) => p.body).join("")).toBe(calls[0].init.body);
    const responseParts = parts.filter((p) => p.body_kind === "response").map((p) => p.body);
    expect(responseParts[0]).toBe(" ".repeat(249_999));
    expect(responseParts.join("")).toBe(raw);
    db.sqlite.prepare("DELETE FROM external_api_calls WHERE id = ?").run(parent.id);
    expect(db.rows("SELECT * FROM external_api_call_body_parts")).toHaveLength(0);
  });

  it("uses exactly the api_key of the given BizDomain and redacts it in the request log", async () => {
    const calls = fakeFetch(() => jsonRes(200, { Response: [{ Id: 1 }] }));
    const { ctx, flush } = makeCtx();
    expect(await didarOpenApi(makeEnv(db), ctx, "/api/Tag/GetTagList", undefined, BIZ)).toEqual([{ Id: 1 }]);
    await didarOpenApi(makeEnv(db), ctx, "/api/Tag/GetTagList", undefined, OTHER_BIZ);
    await flush();
    expect(calls[0].url).toBe(`${CONFIG.DIDAR_APP_URL}/api/Tag/GetTagList?apikey=${KEY_A}`);
    expect(calls[1].url).toContain(`apikey=${KEY_B}`);
    expect(new Headers(calls[0].init.headers).get("Authorization")).toBeNull();
    expect(db.requestLog()).not.toContain(KEY_A);
    expect(db.requestLog()).not.toContain(KEY_B);
    expect(db.rows("SELECT DISTINCT biz_domain_id b FROM external_api_calls ORDER BY b").map((r) => r.b)).toEqual([BIZ, OTHER_BIZ].sort()); // logged under its BizDomain
  });

  it.each([
    ["no installation", "66666666-6666-4666-8666-666666666666", "INSTALLATION_NOT_FOUND"],
    ["revoked installation", "77777777-7777-4777-8777-777777777777", "INSTALLATION_INACTIVE"],
    ["unknown BizDomain", "", "BIZ_DOMAIN_UNKNOWN"],
  ])("%s: nothing is sent", async (_n, biz, code) => {
    await install("77777777-7777-4777-8777-777777777777", "revoked-key", "revoked");
    const calls = fakeFetch(() => jsonRes(200, { Response: [] }));
    await expect(didarOpenApi(makeEnv(db), makeCtx().ctx, "/api/Tag/GetTagList", undefined, biz)).rejects.toMatchObject({ code });
    await expect(didarOpenApi(makeEnv(db), makeCtx().ctx, "/x", undefined, biz)).rejects.toBeInstanceOf(DidarError);
    expect(calls).toHaveLength(0);
  });
});

describe("sessionOpenApi: session first, then that session's BizDomain key", () => {
  async function launch() {
    const launch = await launchRequest("custom_panel");
    const res = await worker.fetch(launch.request(), makeEnv(db), makeCtx().ctx);
    return { cookie: runCookie(res)!, token: launch.token };
  }

  it("valid session: calls with its own BizDomain's key (from the token's biz_domain_id claim)", async () => {
    const calls = fakeFetch(() => jsonRes(200, { Response: { ok: 1 } }));
    const { cookie, token } = await launch();
    const { ctx, flush } = makeCtx();
    const r = await sessionOpenApi(req("/", { cookie }), makeEnv(db), ctx, "/api/Deal/GetDeal", { Id: "d1" });
    expect(r).toEqual({ ok: true, data: { ok: 1 } });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toContain(`apikey=${KEY_A}`);
    expect(calls[0].url).not.toContain(KEY_B);
    expect(JSON.stringify(calls)).not.toContain(token);
    expect(new Headers(calls[0].init.headers).get("Authorization")).toBeNull();
    await flush();
    expect(db.dump()).not.toContain(token);
  });

  it("no session or expired session: no OpenAPI call at all", async () => {
    const calls = fakeFetch(() => jsonRes(200, { Response: {} }));
    const none = await sessionOpenApi(req("/"), makeEnv(db), makeCtx().ctx, "/api/Deal/GetDeal");
    expect(none).toMatchObject({ ok: false, reason: "NO_SESSION" });

    const { cookie } = await launch();
    db.exec(`UPDATE app_launch_sessions SET expires_at = unixepoch() - 1`);
    const expired = await sessionOpenApi(req("/", { cookie }), makeEnv(db), makeCtx().ctx, "/api/Deal/GetDeal");
    expect(expired).toMatchObject({ ok: false, status: 401, reason: "INVALID_SESSION" });
    expect(calls).toHaveLength(0);
  });

  it("session valid but its installation was removed: 409, nothing sent", async () => {
    const { cookie } = await launch();
    db.exec(`DELETE FROM installations WHERE biz_domain_id = '${BIZ}'`);
    const calls = fakeFetch(() => jsonRes(200, { Response: {} }));
    const r = await sessionOpenApi(req("/", { cookie }), makeEnv(db), makeCtx().ctx, "/api/Deal/GetDeal");
    expect(r).toMatchObject({ ok: false, status: 409, reason: "INSTALLATION_NOT_FOUND" });
    expect(calls).toHaveLength(0);
  });
});
