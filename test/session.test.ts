import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { SESSION_TTL_SECONDS } from "../src/session";
import { sha256Hex } from "../src/util";
import { APP_ID, BIZ, DESTINATIONS, fakeFetch, launchRequest, makeCtx, makeEnv, migratedDb, req, runCookie, USER_A } from "./helpers";

afterEach(() => vi.useRealTimers());

describe("local page sessions", () => {
  it.each([
    ["link", "Hello DIDAR!"],
    ["custom_modal", "Hello DIDAR!"],
    ["custom_panel", "hello custom Panel!"],
    ["settings", "hello app setting"],
  ] as const)("%s redirects to the clean page and retains its content", async (kind, message) => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const launch = await launchRequest(kind);
    const initial = await worker.fetch(launch.request(), env, ctx);
    expect(initial.status).toBe(303);
    const location = initial.headers.get("Location")!;
    const cookie = runCookie(initial)!;
    expect(location).toBe(`${DESTINATIONS[kind].path}?session=1`);
    expect(initial.headers.get("Set-Cookie")).toContain(`Max-Age=${SESSION_TTL_SECONDS}; HttpOnly; Secure; SameSite=None; Partitioned`);
    const page = await worker.fetch(req(location, { cookie }), env, ctx);
    expect(page.status).toBe(200);
    expect(page.headers.get("Content-Security-Policy"))
      .toContain(`frame-ancestors ${kind === "link" ? "'none'" : env.DIDAR_ORIGIN}`);
    for (const response of [initial, page]) {
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
    }
    const html = await page.text();
    expect(html).toContain(`<h1 dir="auto">${message}</h1>`);
    expect(html).not.toContain(launch.token);
    expect(html).not.toContain(USER_A);
    const row = db.rows("SELECT * FROM app_launch_sessions")[0];
    expect(row.session_id_hash).toBe(await sha256Hex(cookie.split("=")[1]));
    expect(JSON.parse(row.context_json)).toMatchObject({ userId: USER_A, bizDomainId: BIZ, appId: APP_ID });
    expect(JSON.stringify(row)).not.toContain(launch.token);
    expect(db.rows("SELECT expires_at FROM app_launch_uses")[0].expires_at).toBe(launch.claims.exp);
  });

  it("resumes beyond the JWT expiry without Marketplace calls and expires after the fixed session lifetime", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const calls = fakeFetch(() => { throw new Error("unexpected external request"); });
    const start = await worker.fetch((await launchRequest("custom_panel")).request(), env, ctx);
    const cookie = runCookie(start)!;
    const expiresAt = db.rows("SELECT expires_at FROM app_launch_sessions")[0].expires_at;
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date((expiresAt - SESSION_TTL_SECONDS + 400) * 1000));
    const page = await worker.fetch(req(start.headers.get("Location")!, { cookie }), env, ctx);
    expect(page.status).toBe(200);
    const res = await worker.fetch(req("/didar/session", { cookie }), env, ctx);
    expect(await res.json()).toEqual({
      ok: true, session: {
        target: "extension", runtimeId: DESTINATIONS.custom_panel.id, location: 2,
        entityType: "deal", entityIds: ["deal-1"], sessionExpiresAt: new Date(expiresAt * 1000).toISOString(),
      },
    });
    vi.setSystemTime(new Date(expiresAt * 1000));
    expect((await worker.fetch(req("/didar/session", { cookie }), env, ctx)).status).toBe(401);
    expect(calls).toHaveLength(0);
  });

  it("rejects a missing or invalid JWT on the entry route even with an existing cookie", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx } = makeCtx();
    const launch = await launchRequest("custom_panel");
    const cookie = runCookie(await worker.fetch(launch.request(), env, ctx))!;
    for (const path of ["/didar/custom-panel", "/didar/custom-panel?token=invalid", "/didar/custom-panel?launchCode=old"]) {
      expect((await worker.fetch(req(path, { cookie }), env, ctx)).status).toBe(401);
    }
    expect((await worker.fetch(req("/didar/custom-modal?session=1", { cookie }), env, ctx)).status).toBe(401);
    expect((await worker.fetch(req("/didar/session", { cookie: "didar_run=%" }), env, ctx)).status).toBe(401);
    expect((await worker.fetch(launch.request({ cookie }), env, ctx)).status).toBe(409);
    expect(db.rows("SELECT * FROM extension_events")).toHaveLength(1);
  });

  it("shows only verified metadata when both development flags are enabled", async () => {
    const db = migratedDb();
    const env = makeEnv(db, { APP_ENV: "development", LAUNCH_DIAGNOSTICS: "true" });
    const { ctx } = makeCtx();
    const launch = await launchRequest("settings");
    const response = await worker.fetch(launch.request(), env, ctx);
    const page = await worker.fetch(req(response.headers.get("Location")!, { cookie: runCookie(response)! }), env, ctx);
    const html = await page.text();
    for (const value of ["verified", USER_A, BIZ, APP_ID, "install-01", "settings_page", String(launch.claims.exp)]) {
      expect(html).toContain(value);
    }
    expect(html).not.toContain(launch.token);
    expect(html).not.toContain(env.DIDAR_CLIENT_SECRET);
    const invalid = await worker.fetch(req("/didar/settings?token=invalid"), env, ctx);
    const error = await invalid.text();
    expect(error).toContain("invalid");
    expect(error).not.toContain(USER_A);
  });
});
