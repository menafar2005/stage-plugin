import { describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { reserveRateLimit, saveRateLimitExchange } from "../src/rate-limit";
import { makeCtx, makeEnv, migratedDb, req } from "./helpers";

describe("rate-limit exchange records", () => {
  it("records JSON Panel preflight and method errors without changing the execution quota or snapshot", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx, flush } = makeCtx();
    const path = "/didar/json-panel";
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);
    try {
      const post = () => worker.fetch(req(path, { method: "POST", body: "{}" }), env, ctx);
      expect((await post()).status).toBe(401);
      const preflight = await worker.fetch(req(path, {
        method: "OPTIONS", headers: { Origin: env.DIDAR_ORIGIN, "Access-Control-Request-Method": "POST" },
      }), env, ctx);
      expect(preflight.status).toBe(204);
      expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe(env.DIDAR_ORIGIN);
      expect((await worker.fetch(req(path), env, ctx)).status).toBe(405);
      await flush();
      expect(db.rows("SELECT rate_key, request_count, request_method, response_status FROM rate_limits ORDER BY rate_key"))
        .toEqual([
          { rate_key: "ip:203.0.113.9", request_count: 1, request_method: "POST", response_status: 401 },
          { rate_key: "ip:203.0.113.9|method-not-allowed", request_count: 1, request_method: "GET", response_status: 405 },
          { rate_key: "ip:203.0.113.9|preflight", request_count: 1, request_method: "OPTIONS", response_status: 204 },
        ]);
    } finally {
      clock.mockRestore();
    }
  });

  it("records App Settings requests for an unsupported method and for a missing token", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx, flush } = makeCtx();
    expect((await worker.fetch(req("/didar/settings", { method: "POST" }), env, ctx)).status).toBe(405);
    expect((await worker.fetch(req("/didar/settings"), env, ctx)).status).toBe(401);
    await flush();
    expect(db.rows("SELECT route_key, request_method, response_status FROM rate_limits ORDER BY response_status")).toEqual([
      { route_key: "/didar/settings", request_method: "GET", response_status: 401 },
      { route_key: "/didar/settings", request_method: "POST", response_status: 405 },
    ]);
  });

  it("fills request and response metadata even when the handler returns an authorization error", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx, flush } = makeCtx();
    const body = ' {\r\n"api_key" : "test-key", "amount" : 2.00\r\n}\n';
    const response = await worker.fetch(req("/didar/json-modal?token=short-test-jwt&source=qa", {
      method: "POST",
      headers: {
        "Content-Type": "application/json", "User-Agent": "test-client/1", "CF-IPCountry": "IR",
        Authorization: "Bearer header-credential", "X-Example": "debug",
      },
      body,
    }), env, ctx);
    const reply = await response.text();
    await flush();
    expect(response.status).toBe(401);
    const [row] = db.rows("SELECT * FROM rate_limits");
    expect(Object.values(row)).not.toContain(null);
    expect(row).toMatchObject({
      rate_key: "ip:203.0.113.9", route_key: "/didar/json-modal", request_count: 1, logged_request_count: 1,
      request_method: "POST", request_path: "/didar/json-modal", request_query: "token=[REDACTED]&source=qa",
      request_ip: "203.0.113.9", request_country: "IR", request_user_agent: "test-client/1", request_content_type: "application/json",
      request_body: body, request_body_status: "captured", response_status: 401, response_body: reply,
      response_body_status: "captured", duration_ms: expect.any(Number),
    });
    expect(JSON.parse(row.request_headers)).toMatchObject({ authorization: "[REDACTED]", "x-example": "debug" });
    expect(JSON.parse(row.response_headers)).toMatchObject({ "content-type": "application/json; charset=utf-8" });
  });

  it("uses truthful empty values for absent metadata and bodies, including the response to a redirect", async () => {
    const db = migratedDb();
    const { ctx, flush } = makeCtx();
    const response = await worker.fetch(req("/didar/install"), makeEnv(db), ctx);
    expect(response.status).toBe(302);
    await flush();
    const [row] = db.rows("SELECT * FROM rate_limits");
    expect(row).toMatchObject({
      request_query: "", request_user_agent: "", request_content_type: "", request_country: "",
      request_body: "", request_body_status: "absent", response_body: "", response_body_status: "absent", response_status: 302,
    });
    const headers = JSON.parse(row.response_headers);
    expect(headers["set-cookie"]).toBe("[REDACTED]");
    expect(headers.location).toContain("state=[REDACTED]");
    expect(headers.location).not.toBe(response.headers.get("Location"));
  });

  it("records the 429 sent by the Worker with the rejected request text", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const { ctx, flush } = makeCtx();
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);
    try {
      db.sqlite.prepare("INSERT INTO rate_limits (rate_key, route_key, window_start, request_count) VALUES (?, ?, ?, ?)")
        .run("ip:203.0.113.9", "/didar/json-modal", Math.floor(now / 60_000) * 60, Number(env.RATE_LIMIT_PER_MINUTE));
      const body = '{"debug":true}';
      const response = await worker.fetch(req("/didar/json-modal", { method: "POST", body }), env, ctx);
      expect(response.status).toBe(429);
      const reply = await response.text();
      await flush();
      expect(db.rows("SELECT logged_request_count, request_count, request_body, response_body, response_status FROM rate_limits")).toEqual([{
        logged_request_count: 121, request_count: 121, request_body: body, response_body: reply, response_status: 429,
      }]);
    } finally {
      clock.mockRestore();
    }
  });

  it("distinguishes oversized and malformed bodies while still recording the response", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    for (const [body, status] of [["x".repeat(512 * 1024 + 1), "too_large"], [Uint8Array.of(255), "unreadable"]] as const) {
      const { ctx, flush } = makeCtx();
      const response = await worker.fetch(req("/didar/json-modal", { method: "POST", body }), env, ctx);
      expect(response.status).toBe(401);
      await flush();
      expect(db.rows("SELECT request_body, request_body_status, response_status FROM rate_limits ORDER BY logged_request_count DESC")[0])
        .toEqual({ request_body: "", request_body_status: status, response_status: 401 });
    }
  });

  it("keeps the newest exchange together when an older request completes last", async () => {
    const db = migratedDb();
    const env = makeEnv(db);
    const path = "/didar/json-modal";
    const older = req(path + "?sequence=old", { method: "POST", body: "old request" });
    const newer = req(path + "?sequence=new", { method: "POST", body: "new request" });
    const now = Math.floor(Date.now() / 60_000) * 60_000;
    const first = await reserveRateLimit(older, env, path, now);
    const second = await reserveRateLimit(newer, env, path, now + 1);
    await saveRateLimitExchange(env, second, newer, new URL(newer.url), new Response("new response", { status: 201 }), now + 10);
    await saveRateLimitExchange(env, first, older, new URL(older.url), new Response("old response", { status: 400 }), now + 20);
    expect(db.rows("SELECT request_count, logged_request_count, request_query, request_body, response_body, response_status FROM rate_limits"))
      .toEqual([{
        request_count: 2, logged_request_count: 2, request_query: "sequence=new",
        request_body: "new request", response_body: "new response", response_status: 201,
      }]);
  });
});
