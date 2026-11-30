// Test harness: a D1 stand-in on node:sqlite (D1 is SQLite), the real migrations, a fake marketplace and env/ctx.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { SignJWT, type JWTHeaderParameters } from "jose";
import { vi } from "vitest";
import { type Env, sha256Hex, withConfig } from "../src/util";

const MIGRATIONS_DIR = join(__dirname, "..", "migrations");
export const migrationFiles = () => readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith(".sql")).sort();
export const readSql = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

const norm = (v: unknown) => (v === undefined ? null : typeof v === "boolean" ? (v ? 1 : 0) : v);

class Stmt {
  constructor(private db: DatabaseSync, private sql: string, private params: unknown[] = []) {}
  bind(...params: unknown[]) {
    return new Stmt(this.db, this.sql, params.map(norm));
  }
  private exec() {
    const st = this.db.prepare(this.sql);
    if (/\breturning\b/i.test(this.sql)) {
      const rows = st.all(...(this.params as never[]));
      return { results: rows as any[], meta: { changes: rows.length } };
    }
    if (/^\s*(select|with)\b/i.test(this.sql)) return { results: st.all(...(this.params as never[])) as any[], meta: { changes: 0 } };
    const r = st.run(...(this.params as never[]));
    return { results: [] as any[], meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
  }
  async run() {
    return { success: true, ...this.exec() };
  }
  async all() {
    return { success: true, ...this.exec() };
  }
  async first<T>(col?: string): Promise<T | null> {
    const row = this.exec().results[0] ?? null;
    return (row && col ? row[col] : row) as T | null;
  }
  _execSync() {
    return { success: true, ...this.exec() };
  }
}

/** D1Database-compatible fake. One shared instance = one database, whatever number of "Worker instances" use it. */
export class FakeD1 {
  readonly sqlite = new DatabaseSync(":memory:");
  prepare(sql: string) {
    return new Stmt(this.sqlite, sql);
  }
  async batch(stmts: Stmt[]) {
    this.sqlite.exec("BEGIN");
    try {
      const out = stmts.map((s) => s._execSync());
      this.sqlite.exec("COMMIT");
      return out;
    } catch (e) {
      this.sqlite.exec("ROLLBACK");
      throw e;
    }
  }
  exec(sql: string) {
    this.sqlite.exec(sql);
  }
  rows(sql: string, ...p: unknown[]): any[] {
    return this.sqlite.prepare(sql).all(...(p as never[])) as any[];
  }
  requestLog(): string {
    return JSON.stringify(this.rows(`SELECT request_url, request_headers, request_body FROM external_api_calls`));
  }
  /** Everything that must stay free of secrets: response columns + the other log/event tables. */
  nonRequestLog(): string {
    return [
      JSON.stringify(this.rows(`SELECT response_headers, response_body, error_message FROM external_api_calls`)),
      this.dump(["extension_events", "rate_limits"]),
    ].join("\n");
  }
  /** Every text value of every row of every table, for "secret never stored" checks. */
  dump(tables = ["external_api_calls", "extension_events", "rate_limits", "runtime_sessions", "installations"]): string {
    return tables.map((t) => JSON.stringify(this.rows(`SELECT * FROM ${t}`))).join("\n");
  }
}

export function migratedDb(upTo?: string): FakeD1 {
  const db = new FakeD1();
  for (const f of migrationFiles()) {
    if (upTo && f > upTo) break;
    db.exec(readSql(`migrations/${f}`));
  }
  return db;
}

export const ENCRYPTION_KEY = Buffer.alloc(32, 7).toString("base64"); // test-only key
export const CLIENT_SECRET = "test-client-secret-value-1234567890";
export const CLIENT_ID = "test-client-id";
export const APP_ID = "55555555-5555-4555-8555-555555555555";
export const DESTINATIONS = {
  link: { path: "/didar/link", id: "link-id", secret: "JWT_SECRET_LINK" },
  custom_modal: { path: "/didar/custom-modal", id: "custom-modal-id", secret: "JWT_SECRET_CUSTOM_MODAL" },
  custom_panel: { path: "/didar/custom-panel", id: "custom-panel-id", secret: "JWT_SECRET_CUSTOM_PANEL" },
  json_modal: { path: "/didar/json-modal", id: "json-modal-id", secret: "JWT_SECRET_JSON_MODAL" },
  json_panel: { path: "/didar/json-panel", id: "json-panel-id", secret: "JWT_SECRET_JSON_PANEL" },
  settings: { path: "/didar/settings", id: APP_ID, secret: "JWT_SECRET_SETTINGS" },
} as const;

/**
 * Test-only values emulate the bindings passed by Wrangler. The Worker reapplies its committed config.
 */
export function makeEnv(db: FakeD1, over: Partial<Record<keyof Env, unknown>> = {}): Env {
  return { ...withConfig({
    DB: db as unknown as D1Database,
    DIDAR_CLIENT_ID: CLIENT_ID,
    DIDAR_CLIENT_SECRET: CLIENT_SECRET,
    ENCRYPTION_KEY,
    DIDAR_INSTALLATION_URL: "https://marketplace.didar.test/install?app=test",
    DIDAR_APP_ID: APP_ID,
    DIDAR_RUNTIME_ID_LINK: DESTINATIONS.link.id,
    DIDAR_RUNTIME_ID_CUSTOM_MODAL: DESTINATIONS.custom_modal.id,
    DIDAR_RUNTIME_ID_CUSTOM_PANEL: DESTINATIONS.custom_panel.id,
    DIDAR_RUNTIME_ID_JSON_MODAL: DESTINATIONS.json_modal.id,
    DIDAR_RUNTIME_ID_JSON_PANEL: DESTINATIONS.json_panel.id,
  }), ...over } as Env;
}

export function makeCtx() {
  const pending: Promise<unknown>[] = [];
  return {
    ctx: { waitUntil: (p: Promise<unknown>) => pending.push(p), passThroughOnException() {}, props: {} } as unknown as ExecutionContext,
    flush: () => Promise.all(pending),
  };
}

export const USER_A = "11111111-1111-4111-8111-111111111111";
export const USER_B = "22222222-2222-4222-8222-222222222222";
export const BIZ = "33333333-3333-4333-8333-333333333333";

export interface Call { url: string; init: RequestInit; body: any }
type Responder = (call: Call) => Response | Promise<Response>;

/** Replaces global fetch; records each call with its parsed JSON/form body. */
export function fakeFetch(responder: Responder) {
  const calls: Call[] = [];
  const fn = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const raw = typeof init.body === "string" ? init.body : "";
    let body: any = raw;
    try {
      body = JSON.parse(raw);
    } catch {
      if (raw.includes("=")) body = Object.fromEntries(new URLSearchParams(raw));
    }
    const call = { url, init, body };
    calls.push(call);
    return responder(call);
  };
  vi.stubGlobal("fetch", fn);
  return calls;
}

export const jsonRes = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "Set-Cookie": "mk=server-cookie-secret" } });

export const req = (path: string, init: RequestInit & { cookie?: string } = {}) => {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("Cookie", init.cookie);
  headers.set("CF-Connecting-IP", "203.0.113.9");
  return new Request(`https://plugin.test${path}`, { ...init, headers });
};

export function runCookie(res: Response): string | null {
  return res.headers.get("Set-Cookie")?.split(";")[0] ?? null;
}

export async function launchRequest(kind: keyof typeof DESTINATIONS, options: {
  claims?: Record<string, unknown>;
  header?: JWTHeaderParameters;
  key?: string;
  body?: string;
  query?: (params: URLSearchParams) => void;
} = {}) {
  const destination = DESTINATIONS[kind];
  const settings = kind === "settings";
  const isJson = kind.startsWith("json_");
  const body = options.body ?? (kind === "json_modal" ? '{"assignedUserId":"rep"}' : "{}");
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: "Didar.Marketplace.AppLaunch", aud: CLIENT_ID, token_use: "app_launch",
    sub: USER_A, user_id: USER_A, biz_domain_id: BIZ, app_id: APP_ID, installation_id: "install-01",
    runtime_id: destination.id, runtime_target: settings ? "settings_page" : "extension",
    iat: now, nbf: now, exp: now + 300, jti: crypto.randomUUID(),
    ...(settings ? {} : { location: "2", entity_type: "deal", entity_id: "deal-1" }),
    ...(isJson ? { body_sha256: await sha256Hex(body) } : {}),
    ...options.claims,
  };
  const token = await new SignJWT(claims).setProtectedHeader(options.header ?? { typ: "app-launch+jwt", alg: "HS256" })
    .sign(new TextEncoder().encode(options.key ?? CLIENT_SECRET));
  const params = new URLSearchParams({
    token, userId: String(claims.user_id), companyId: String(claims.biz_domain_id),
    id: String(claims.runtime_id), target: String(claims.runtime_target),
  });
  if (!settings) {
    params.set("location", String(claims.location));
    params.set("resource", String(claims.entity_type));
    params.set("view", Number(claims.location) % 2 === 0 ? "details" : "list");
    params.set("selectedIds", JSON.stringify(Array.isArray(claims.entity_id) ? claims.entity_id : [claims.entity_id]));
  }
  options.query?.(params);
  const path = `${destination.path}?${params}`;
  const request = (over: RequestInit & { cookie?: string } = {}) =>
    req(path, { ...(isJson ? { method: "POST", body, headers: { "Content-Type": "application/json" } } : {}), ...over });
  return { request, path, body, token, claims };
}
