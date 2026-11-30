import { installCallback, installStart, pageExtension, sessionInfo } from "./handlers";
import { corsHeaders, jsonExtension, jsonReply } from "./json-ext";
import { Bindings, Env, json, LAUNCH_HEADERS, nowSec, text, withConfig } from "./util";

type Handler = (req: Request, env: Env, ctx: ExecutionContext) => Promise<Response>;

// Path -> handler. Register these exact URLs in Developer Hub.
// `json: true` routes are JSON extensions: POST + CORS for Didar's origin, replies in the { ok, message } contract.
const ROUTES: Record<string, { handler: Handler; json?: boolean }> = {
  "/didar/install": { handler: (_r, env) => installStart(env) },
  "/didar/callback": { handler: installCallback },
  "/didar/link": { handler: (req, env) => pageExtension(req, env, "link") },
  "/didar/json-modal": { handler: (req, env) => jsonExtension(req, env, "json_modal"), json: true },
  "/didar/custom-modal": { handler: (req, env) => pageExtension(req, env, "custom_modal") },
  "/didar/json-panel": { handler: (req, env) => jsonExtension(req, env, "json_panel"), json: true },
  "/didar/custom-panel": { handler: (req, env) => pageExtension(req, env, "custom_panel", "hello custom Panel!") },
  "/didar/settings": { handler: (req, env) => pageExtension(req, env, "settings") },
  "/didar/session": { handler: sessionInfo },
};

/** Fixed 60s window per IP+route, stored in D1 (rate_limits). Returns true when the request may continue. */
async function rateLimit(req: Request, env: Env, routeKey: string): Promise<boolean> {
  const limit = Number(env.RATE_LIMIT_PER_MINUTE ?? 120);
  const headerIp = req.headers.get("CF-Connecting-IP") ?? "";
  const ip = /^[\da-f:.]{1,45}$/i.test(headerIp) ? headerIp : "unknown";
  const windowStart = Math.floor(nowSec() / 60) * 60;
  const row = await env.DB.prepare(
    `INSERT INTO rate_limits (rate_key, route_key, window_start, request_count, request_received_at, request_method, request_path)
     VALUES (?, ?, ?, 1, CURRENT_TIMESTAMP, ?, ?)
     ON CONFLICT(rate_key, route_key, window_start) DO UPDATE SET request_count = request_count + 1, updated_at = CURRENT_TIMESTAMP,
       request_received_at = excluded.request_received_at
     RETURNING request_count`,
  )
    .bind(`ip:${ip}`, routeKey, windowStart, req.method, routeKey)
    .first<{ request_count: number }>();
  return (row?.request_count ?? 0) <= limit;
}

export default {
  async fetch(req: Request, bindings: Bindings, ctx: ExecutionContext): Promise<Response> {
    const env = withConfig(bindings);
    const url = new URL(req.url);
    if (url.pathname === "/" || url.pathname === "/health") return json({ ok: true, app: "didar-smart-lead" });

    const route = ROUTES[url.pathname];
    if (!route) return text(404, "Not found", LAUNCH_HEADERS);

    const method = route.json ? "POST" : "GET";
    if (req.method === "OPTIONS" && route.json) return new Response(null, { status: 204, headers: corsHeaders(env) });
    if (req.method !== method) {
      return route.json
        ? jsonReply(env, { ok: false, message: "Method not allowed" }, 405, { Allow: "POST, OPTIONS" })
        : text(405, "Method not allowed", { ...LAUNCH_HEADERS, Allow: method });
    }

    try {
      if (!(await rateLimit(req, env, url.pathname))) {
        return route.json
          ? jsonReply(env, { ok: false, message: "تعداد درخواست‌ها زیاد است؛ کمی بعد دوباره امتحان کن." }, 429)
          : text(429, "Too many requests", LAUNCH_HEADERS);
      }
      return await route.handler(req, env, ctx);
    } catch {
      console.error("request failed", url.pathname);
      return route.json
        ? jsonReply(env, { ok: false, message: "خطای داخلی پلاگین." }, 500)
        : text(500, "Internal error", LAUNCH_HEADERS);
    }
  },

  async scheduled(_event: ScheduledController, bindings: Bindings): Promise<void> {
    const env = withConfig(bindings);
    const now = nowSec();
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM app_launch_uses WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM app_launch_sessions WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM rate_limits WHERE window_start < ?`).bind(now - 86400),
      env.DB.prepare(`DELETE FROM external_api_calls WHERE created_at < datetime('now', '-30 days')`),
    ]);
  },
} satisfies ExportedHandler<Bindings>;
