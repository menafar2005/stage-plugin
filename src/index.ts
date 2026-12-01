import { installCallback, installStart, pageExtension, sessionInfo } from "./handlers";
import { corsHeaders, jsonExtension, jsonReply } from "./json-ext";
import { reserveRateLimit, saveRateLimitExchange } from "./rate-limit";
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
  "/didar/settings": { handler: (req, env) => pageExtension(req, env, "settings", "hello app setting") },
  "/didar/session": { handler: sessionInfo },
};

export default {
  async fetch(req: Request, bindings: Bindings, ctx: ExecutionContext): Promise<Response> {
    const receivedAt = Date.now();
    const env = withConfig(bindings);
    const url = new URL(req.url);
    if (url.pathname === "/" || url.pathname === "/health") return json({ ok: true, app: "didar-smart-lead" });

    const route = ROUTES[url.pathname];
    if (!route) return text(404, "Not found", LAUNCH_HEADERS);

    const method = route.json ? "POST" : "GET";
    const logFailure = () => console.error("rate-limit exchange log failed", url.pathname);
    if (req.method !== method) {
      const preflight = route.json && req.method === "OPTIONS";
      const response = preflight
        ? new Response(null, { status: 204, headers: corsHeaders(env) })
        : route.json
          ? jsonReply(env, { ok: false, message: "Method not allowed" }, 405, { Allow: "POST, OPTIONS" })
          : text(405, "Method not allowed", { ...LAUNCH_HEADERS, Allow: method });
      const requestCopy = req.clone();
      const responseCopy = response.clone();
      const completedAt = Date.now();
      ctx.waitUntil(
        reserveRateLimit(req, env, url.pathname, receivedAt, preflight ? "preflight" : "method-not-allowed")
          .then((reservation) => saveRateLimitExchange(env, reservation, requestCopy, url, responseCopy, completedAt))
          .catch(logFailure),
      );
      return response;
    }

    const internalError = () => {
      console.error("request failed", url.pathname);
      return route.json
        ? jsonReply(env, { ok: false, message: "خطای داخلی پلاگین." }, 500)
        : text(500, "Internal error", LAUNCH_HEADERS);
    };

    let reservation: Awaited<ReturnType<typeof reserveRateLimit>>;
    try {
      reservation = await reserveRateLimit(req, env, url.pathname, receivedAt);
    } catch {
      return internalError();
    }

    const requestCopy = req.clone();
    let response: Response;
    try {
      response = reservation.allowed
        ? await route.handler(req, env, ctx)
        : route.json
          ? jsonReply(env, { ok: false, message: "تعداد درخواست‌ها زیاد است؛ کمی بعد دوباره امتحان کن." }, 429)
          : text(429, "Too many requests", LAUNCH_HEADERS);
    } catch {
      response = internalError();
    }
    ctx.waitUntil(
      saveRateLimitExchange(env, reservation, requestCopy, url, response.clone(), Date.now())
        .catch(logFailure),
    );
    return response;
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
