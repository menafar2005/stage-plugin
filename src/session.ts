import { DidarError, didarOpenApi } from "./didar";
import { configuredRuntimeId, consumeLaunch, launchEvent, type LaunchContext, type PageKind, type VerifiedLaunch } from "./run";
import { Env, getCookie, nowSec, randomToken, sha256Hex } from "./util";

const SESSION_COOKIE = "didar_run";
export const SESSION_TTL_SECONDS = 30 * 60;
const LINK_COOKIE = "didar_link_run";
const RELAUNCH = "نشست این اجرا معتبر نیست یا تمام شده؛ اکستنشن را دوباره از دیدار باز کن.";

export function cookieName(kind?: PageKind): string {
  return kind === "link" ? LINK_COOKIE : SESSION_COOKIE;
}

export async function createLaunchSession(env: Env, kind: PageKind, launch: VerifiedLaunch): Promise<string | null> {
  const sid = randomToken();
  const sessionHash = await sha256Hex(sid);
  const [consumed] = await env.DB.batch([
    consumeLaunch(env, launch),
    env.DB.prepare(
      `INSERT INTO app_launch_sessions (session_id_hash, kind, context_json, expires_at)
       SELECT ?, ?, ?, unixepoch() + ? WHERE changes() = 1`,
    ).bind(sessionHash, kind, JSON.stringify(launch.context), SESSION_TTL_SECONDS),
    launchEvent(env, launch.context, kind, null),
  ]);
  return consumed.meta.changes === 1 ? sid : null;
}

interface SessionRow {
  kind: PageKind;
  context_json: string;
  expires_at: number;
}

type SessionResult =
  | { ok: true; context: LaunchContext; sessionExpiresAt: number }
  | { ok: false; status: 401; reason: string; message: string; relaunch: true };

export async function getValidRuntimeSession(req: Request, env: Env, kind?: PageKind): Promise<SessionResult> {
  const fail = (reason: string): SessionResult => ({ ok: false, status: 401, reason, message: RELAUNCH, relaunch: true });
  const sid = getCookie(req, cookieName(kind));
  if (!sid || !/^[\w-]{32}$/.test(sid)) return fail("NO_SESSION");
  const row = await env.DB.prepare(
    "SELECT kind, context_json, expires_at FROM app_launch_sessions WHERE session_id_hash = ? AND expires_at > ?",
  ).bind(await sha256Hex(sid), nowSec()).first<SessionRow>();
  if (!row || (kind && row.kind !== kind)) return fail("INVALID_SESSION");

  const context: LaunchContext = JSON.parse(row.context_json);
  if (context.appId !== env.DIDAR_APP_ID || context.runtimeId !== configuredRuntimeId(env, row.kind)) {
    return fail("INVALID_SESSION");
  }
  return { ok: true, context, sessionExpiresAt: row.expires_at };
}

/** Calls the Didar API on behalf of the business bound to the validated local session. */
export async function sessionOpenApi<T = unknown>(
  req: Request, env: Env, ctx: ExecutionContext, path: string, payload?: unknown,
): Promise<{ ok: true; data: T } | { ok: false; status: number; reason: string; message: string }> {
  const session = await getValidRuntimeSession(req, env);
  if (!session.ok) return session;
  try {
    return { ok: true, data: await didarOpenApi<T>(env, ctx, path, payload, session.context.bizDomainId) };
  } catch (e) {
    if (!(e instanceof DidarError)) throw e;
    const missing = e.code === "INSTALLATION_NOT_FOUND" || e.code === "INSTALLATION_INACTIVE";
    return {
      ok: false, status: missing ? 409 : 502, reason: e.code ?? `HTTP_${e.status}`,
      message: missing
        ? "نصب این اپ کامل پیکربندی نشده است؛ مدیر کسب‌وکار باید نصب را بررسی کند."
        : "درخواست به دیدار انجام نشد؛ کمی بعد دوباره امتحان کن.",
    };
  }
}
