import { completeInstallation, InstallErrorKind } from "./didar";
import { encryptSecret } from "./crypto";
import { launchPage } from "./pages";
import { INVALID_LAUNCH, launchDiagnostics, type PageKind, rejectedLaunchUse, verifyLaunch } from "./run";
import { cookieName, createLaunchSession, getValidRuntimeSession, SESSION_TTL_SECONDS } from "./session";
import { Env, getCookie, iframeCookie, isGuid, json, LAUNCH_HEADERS, randomToken, text } from "./util";

// ---------- Install ----------
export async function installStart(env: Env): Promise<Response> {
  if (!env.DIDAR_INSTALLATION_URL) return text(500, "DIDAR_INSTALLATION_URL تنظیم نشده.");
  const state = randomToken(24);
  const target = new URL(env.DIDAR_INSTALLATION_URL);
  target.searchParams.set("state", state);
  return new Response(null, {
    status: 302,
    headers: {
      Location: target.toString(),
      "Set-Cookie": `didar_install_state=${state}; Path=/didar/callback; Max-Age=600; HttpOnly; Secure; SameSite=Lax`,
    },
  });
}

const INSTALL_ERRORS: Record<InstallErrorKind, { status: number; message: string }> = {
  invalid_client: { status: 502, message: "تنظیمات اپ (Client ID / Client secret) نادرست است و نصب انجام نشد؛ با پشتیبانی اپ تماس بگیر." },
  invalid_code: { status: 400, message: "کد نصب معتبر نیست؛ نصب را دوباره از دیدار شروع کن." },
  expired_code: { status: 400, message: "کد نصب منقضی شده؛ نصب را دوباره از دیدار شروع کن." },
  used_code: { status: 409, message: "این کد نصب قبلاً استفاده شده؛ برای نصب دوباره، از دیدار شروع کن." },
  didar_service: { status: 502, message: "سرویس دیدار پاسخ نداد و نصب کامل نشد؛ کمی بعد نصب را دوباره از دیدار شروع کن." },
  unknown: { status: 502, message: "نصب کامل نشد. دوباره از لینک نصب امتحان کن." },
};

/** `{UserId-GUID}.{BizDomainId-GUID}.{UniqueKey}`; null when the code does not have that shape. */
export function parseInstallCode(code: string): { userId: string; bizDomainId: string } | null {
  const [userId, bizDomainId, ...rest] = code.split(".");
  return isGuid(userId) && isGuid(bizDomainId) && rest.join(".").length > 0 ? { userId, bizDomainId } : null;
}

export async function installCallback(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const clear = { "Set-Cookie": "didar_install_state=; Path=/didar/callback; Max-Age=0; HttpOnly; Secure; SameSite=Lax" };
  if (!code) return text(400, "کد نصب در درخواست نیست.", clear);

  // If the flow started at /didar/install, the one-time state must match.
  const expected = getCookie(req, "didar_install_state");
  if (expected && url.searchParams.get("state") !== expected) return text(400, "درخواست نصب معتبر نیست.", clear);

  // redirect_uri must be exactly the Callback URL registered in Developer Hub. Checked before the code is spent.
  const redirectUri = env.DIDAR_REDIRECT_URI;
  let redirectPath: string | null = null;
  try {
    redirectPath = redirectUri ? new URL(redirectUri).pathname : null;
  } catch {
    /* invalid */
  }
  if (!redirectUri || redirectPath !== url.pathname) {
    console.error("install misconfigured: DIDAR_REDIRECT_URI missing or not this callback");
    return text(500, "تنظیم DIDAR_REDIRECT_URI با آدرس Callback یکی نیست؛ نصب انجام نشد.", clear);
  }

  // Shape check only (nothing is trusted or stored yet): a malformed code is rejected without spending it.
  const parsed = parseInstallCode(code);
  if (!parsed) return text(400, INSTALL_ERRORS.invalid_code.message, clear);

  const r = await completeInstallation(env, ctx, code, redirectUri); // the full code, unchanged; never retried
  if (!r.ok) {
    const e = INSTALL_ERRORS[r.kind];
    return text(e.status, e.message, clear);
  }

  // Only now, after the marketplace accepted the code, are its BizDomain / user parts used.
  // installation_id, app_public_id, installed_at and scopes are not in the new response: existing values are kept.
  try {
    await env.DB.prepare(
      `INSERT INTO installations (biz_domain_id, scope, api_key_encrypted, installed_by_user_id, status)
       VALUES (?, ?, ?, ?, 'active')
       ON CONFLICT(biz_domain_id) DO UPDATE SET scope = excluded.scope, api_key_encrypted = excluded.api_key_encrypted,
         installed_by_user_id = excluded.installed_by_user_id, status = 'active', updated_at = CURRENT_TIMESTAMP`,
    )
      .bind(parsed.bizDomainId, r.scope, await encryptSecret(env.ENCRYPTION_KEY, r.apiKey), parsed.userId)
      .run();
  } catch {
    console.error("installation save failed");
    return text(500, "نصب در مارکت‌پلیس تأیید شد اما ذخیره‌ی آن ناموفق بود؛ نصب را دوباره از دیدار شروع کن.", clear);
  }

  return text(200, "نصب کامل شد. می‌توانی به دیدار برگردی.", clear);
}

export async function pageExtension(
  req: Request, env: Env, kind: PageKind, message = "Hello DIDAR!",
): Promise<Response> {
  const url = new URL(req.url);
  const frameAncestor = kind === "link" ? "'none'" : env.DIDAR_ORIGIN;
  if (url.search === "?session=1") {
    const s = await getValidRuntimeSession(req, env, kind);
    return s.ok
      ? launchPage(frameAncestor, message, 200, launchDiagnostics(env, "verified", s.context))
      : launchPage(frameAncestor, s.message, s.status, launchDiagnostics(env, "not_checked"));
  }

  const verified = await verifyLaunch(req, env, kind);
  if (!verified.ok) {
    const diagnostics = launchDiagnostics(env, verified.verified ? "verified" : "invalid", verified.verified);
    return launchPage(frameAncestor, verified.message, verified.status, diagnostics);
  }
  const { launch } = verified;
  const sid = await createLaunchSession(env, kind, launch);
  if (!sid) {
    const failure = await rejectedLaunchUse(env, launch);
    return launchPage(frameAncestor, failure.message, failure.status, launchDiagnostics(env, "verified", launch.context));
  }
  return new Response(null, {
    status: 303,
    headers: {
      ...LAUNCH_HEADERS,
      Location: `${url.pathname}?session=1`,
      "Set-Cookie": iframeCookie(cookieName(kind), sid, SESSION_TTL_SECONDS),
    },
  });
}

// Follow-up requests from the iframe use the local session cookie.
export async function sessionInfo(req: Request, env: Env): Promise<Response> {
  if (new URL(req.url).search) return json({ ok: false, message: INVALID_LAUNCH }, { status: 400, headers: LAUNCH_HEADERS });
  const s = await getValidRuntimeSession(req, env);
  if (!s.ok) {
    return json({ ok: false, code: s.reason, message: s.message, relaunch: s.relaunch }, { status: s.status, headers: LAUNCH_HEADERS });
  }
  const c = s.context;
  return json({
    ok: true,
    session: {
      target: c.target, runtimeId: c.runtimeId, location: c.location, entityType: c.entityType, entityIds: c.entityIds,
      sessionExpiresAt: new Date(s.sessionExpiresAt * 1000).toISOString(),
    },
    diagnostics: launchDiagnostics(env, "verified", c),
  }, { headers: LAUNCH_HEADERS });
}
