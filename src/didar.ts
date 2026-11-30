// Didar clients for installation and OpenAPI. HTTP bodies are logged as received, with credentials redacted.
import { decryptSecret } from "./crypto";
import { collectSecrets, envSecrets, Env, nowIso, redactBody, redactHeaders, redactMessage, redactUrl } from "./util";

const REDACTION_VERSION = 4;
const MARKETPLACE_TIMEOUT_MS = 10_000;
const INLINE_BODY_BYTES = 1_500_000;
// At most 750,000 UTF-8 bytes per part, with room for D1 row overhead.
const BODY_PART_CHARS = 250_000;

function bodyParts(env: Env, kind: "request" | "response", body: string | null) {
  const statements: D1PreparedStatement[] = [];
  if (!body) return statements;
  for (let start = 0; start < body.length;) {
    let end = Math.min(start + BODY_PART_CHARS, body.length);
    const last = body.charCodeAt(end - 1);
    if (end < body.length && last >= 0xd800 && last <= 0xdbff) end--;
    // The part table has no rowid, so the parent INSERT stays last_insert_rowid() for every part in the batch.
    statements.push(env.DB.prepare(
      `INSERT INTO external_api_call_body_parts (call_id, body_kind, part_index, body)
       VALUES (last_insert_rowid(), ?, ?, ?)`,
    ).bind(kind, statements.length, body.slice(start, end)));
    start = end;
  }
  return statements;
}

export class DidarError extends Error {
  constructor(public status: number, public code: string | null, public traceId: string | null) {
    super(`Didar API ${status} ${code ?? ""}`.trim());
  }
}

/** error.code from the marketplace envelope, an OAuth-style `error` string, or the Didar `Response.Error`. */
export function errorCodeOf(body: any): string | null {
  const c = body?.error?.code ?? (typeof body?.error === "string" ? body.error : null) ?? body?.Response?.Error?.Code ?? body?.code;
  return typeof c === "string" && c ? c : null;
}
export function traceIdOf(body: any): string | null {
  const t = body?.meta?.traceId ?? body?.traceId ?? body?.Response?.Meta?.TraceId ?? body?.error?.traceId;
  return typeof t === "string" && t ? t : null;
}

interface FetchOpts {
  bizDomainId?: string;
  /** Extra request-body keys to redact for this call only (e.g. "code" for the install exchange). */
  requestSecretKeys?: string[];
  /** Exact secret values sent in this call (they are scrubbed wherever they appear). */
  secrets?: (string | null | undefined)[];
  timeoutMs?: number;
}

async function loggedFetch(env: Env, ctx: ExecutionContext, service: string, url: string, init: RequestInit, opts: FetchOpts = {}): Promise<{ status: number; body: any }> {
  const started = Date.now();
  const startedIso = nowIso();
  let res: Response | null = null;
  let raw: string | null = null;
  let error: Error | null = null;
  try {
    res = await fetch(url, { ...init, signal: init.signal ?? (opts.timeoutMs ? AbortSignal.timeout(opts.timeoutMs) : undefined) });
    if (res.body) raw = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true }).decode(await res.arrayBuffer());
  } catch (e) {
    error = e as Error;
  }

  let body: any = null;
  try {
    body = raw ? JSON.parse(raw.replace(/^\uFEFF/, "")) : null;
  } catch {
    /* non-JSON */
  }

  // Everything secret in this exchange: env secrets, values we sent, and every secret-keyed value in the reply.
  const reqHeaders = new Headers(init.headers);
  const known = [
    ...envSecrets(env), ...(opts.secrets ?? []).filter((s): s is string => !!s), ...collectSecrets(body),
    ...collectSecrets(Object.fromEntries(reqHeaders)),
    ...collectSecrets(res && Object.fromEntries(res.headers)),
  ];
  const redact = (value: string | null | undefined) => value ? redactMessage(value, known) : null;
  const reqBody = redactBody(init.body as string | undefined, { extra: opts.requestSecretKeys, known, contentType: reqHeaders.get("Content-Type") });
  const resBody = redactBody(raw, { known, contentType: res?.headers.get("Content-Type") });
  const encoder = new TextEncoder();
  const overflow = (reqBody?.length || 0) + (resBody?.length || 0) > INLINE_BODY_BYTES / 3 &&
    encoder.encode(reqBody ?? "").byteLength + encoder.encode(resBody ?? "").byteLength > INLINE_BODY_BYTES;
  const log = env.DB.prepare(
    `INSERT INTO external_api_calls (biz_domain_id, service, call_source, request_started_at, response_received_at, duration_ms,
       request_method, request_url, request_headers, request_body, response_status, response_status_text, response_headers,
       response_body, success, error_name, error_message, error_code, trace_id, redaction_version)
     VALUES (?, ?, 'backend', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    opts.bizDomainId ?? "", service, startedIso, nowIso(), Date.now() - started,
    init.method ?? "GET", redactUrl(url, known), redactHeaders(reqHeaders, known), overflow && reqBody ? null : reqBody,
    res?.status ?? null, redact(res?.statusText), res ? redactHeaders(res.headers, known) : null,
    overflow && resBody ? null : resBody,
    res?.ok ? 1 : 0, redact(error?.name), redact(error?.message), redact(errorCodeOf(body)), redact(traceIdOf(body)),
    REDACTION_VERSION,
  );
  const write = overflow
    ? env.DB.batch([log, ...bodyParts(env, "request", reqBody), ...bodyParts(env, "response", resBody)])
    : log.run();
  ctx.waitUntil(write.catch(() => console.error("external_api_calls insert failed")));

  if (error) throw new Error("Didar request failed");
  return { status: res!.status, body };
}

/**
 * The decrypted api_key of the BizDomain's installation (installations.api_key_encrypted, written by the install
 * callback from /install/auth/token). Only an 'active' installation counts.
 */
export async function installationApiKey(env: Env, bizDomainId: string): Promise<string> {
  const row = await env.DB.prepare(`SELECT api_key_encrypted, status FROM installations WHERE biz_domain_id = ?`)
    .bind(bizDomainId).first<{ api_key_encrypted: string | null; status: string }>();
  if (!row?.api_key_encrypted) throw new DidarError(0, "INSTALLATION_NOT_FOUND", null);
  if (row.status !== "active") throw new DidarError(0, "INSTALLATION_INACTIVE", null);
  try {
    return await decryptSecret(env.ENCRYPTION_KEY, row.api_key_encrypted);
  } catch {
    throw new DidarError(0, "INSTALLATION_API_KEY_UNREADABLE", null); // e.g. ENCRYPTION_KEY changed
  }
}

/**
 * Didar OpenAPI (https://developers.didar.me): POST ${DIDAR_APP_URL}<path>?apikey=<installation api_key>, result
 * under `Response`. The key is the stored api_key of `bizDomainId`'s installation. There is no global key.
 * For calls on behalf of a user, sessionOpenApi (session.ts) obtains the business ID from the validated session.
 */
export async function didarOpenApi<T = any>(env: Env, ctx: ExecutionContext, path: string, payload: unknown, bizDomainId: string): Promise<T> {
  if (!bizDomainId) throw new DidarError(0, "BIZ_DOMAIN_UNKNOWN", null);
  const apiKey = await installationApiKey(env, bizDomainId);
  const url = `${env.DIDAR_APP_URL}${path}?apikey=${encodeURIComponent(apiKey)}`;
  let status: number, body: any;
  try {
    ({ status, body } = await loggedFetch(env, ctx, "didar.openapi", url, {
      method: "POST",
      headers: payload === undefined ? { Accept: "application/json" } : { "Content-Type": "application/json", Accept: "application/json" },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    }, { bizDomainId, secrets: [apiKey, ...collectSecrets(payload)] }));
  } catch {
    throw new DidarError(0, "DIDAR_OPENAPI_UNREACHABLE", null);
  }
  if (status < 200 || status >= 300 || !body || typeof body !== "object" || !("Response" in body)) {
    const rawCode = errorCodeOf(body);
    const rawTraceId = traceIdOf(body);
    const known = [...envSecrets(env), apiKey, ...collectSecrets(payload), ...collectSecrets(body)];
    throw new DidarError(status, rawCode && redactMessage(rawCode, known), rawTraceId && redactMessage(rawTraceId, known));
  }
  return body.Response as T;
}

// ---------- Installation (marketplace OAuth-style token endpoint) ----------
export type InstallErrorKind = "invalid_client" | "invalid_code" | "expired_code" | "used_code" | "didar_service" | "unknown";

export type InstallResult =
  | { ok: true; apiKey: string; scope: string }
  | { ok: false; kind: InstallErrorKind; status: number; code: string | null; traceId: string | null };

/** Maps a marketplace install error (envelope error.code or OAuth-style `error`) to what the callback should say. */
export function classifyInstallError(status: number, code: string | null): InstallErrorKind {
  const c = (code ?? "").toUpperCase();
  if (c === "INVALID_CLIENT" || c.includes("CLIENT_CREDENTIALS") || c === "UNAUTHORIZED_CLIENT") return "invalid_client";
  if (c.includes("DIDAR_SERVICE") || c.includes("DIDARSERVICE") || c.startsWith("DIDAR_")) return "didar_service";
  if (c.includes("EXPIRED")) return "expired_code";
  if (c.includes("ALREADY_USED") || c.includes("CONSUMED") || c.endsWith("_USED")) return "used_code";
  if (c === "INVALID_GRANT" || c.includes("CODE_INVALID") || c.includes("INVALID_CODE") || c === "INVALID_REQUEST") return "invalid_code";
  if (status === 401) return "invalid_client";
  if (status === 410) return "expired_code";
  if (status === 409) return "used_code";
  if (status === 400 || status === 404) return "invalid_code";
  if (status >= 500) return "didar_service";
  return "unknown";
}

/**
 * Callback `code` -> installation api_key. POST {MARKETPLACE_URL}/install/auth/token, form-urlencoded.
 * Success has no envelope: {"api_key":"...","scope":"..."}. The code is one-time, so it is never retried.
 */
export async function completeInstallation(env: Env, ctx: ExecutionContext, code: string, redirectUri: string): Promise<InstallResult> {
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: env.DIDAR_CLIENT_ID,
    client_secret: env.DIDAR_CLIENT_SECRET,
  });
  let status: number, body: any;
  try {
    ({ status, body } = await loggedFetch(env, ctx, "didar.install_token", `${env.MARKETPLACE_URL}/install/auth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
    }, { requestSecretKeys: ["code"], secrets: [code], timeoutMs: MARKETPLACE_TIMEOUT_MS }));
  } catch {
    console.error("install token request failed");
    return { ok: false, kind: "didar_service", status: 0, code: null, traceId: null };
  }

  const apiKey = body?.api_key;
  const scope = body?.scope;
  if (status >= 200 && status < 300 && typeof apiKey === "string" && apiKey.trim() && typeof scope === "string") {
    return { ok: true, apiKey, scope };
  }
  const errCode = errorCodeOf(body);
  const kind = status >= 200 && status < 300 ? "unknown" : classifyInstallError(status, errCode);
  console.error("install failed", status, kind);
  const known = [...envSecrets(env), code, ...collectSecrets(body)];
  const traceId = traceIdOf(body);
  return { ok: false, kind, status, code: errCode && redactMessage(errCode, known), traceId: traceId && redactMessage(traceId, known) };
}
