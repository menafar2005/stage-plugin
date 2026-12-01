import { jwtVerify, type JWTPayload } from "jose";
import type { Secrets } from "./config";
import { decryptSecret, launchSecretContext } from "./crypto";
import { Env, isGuid, nowSec, sha256Hex } from "./util";

const ROUTE_SETTINGS = {
  link: { secret: "JWT_SECRET_LINK", runtime: "DIDAR_RUNTIME_ID_LINK" },
  custom_modal: { secret: "JWT_SECRET_CUSTOM_MODAL", runtime: "DIDAR_RUNTIME_ID_CUSTOM_MODAL" },
  custom_panel: { secret: "JWT_SECRET_CUSTOM_PANEL", runtime: "DIDAR_RUNTIME_ID_CUSTOM_PANEL" },
  json_modal: { secret: "JWT_SECRET_JSON_MODAL", runtime: "DIDAR_RUNTIME_ID_JSON_MODAL" },
  json_panel: { secret: "JWT_SECRET_JSON_PANEL", runtime: "DIDAR_RUNTIME_ID_JSON_PANEL" },
  settings: { secret: "JWT_SECRET_SETTINGS", runtime: "DIDAR_APP_ID" },
} as const satisfies Record<string, { secret: keyof Secrets; runtime: keyof Secrets }>;

export type ExtensionKind = keyof typeof ROUTE_SETTINGS;
export type PageKind = Extract<ExtensionKind, "link" | "custom_modal" | "custom_panel" | "settings">;
const ENTITY_TYPES = ["deal", "person", "company", "case", "activity"] as const;
type EntityType = typeof ENTITY_TYPES[number];
const ENTITY_PARAMS = ["location", "resource", "view", "selectedIds"] as const;
const CLOCK_SKEW_SECONDS = 5;
const JWT_TYPE = "app-launch+jwt";
const ISSUER = "Didar.Marketplace.AppLaunch";

export interface LaunchContext {
  userId: string;
  bizDomainId: string;
  appId: string;
  installationId: string;
  runtimeId: string;
  target: "extension" | "settings_page";
  location: number | null;
  entityType: EntityType | null;
  entityIds: string[];
  view: "details" | "list" | null;
  jwtExpiresAt: number;
}

export interface VerifiedLaunch {
  context: LaunchContext;
  jtiHash: string;
  bodyHash: unknown;
}

export const INVALID_LAUNCH = "این اجرا معتبر نیست یا منقضی شده؛ اکستنشن را دوباره از دیدار باز کن.";
const INVALID_CONTEXT = "اطلاعات زمینه با اجرای تأییدشده همخوان نیست.";
const WRONG_CONFIG = "تنظیمات اجرای این مقصد کامل نیست؛ با پشتیبانی اپ تماس بگیر.";
const REPLAYED_LAUNCH = "این اجرا قبلاً استفاده شده؛ اکستنشن را دوباره از دیدار باز کن.";

type LaunchResult =
  | { ok: true; launch: VerifiedLaunch }
  | { ok: false; status: number; message: string; verified?: LaunchContext };

const nonEmptyString = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;
const isTimestamp = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;
const isEntityType = (v: unknown): v is EntityType => ENTITY_TYPES.some((type) => type === v);
const isIdArray = (v: unknown): v is string[] => Array.isArray(v) && v.every(nonEmptyString);

function single(params: URLSearchParams, key: string): string | null {
  const values = params.getAll(key);
  return values.length === 1 && nonEmptyString(values[0]) ? values[0] : null;
}

function normalizeLocation(value: unknown): number | null {
  return typeof value === "string" && /^0*[1-9]$/.test(value.trim()) ? Number(value) : null;
}

function selectedIds(value: string | null): string[] | null {
  if (value === null) return null;
  try {
    const ids: unknown = JSON.parse(value);
    return isIdArray(ids) ? ids : null;
  } catch {
    return null;
  }
}

function configuredRuntimeId(env: Env, kind: ExtensionKind): string | undefined {
  return env[ROUTE_SETTINGS[kind].runtime]?.trim();
}

export function matchesConfiguredLaunchIds(env: Env, kind: ExtensionKind, context: LaunchContext): boolean {
  const appId = env.DIDAR_APP_ID?.trim();
  const runtimeId = configuredRuntimeId(env, kind);
  return (!appId || context.appId === appId) && (!runtimeId || context.runtimeId === runtimeId);
}

async function resolveLaunchSecret(env: Env, kind: ExtensionKind, encrypted?: string): Promise<string | null> {
  if (encrypted === undefined) {
    const dedicated = env[ROUTE_SETTINGS[kind].secret];
    return dedicated?.trim() ? dedicated : env.DIDAR_CLIENT_SECRET;
  }
  try {
    return await decryptSecret(env.ENCRYPTION_KEY, encrypted, launchSecretContext(kind));
  } catch {
    return null;
  }
}

async function launchSigningKey(env: Env, kind: ExtensionKind): Promise<Uint8Array | null> {
  // Settings has its own signed target. The five extension routes share the target "extension".
  const runtimeId = configuredRuntimeId(env, kind);
  const overlappingRoutes = kind === "settings" ? [] : (Object.keys(ROUTE_SETTINGS) as ExtensionKind[]).filter((other) =>
    other !== kind && other !== "settings" && (!runtimeId || configuredRuntimeId(env, other) === runtimeId),
  );
  const { results } = await env.DB.prepare(
    `SELECT extension_kind, secret_encrypted FROM app_launch_secrets
     WHERE extension_kind = ? OR (? = 1 AND extension_kind <> 'settings')`,
  ).bind(kind, Number(overlappingRoutes.length > 0)).all<{ extension_kind: ExtensionKind; secret_encrypted: string }>();
  const stored = new Map(results.map((row) => [row.extension_kind, row.secret_encrypted]));
  const secret = await resolveLaunchSecret(env, kind, stored.get(kind));
  if (!secret?.trim()) return null;

  const key = new TextEncoder().encode(secret);
  const usesClientSecret = secret === env.DIDAR_CLIENT_SECRET;
  if (key.byteLength < 32 || (usesClientSecret && (!env.DIDAR_APP_ID?.trim() || !runtimeId))) return null;

  const otherKeys = await Promise.all(overlappingRoutes.map((other) => resolveLaunchSecret(env, other, stored.get(other))));
  return otherKeys.includes(secret) ? null : key;
}

function verifiedContext(
  claims: JWTPayload, target: LaunchContext["target"], now: number,
): LaunchContext | null {
  const { sub, user_id, biz_domain_id, app_id, installation_id, runtime_id, runtime_target, exp, iat, nbf } = claims;
  if (claims.token_use !== "app_launch" || !nonEmptyString(claims.jti) ||
      !isGuid(user_id) || sub !== user_id || !isGuid(biz_domain_id) ||
      !isGuid(app_id) || !nonEmptyString(installation_id) || !nonEmptyString(runtime_id) || runtime_target !== target ||
      !isTimestamp(exp) || !isTimestamp(iat) || !isTimestamp(nbf) ||
      exp <= now || iat > now + CLOCK_SKEW_SECONDS || iat >= exp || nbf >= exp) return null;

  const base = {
    userId: user_id, bizDomainId: biz_domain_id, appId: app_id, installationId: installation_id,
    runtimeId: runtime_id, target, jwtExpiresAt: exp,
  };
  if (target === "settings_page") {
    if (runtime_id !== app_id || ["location", "entity_type", "entity_id"].some((key) => Object.hasOwn(claims, key))) return null;
    return { ...base, location: null, entityType: null, entityIds: [], view: null };
  }

  const location = normalizeLocation(claims.location);
  const ids = nonEmptyString(claims.entity_id) ? [claims.entity_id] : claims.entity_id;
  if (location === null || !isEntityType(claims.entity_type) || !isIdArray(ids)) return null;
  return {
    ...base, location, entityType: claims.entity_type, entityIds: ids,
    view: location % 2 === 0 ? "details" : "list",
  };
}

function matchesQuery(query: URLSearchParams, context: LaunchContext): boolean {
  if (single(query, "userId") !== context.userId || single(query, "companyId") !== context.bizDomainId ||
      single(query, "id") !== context.runtimeId || single(query, "target") !== context.target) return false;
  if (context.target === "settings_page") return ENTITY_PARAMS.every((key) => !query.has(key));

  const ids = selectedIds(single(query, "selectedIds"));
  return normalizeLocation(single(query, "location")) === context.location &&
    single(query, "resource") === context.entityType && single(query, "view") === context.view &&
    ids !== null && ids.length === context.entityIds.length && ids.every((id, i) => id === context.entityIds[i]);
}

export async function verifyLaunch(req: Request, env: Env, kind: ExtensionKind): Promise<LaunchResult> {
  const query = new URL(req.url).searchParams;
  const token = single(query, "token");
  if (!token || query.has("launchCode")) return { ok: false, status: 401, message: INVALID_LAUNCH };

  const expectedApp = env.DIDAR_APP_ID?.trim();
  if (!nonEmptyString(env.DIDAR_CLIENT_ID) || (expectedApp && !isGuid(expectedApp))) {
    return { ok: false, status: 503, message: WRONG_CONFIG };
  }
  const signingKey = await launchSigningKey(env, kind);
  if (!signingKey) return { ok: false, status: 503, message: WRONG_CONFIG };

  const now = nowSec();
  let claims: JWTPayload;
  try {
    // Verify the HMAC over the original encoded header and payload before using any claims.
    const jwt = await jwtVerify(token, signingKey, {
      algorithms: ["HS256"], issuer: ISSUER, audience: env.DIDAR_CLIENT_ID, typ: JWT_TYPE,
      requiredClaims: ["exp", "iat", "nbf", "sub", "jti"], clockTolerance: CLOCK_SKEW_SECONDS,
      currentDate: new Date(now * 1000),
    });
    if (jwt.protectedHeader.typ !== JWT_TYPE || jwt.payload.aud !== env.DIDAR_CLIENT_ID) {
      return { ok: false, status: 401, message: INVALID_LAUNCH };
    }
    claims = jwt.payload;
  } catch {
    return { ok: false, status: 401, message: INVALID_LAUNCH };
  }

  const context = verifiedContext(claims, kind === "settings" ? "settings_page" : "extension", now);
  if (!context || !matchesConfiguredLaunchIds(env, kind, context)) {
    return { ok: false, status: 401, message: INVALID_LAUNCH };
  }
  if (!matchesQuery(query, context)) return { ok: false, status: 400, message: INVALID_CONTEXT, verified: context };
  return { ok: true, launch: { context, jtiHash: await sha256Hex(claims.jti!), bodyHash: claims.body_sha256 } };
}

/**
 * The write immediately after the claim uses SQLite changes() in the same D1 transaction.
 * A conflict or an expired JWT inserts zero rows, so it cannot create an event or a session.
 */
export function consumeLaunch(env: Env, launch: VerifiedLaunch) {
  const exp = launch.context.jwtExpiresAt;
  return env.DB.prepare(
    `INSERT INTO app_launch_uses (jti_hash, expires_at)
     SELECT ?, ? WHERE ? > unixepoch() ON CONFLICT(jti_hash) DO NOTHING`,
  ).bind(launch.jtiHash, exp, exp);
}

export async function rejectedLaunchUse(env: Env, launch: VerifiedLaunch) {
  const expired = await env.DB.prepare("SELECT ? <= unixepoch() AS expired")
    .bind(launch.context.jwtExpiresAt).first<number>("expired");
  return expired
    ? { status: 401, message: INVALID_LAUNCH }
    : { status: 409, message: REPLAYED_LAUNCH };
}

export function launchEvent(
  env: Env, context: LaunchContext, kind: ExtensionKind, payload: string | null, responseBody: string | null = null,
) {
  const { bizDomainId, runtimeId, location, entityType, entityIds } = context;
  return env.DB.prepare(
    `INSERT INTO extension_events (biz_domain_id, runtime_id, event_action, event_object, location, entity_ids, payload, response_body)
     SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE changes() = 1`,
  ).bind(bizDomainId, runtimeId, kind, entityType, location, JSON.stringify(entityIds), payload, responseBody);
}

export type BodyHashStatus = "matched" | "mismatch" | "missing" | "not_checked";

export function launchDiagnostics(
  env: Env, status: "verified" | "invalid" | "not_checked", context?: LaunchContext, bodyHash?: BodyHashStatus,
) {
  if (env.APP_ENV !== "development" || env.LAUNCH_DIAGNOSTICS !== "true") return undefined;
  return {
    jwt: status,
    ...context && {
      user_id: context.userId, biz_domain_id: context.bizDomainId, app_id: context.appId,
      installation_id: context.installationId, runtime_id: context.runtimeId, runtime_target: context.target,
      exp: context.jwtExpiresAt,
    },
    ...bodyHash && { body_sha256: bodyHash },
  };
}
