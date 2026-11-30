import { AppConfig, CONFIG, LAUNCH_SECRET_KEYS, Secrets } from "./config";

/**
 * What Cloudflare provides: the D1 binding plus the secrets set on the Worker
 * (Settings -> Variables and Secrets: DIDAR_CLIENT_ID, DIDAR_CLIENT_SECRET, ENCRYPTION_KEY, DIDAR_INSTALLATION_URL).
 */
export interface Bindings extends Partial<Record<keyof Secrets, string>> {
  DB: D1Database;
  APP_ENV?: string;
  LAUNCH_DIAGNOSTICS?: string;
}

/** Bindings + project config + secrets. Handlers always receive this, built per request by withConfig. */
export type Env = Bindings & AppConfig & Secrets;

export function withConfig(bindings: Bindings): Env {
  return {
    DIDAR_CLIENT_ID: "", DIDAR_CLIENT_SECRET: "", ENCRYPTION_KEY: "", DIDAR_INSTALLATION_URL: "",
    ...bindings,
    ...CONFIG,
  };
}

const enc = new TextEncoder();

export const LAUNCH_HEADERS = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" };
export const isGuid = (v: unknown): v is string =>
  typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);

export const nowIso = () => new Date().toISOString();
export const nowSec = () => Math.floor(Date.now() / 1000);

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomToken(bytes = 24): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function getCookie(req: Request, name: string): string | null {
  const header = req.headers.get("Cookie") ?? "";
  for (const part of header.split(/;\s*/)) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i) === name) {
      try {
        return decodeURIComponent(part.slice(i + 1));
      } catch {
        return null;
      }
    }
  }
  return null;
}

/** Cookie readable inside Didar's iframe (third-party context). */
export function iframeCookie(name: string, value: string, maxAgeSec: number): string {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; Secure; SameSite=None; Partitioned`;
}

export function json(body: unknown, init: ResponseInit = {}): Response {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { ...init, headers });
}

export function text(status: number, message: string, headers: HeadersInit = {}): Response {
  return new Response(message, { status, headers: { "Content-Type": "text/plain; charset=utf-8", ...headers } });
}

export function escapeHtml(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

// ---- Redaction: secrets never reach logs, event tables, debug output or the browser ----
// Keys are compared after normalisation (lower case, separators removed), so accessToken, access_token,
// ACCESS-TOKEN and AccessToken are the same key. error.code / traceId / refreshTokenExpiresAt stay visible.
export const REDACTED = "[REDACTED]";

const SECRET_KEYS = new Set([
  "clientsecret", "launchcode", "state", "accesstoken", "refreshtoken", "idtoken", "token", "apikey", "xapikey",
  "authorization", "proxyauthorization", "cookie", "setcookie", "password", "secret", "sessionid", "didarrun",
  "referer", "referrer",
]);

export const normalizeKey = (k: string) => k.toLowerCase().replace(/[^a-z0-9]/g, "");

/** True for any key that names a credential: the fixed set plus *token, *secret, *apikey, *password. */
export function isSecretKey(key: string, extra: readonly string[] = []): boolean {
  const k = normalizeKey(key);
  if (SECRET_KEYS.has(k) || extra.some((e) => normalizeKey(e) === k)) return true;
  return k.endsWith("token") || k.endsWith("secret") || k.endsWith("apikey") || k.endsWith("password");
}

/** Body field names such as state, nextPageToken or a suffix of "secret" can be ordinary app data. */
function isBodyCredentialKey(key: string, extra: readonly string[]): boolean {
  const k = normalizeKey(key);
  return (SECRET_KEYS.has(k) && !["state", "referer", "referrer"].includes(k)) ||
    ["jwtsecret", "bearertoken", "privatekey"].includes(k) ||
    extra.some((name) => normalizeKey(name) === k);
}

/** Collects the values of every secret key in a parsed body, so they can be scrubbed from any other text too. */
export function collectSecrets(value: unknown, extra: readonly string[] = [], out: string[] = []): string[] {
  if (Array.isArray(value)) value.forEach((v) => collectSecrets(v, extra, out));
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (isBodyCredentialKey(k, extra)) collectSecretStrings(v, out);
      else collectSecrets(v, extra, out);
    }
  }
  return out;
}

function collectSecretStrings(value: unknown, out: string[]) {
  if (typeof value === "string" && value) {
    out.push(value);
    const credential = /^(?:bearer|basic)\s+(\S+)$/i.exec(value)?.[1];
    if (credential) out.push(credential);
  } else if (value && typeof value === "object") {
    Object.values(value).forEach((v) => collectSecretStrings(v, out));
  }
}

/**
 * Removes every known secret value (exact match, also URL-encoded) and anything that looks like a JWT or a long
 * opaque token. Known values matter: a refresh token may contain dots or be short enough to escape the regexes.
 */
export function scrubText(s: string, known: readonly string[] = [], maskOpaque = true): string {
  return textScrubber(known, maskOpaque)(s);
}

function textScrubber(known: readonly string[], maskOpaque: boolean) {
  const forms = [...new Set(known)].filter(Boolean).sort((a, b) => b.length - a.length).flatMap((secret) => {
    const encoded = encodeURIComponent(new TextDecoder().decode(enc.encode(secret)));
    const formEncoded = new URLSearchParams({ v: secret }).toString().slice(2);
    return [...new Set([secret, encoded, formEncoded, JSON.stringify(secret).slice(1, -1)])];
  });
  return (value: string) => {
    let clean = value;
    for (const form of forms) clean = clean.replaceAll(form, REDACTED);
    return maskTokens(clean, maskOpaque);
  };
}

function maskTokens(s: string, maskOpaque: boolean): string {
  const jwtMasked = s.replace(/eyJ[\w-]+\.[\w-]+\.[\w-]*/g, "[REDACTED_JWT]");
  return maskOpaque ? jwtMasked.replace(/[A-Za-z0-9+_-]{40,}={0,2}/g, REDACTED) : jwtMasked;
}

/** `key=value` / `"key":"value"` pairs for secret keys inside free text (non-JSON bodies, error messages). */
function scrubPairs(s: string, extra: readonly string[], matchKey: (key: string, extra: readonly string[]) => boolean = isSecretKey): string {
  return s
    .replace(/("([^"\\]{1,64})"\s*:\s*)"(?:[^"\\]|\\.)*"/g, (m, pre: string, key: string) => (matchKey(key, extra) ? `${pre}"${REDACTED}"` : m))
    .replace(/(^|\n)([ \t]*([A-Za-z][A-Za-z0-9_.\- \t]{0,63}):[ \t]*)[^\r\n]*/g, (m, sep: string, prefix: string, key: string) => (matchKey(key, extra) ? `${sep}${prefix}${REDACTED}` : m))
    .replace(/(^|[?&\s;,])([A-Za-z0-9_.-]{1,64})=([^&\s;,]*)/g, (m, sep: string, key: string) => (matchKey(key, extra) ? `${sep}${key}=${REDACTED}` : m));
}

function redactJsonSource(raw: string, extra: readonly string[], known: readonly string[]): string {
  // The input has already been checked as JSON. Work on token positions to retain the original
  // encoding, spacing, duplicate keys and number syntax outside credential values.
  const scan = () => raw.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}\[\]:,]|[^{}\[\]":,\s]+/g);
  const tokens = scan();
  const credentials: { start: number; end: number }[] = [];
  const secrets = [...known];
  for (const field of tokens) {
    if (!field[0].startsWith('"') || tokens.next().value?.[0] !== ":" || !isBodyCredentialKey(JSON.parse(field[0]), extra)) continue;
    let valueToken = tokens.next().value!;
    const start = valueToken.index!;
    if (valueToken[0] === "{" || valueToken[0] === "[") {
      let depth = 1;
      while (depth > 0) {
        valueToken = tokens.next().value!;
        if (valueToken[0] === "{" || valueToken[0] === "[") depth++;
        if (valueToken[0] === "}" || valueToken[0] === "]") depth--;
      }
    }
    const end = valueToken.index! + valueToken[0].length;
    const value: unknown = JSON.parse(raw.slice(start, end));
    if (value !== null && value !== "") {
      collectSecretStrings(value, secrets);
      credentials.push({ start, end });
    }
  }

  const output: string[] = [];
  let cursor = 0;
  let credential = 0;
  const cleanText = textScrubber(secrets, false);
  for (const token of scan()) {
    const start = token.index!;
    if (start < cursor) continue;
    const edit = credentials[credential];
    if (edit?.start === start) {
      output.push(raw.slice(cursor, start), JSON.stringify(REDACTED));
      cursor = edit.end;
      credential++;
      continue;
    }
    if (!token[0].startsWith('"')) continue;

    const value: string = JSON.parse(token[0]);
    const clean = cleanText(scrubPairs(value, extra, isBodyCredentialKey));
    if (clean !== value) {
      output.push(raw.slice(cursor, start), JSON.stringify(clean));
      cursor = start + token[0].length;
    }
  }
  output.push(raw.slice(cursor));
  return output.join("");
}

function redactFormSource(raw: string, extra: readonly string[], known: readonly string[]): string {
  const fields = raw.split("&").map((source) => {
    const parsed = new URLSearchParams(`_${source}`);
    const [key, value] = parsed.entries().next().value!;
    const field = key.slice(1);
    return { source, field, value, credential: source.includes("=") && isBodyCredentialKey(field, extra) };
  });
  const secrets = [...known, ...fields.filter((f) => f.credential).map((f) => f.value)];
  const cleanText = textScrubber(secrets, false);
  return fields.map(({ source, field, value, credential }) => {
    const equals = source.indexOf("=");
    const key = cleanText(field);
    if (equals < 0) return key === field ? source : encodeURIComponent(key);
    const clean = credential && value ? REDACTED : cleanText(value);
    return `${key === field ? source.slice(0, equals) : encodeURIComponent(key)}=${clean === value ? source.slice(equals + 1) : encodeURIComponent(clean)}`;
  }).join("&");
}

/** Retain the source text outside credential values. Empty bodies and absent bodies are distinct. */
export function redactBody(
  raw: string | null | undefined, opts: { extra?: readonly string[]; known?: readonly string[]; contentType?: string | null } = {},
): string | null {
  if (raw == null || raw === "") return raw ?? null;
  const { extra = [], known = [], contentType } = opts;
  if (contentType?.toLowerCase().includes("application/x-www-form-urlencoded")) return redactFormSource(raw, extra, known);
  try {
    JSON.parse(raw.replace(/^\uFEFF/, ""));
  } catch {
    return scrubText(scrubPairs(raw, extra, isBodyCredentialKey), known, false);
  }
  return redactJsonSource(raw, extra, known);
}

/** Error messages / anything printed with console.*: secret pairs, known values and token-looking strings removed. */
export function redactMessage(s: unknown, known: readonly string[] = []): string {
  return scrubText(scrubPairs(String(s ?? ""), []), known).slice(0, 2000);
}

export function redactHeaders(h: Headers, known: readonly string[] = []): string {
  const out: Record<string, string> = {};
  h.forEach((v, k) => (out[k] = isSecretKey(k) ? REDACTED : k in out ? `${out[k]}, ${scrubText(v, known)}` : scrubText(v, known)));
  return JSON.stringify(out);
}

/** Query string with secret params (apikey, launchCode, code, state, refresh_token, ...) masked. */
export function redactedQuery(url: URL, known: readonly string[] = []): string {
  const p = new URLSearchParams(url.search);
  for (const k of [...new Set(p.keys())]) if (isSecretKey(k, ["code"])) p.set(k, REDACTED);
  return scrubText(p.toString().replace(/%5BREDACTED%5D/g, REDACTED), known);
}

/** Full URL with secret query params masked and known secrets removed from the path; the fragment is dropped. */
export function redactUrl(raw: string, known: readonly string[] = []): string {
  try {
    const u = new URL(raw);
    const q = redactedQuery(u, known);
    return `${u.origin}${scrubText(u.pathname, known)}${q ? "?" + q : ""}`;
  } catch {
    return "[unparseable url]";
  }
}

/** Secret values from the environment that must never appear in any log, whatever key they sit under. */
export const envSecrets = (env: Partial<Env>): string[] =>
  [env.DIDAR_CLIENT_SECRET, env.ENCRYPTION_KEY, ...LAUNCH_SECRET_KEYS.map((key) => env[key])].filter((v): v is string => !!v?.trim());
