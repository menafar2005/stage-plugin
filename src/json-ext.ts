import modalSchema from "../didar/json-modal.schema.json";
import { consumeLaunch, launchDiagnostics, launchEvent, REPLAYED_LAUNCH, verifyLaunch, type BodyHashStatus } from "./run";
import { collectSecrets, Env, envSecrets, json, LAUNCH_HEADERS, redactBody, sha256Hex } from "./util";

export function corsHeaders(env: Env): Record<string, string> {
  return {
    ...LAUNCH_HEADERS,
    "Access-Control-Allow-Origin": env.DIDAR_ORIGIN,
    Vary: "Origin",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}

type JsonReply = {
  ok: boolean;
  message?: string;
  errors?: Record<string, string>;
  close?: boolean;
  data?: { values: Record<string, unknown> };
  diagnostics?: ReturnType<typeof launchDiagnostics>;
};

export const jsonReply = (env: Env, body: JsonReply, status = 200, extra: HeadersInit = {}) =>
  json({ ...body, succeeded: body.ok }, { status, headers: { ...corsHeaders(env), ...extra } });

const BODY_MAX_CHARS = 64 * 1024;
const BODY_MAX_BYTES = 3 * BODY_MAX_CHARS;
const INVALID_BODY = "بدنه‌ی درخواست JSON معتبر نیست.";
type BodyResult =
  | { ok: true; payload: Record<string, unknown>; raw: string; hash: "matched" }
  | { ok: false; status: number; message: string; hash: BodyHashStatus };

// Request.text() strips a UTF-8 BOM and replaces malformed sequences. Reject both before decoding so
// re-encoding the text for SHA-256 always reproduces every original byte. The stream enforces the size limit.
function checkedBody(req: Request): Request {
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let first = true;
  let bytes = 0;
  const stream = req.body!.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      bytes += chunk.byteLength;
      if (bytes > BODY_MAX_BYTES) throw new RangeError("JSON body exceeds the size limit");
      const text = utf8.decode(chunk, { stream: true });
      if (first && text) {
        if (text.startsWith("\uFEFF")) throw new Error("Unexpected BOM");
        first = false;
      }
      controller.enqueue(chunk);
    },
    flush() {
      utf8.decode();
    },
  }));
  const init = { method: "POST", body: stream, duplex: "half" };
  return new Request(req.url, init);
}

async function readSignedPayload(req: Request, signedHash: unknown): Promise<BodyResult> {
  if (typeof signedHash !== "string" || !/^[0-9a-f]{64}$/.test(signedHash)) {
    return { ok: false, status: 400, message: "هش معتبر بدنه در JWT وجود ندارد.", hash: "missing" };
  }
  const type = req.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  if (type !== "application/json") {
    return { ok: false, status: 415, message: "نوع محتوای درخواست باید application/json باشد.", hash: "not_checked" };
  }
  if (!req.body) return { ok: false, status: 400, message: INVALID_BODY, hash: "not_checked" };
  let raw: string;
  try {
    const body = checkedBody(req);
    raw = await body.text();
  } catch (e) {
    return { ok: false, status: e instanceof RangeError ? 413 : 400, message: INVALID_BODY, hash: "not_checked" };
  }
  if (raw.length > BODY_MAX_CHARS) return { ok: false, status: 413, message: INVALID_BODY, hash: "not_checked" };
  if (await sha256Hex(raw) !== signedHash) {
    return { ok: false, status: 400, message: "هش بدنه با JWT همخوان نیست.", hash: "mismatch" };
  }
  try {
    const payload: unknown = JSON.parse(raw);
    if (payload && typeof payload === "object" && !Array.isArray(payload)) {
      return { ok: true, payload: payload as Record<string, unknown>, raw, hash: "matched" };
    }
  } catch {
    // The signature and hash may be valid even when the bytes are invalid JSON.
  }
  return { ok: false, status: 400, message: INVALID_BODY, hash: "matched" };
}

type Text = string | Record<string, string>;
interface Item {
  type: string;
  key?: string;
  label?: Text;
  required?: boolean;
  readOnly?: boolean;
  defaultValue?: unknown;
  min?: number;
  max?: number;
  minLength?: number;
  maxLength?: number;
  options?: { label: Text; value: string | number | boolean }[];
}
const INPUT_TYPES = new Set(["text", "textarea", "number", "date", "select", "radio", "checkbox"]);
const MODAL_ITEMS: Item[] = modalSchema.sections.flatMap((section) => section.items).filter((item) =>
  INPUT_TYPES.has(item.type) && "key" in item,
);

function validateField(item: Item, raw: unknown, name: string): string | undefined {
  if (raw == null || (typeof raw === "string" && !raw.trim())) {
    if (item.required && (raw !== undefined || item.defaultValue === undefined)) return `«${name}» الزامی است.`;
    return;
  }

  switch (item.type) {
    case "text":
    case "textarea": {
      if (typeof raw !== "string") return `«${name}» باید متن باشد.`;
      const length = raw.trim().length;
      if (item.minLength != null && length < item.minLength) return `«${name}» حداقل ${item.minLength} کاراکتر است.`;
      if (item.maxLength != null && length > item.maxLength) return `«${name}» حداکثر ${item.maxLength} کاراکتر است.`;
      return;
    }
    case "number":
      if (typeof raw !== "number" || !Number.isFinite(raw)) return `«${name}» باید عدد باشد.`;
      if (item.min != null && raw < item.min) return `«${name}» نباید کمتر از ${item.min} باشد.`;
      if (item.max != null && raw > item.max) return `«${name}» نباید بیشتر از ${item.max} باشد.`;
      return;
    case "date":
      if (typeof raw !== "string" || Number.isNaN(Date.parse(raw))) return `«${name}» تاریخ معتبر نیست.`;
      return;
    case "select":
    case "radio":
      if (!item.options?.some((option) => option.value === raw)) return `مقدار «${name}» در گزینه‌ها نیست.`;
      return;
    case "checkbox":
      if (typeof raw !== "boolean") return `«${name}» باید بله یا خیر باشد.`;
      if (item.required && !raw) return `«${name}» باید تأیید شود.`;
  }
}

function validateModal(payload: Record<string, unknown>): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const item of MODAL_ITEMS) {
    const key = item.key!;
    const label = item.label;
    const name = typeof label === "string" ? label : label?.fa ?? label?.en ?? key;
    const error = validateField(item, item.readOnly ? item.defaultValue : payload[key], name);
    if (error) errors[key] = error;
  }
  return errors;
}

export async function jsonExtension(req: Request, env: Env, kind: "json_modal" | "json_panel"): Promise<Response> {
  const verified = await verifyLaunch(req, env, kind);
  if (!verified.ok) {
    const diagnostics = launchDiagnostics(env, verified.verified ? "verified" : "invalid", verified.verified, "not_checked");
    return jsonReply(env, { ok: false, message: verified.message, diagnostics }, verified.status);
  }

  const { launch } = verified;
  const body = await readSignedPayload(req, launch.bodyHash);
  const diagnostics = launchDiagnostics(env, "verified", launch.context, body.hash);
  if (!body.ok) return jsonReply(env, { ok: false, message: body.message, diagnostics }, body.status);

  const modal = kind === "json_modal";
  if (modal) {
    const errors = validateModal(body.payload);
    // Didar shows per-field validation errors through its JSON response contract.
    if (Object.keys(errors).length) {
      return jsonReply(env, { ok: false, message: "بعضی از مقادیر معتبر نیستند.", errors, diagnostics });
    }
  }

  const reply = modal
    ? jsonReply(env, { ok: true, message: "اطلاعات ثبت شد.", close: true, diagnostics })
    : jsonReply(env, { ok: true, diagnostics, data: { values: await panelValues(env, launch.context.bizDomainId) } });
  const known = [...envSecrets(env), ...collectSecrets(Object.fromEntries(req.headers))];
  const requestBody = redactBody(body.raw, { known });
  const responseBody = redactBody(await reply.clone().text(), { known });
  const [consumed] = await env.DB.batch([
    consumeLaunch(env, launch),
    launchEvent(env, launch.context, kind, requestBody, responseBody),
  ]);
  if (consumed.meta.changes !== 1) {
    return jsonReply(env, { ok: false, message: REPLAYED_LAUNCH, diagnostics }, 409);
  }
  return reply;
}

async function panelValues(env: Env, biz: string) {
  const [totals, today, last] = await env.DB.batch<{
    n?: number; assigned_user_id?: string; deal_id?: string; created_at?: string;
  }>([
    env.DB.prepare(`SELECT COUNT(*) AS n FROM assignment_logs WHERE biz_domain_id = ?`).bind(biz),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM assignment_logs WHERE biz_domain_id = ? AND created_at >= date('now')`).bind(biz),
    env.DB.prepare(
      `SELECT assigned_user_id, deal_id, created_at FROM assignment_logs WHERE biz_domain_id = ? ORDER BY created_at DESC, id DESC LIMIT 1`,
    ).bind(biz),
  ]);
  const latest = last.results[0];
  return {
    totalAssignments: String(totals.results[0]?.n ?? 0),
    todayAssignments: String(today.results[0]?.n ?? 0),
    lastAssignment: latest?.deal_id ? `${latest.assigned_user_id} — ${latest.created_at}` : "—",
  };
}
