import { collectSecrets, type Env, envSecrets, isSecretKey, redactHeaders, redactMessage, redactedQuery } from "./util";

type Reservation = { id: number; request_count: number; ip: string; country: string; receivedAt: number; allowed: boolean };
type RateLimitBucket = "launch" | "preflight" | "method-not-allowed";

export async function reserveRateLimit(
  req: Request, env: Env, path: string, receivedAt: number, bucket: RateLimitBucket = "launch",
): Promise<Reservation> {
  const limit = Number(env.RATE_LIMIT_PER_MINUTE ?? 120);
  const headerIp = req.headers.get("CF-Connecting-IP") ?? "";
  const ip = /^[\da-f:.]{1,45}$/i.test(headerIp) ? headerIp : "";
  const country = req.cf?.country ?? req.headers.get("CF-IPCountry");
  const windowStart = Math.floor(receivedAt / 60_000) * 60;
  const rateKey = `ip:${ip || "unknown"}${bucket === "launch" ? "" : `|${bucket}`}`;
  const row = await env.DB.prepare(
    `INSERT INTO rate_limits (rate_key, route_key, window_start, request_count) VALUES (?, ?, ?, 1)
     ON CONFLICT(rate_key, route_key, window_start) DO UPDATE SET request_count = request_count + 1, updated_at = CURRENT_TIMESTAMP
     RETURNING id, request_count`,
  ).bind(rateKey, path, windowStart).first<{ id: number; request_count: number }>();
  if (!row) throw new Error("Missing rate-limit reservation");
  return { ...row, ip, country: typeof country === "string" ? country : "", receivedAt, allowed: row.request_count <= limit };
}

// Keep both bodies and the HTTP metadata under D1's row limit. The limit is above the plugin's
// accepted JSON request size. A body outside the capture limit is labelled instead of being clipped.
const BODY_CAPTURE_BYTES = 512 * 1024;
type BodyCapture = { text: string; status: "captured" | "absent" | "too_large" | "unreadable" };

async function captureBody(body: ReadableStream<Uint8Array> | null): Promise<BodyCapture> {
  if (!body) return { text: "", status: "absent" };
  const reader = body.getReader();
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let bytes = 0;
  const decoded: string[] = [];
  try {
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
      bytes += chunk.value.byteLength;
      if (bytes > BODY_CAPTURE_BYTES) return { text: "", status: "too_large" };
      decoded.push(utf8.decode(chunk.value, { stream: true }));
    }
    decoded.push(utf8.decode());
    return { text: decoded.join(""), status: "captured" };
  } catch {
    return { text: "", status: "unreadable" };
  } finally {
    // A tee branch can wait for its sibling to finish cancellation. The handler/client owns that sibling.
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function querySecrets(url: URL): string[] {
  return [...url.searchParams].filter(([key, value]) => value && isSecretKey(key, ["code"])).map(([, value]) => value);
}

export async function saveRateLimitExchange(
  env: Env, reservation: Reservation, request: Request, url: URL, response: Response, completedAt: number,
): Promise<void> {
  const [requestBody, responseBody] = await Promise.all([captureBody(request.body), captureBody(response.body)]);
  const known = [
    ...envSecrets(env), ...querySecrets(url),
    ...collectSecrets(Object.fromEntries(request.headers)), ...collectSecrets(Object.fromEntries(response.headers)),
  ];
  const location = response.headers.get("Location");
  if (location) {
    const target = URL.parse(location, url.href);
    if (target) known.push(...querySecrets(target));
  }
  await env.DB.prepare(
    `UPDATE rate_limits SET
       logged_request_count = ?, request_received_at = ?, request_method = ?, request_path = ?, request_query = ?,
       request_headers = ?, request_ip = ?, request_user_agent = ?, request_content_type = ?, request_country = ?,
       request_body = ?, request_body_status = ?, response_created_at = ?, response_status = ?, response_status_text = ?,
       response_headers = ?, response_body = ?, response_body_status = ?, duration_ms = ?
     WHERE id = ? AND COALESCE(logged_request_count, 0) < ?`,
  ).bind(
    reservation.request_count, new Date(reservation.receivedAt).toISOString(), request.method, url.pathname, redactedQuery(url, known),
    redactHeaders(request.headers, known), reservation.ip, redactMessage(request.headers.get("User-Agent"), known),
    redactMessage(request.headers.get("Content-Type"), known), reservation.country,
    requestBody.text, requestBody.status, new Date(completedAt).toISOString(), response.status, redactMessage(response.statusText, known),
    redactHeaders(response.headers, known), responseBody.text, responseBody.status, Math.max(0, completedAt - reservation.receivedAt),
    reservation.id, reservation.request_count,
  ).run();
}
