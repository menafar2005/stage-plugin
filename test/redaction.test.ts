import { describe, expect, it } from "vitest";
import { collectSecrets, isSecretKey, redactedQuery, redactHeaders, redactMessage, redactUrl, REDACTED } from "../src/util";

const RT = "rt.with.dots.short"; // dotted + short: no regex would catch it
const AT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig";

describe("redaction", () => {
  it("treats every common spelling of credential keys as secret", () => {
    for (const k of ["refreshToken", "refresh_token", "REFRESH-TOKEN", "RefreshToken", "accessToken", "access_token", "ACCESS_TOKEN",
      "clientSecret", "client_secret", "CLIENT-SECRET", "apiKey", "api_key", "apikey", "launchCode", "Authorization", "set-cookie", "id_token", "token"]) {
      expect(isSecretKey(k), k).toBe(true);
    }
    for (const k of ["code", "traceId", "refreshTokenExpiresAt", "tokenType", "expiresInSeconds", "scope", "redirect_uri"]) expect(isSecretKey(k), k).toBe(false);
  });

  it("collects nested credential values for use when scrubbing log metadata", () => {
    const body = {
      succeeded: false,
      data: { accessToken: AT, REFRESH_TOKEN: RT, refreshTokenExpiresAt: "2026-11-23T00:00:00Z", list: [{ refresh_token: RT }, { Client_Secret: "s3cr3t-value" }] },
      error: { code: "REFRESH_TOKEN_INVALID", message: "bad" },
      meta: { traceId: "trace-123" },
    };
    expect(collectSecrets(body)).toEqual([AT, RT, RT, "s3cr3t-value"]);
  });

  it("scrubs known secret values from error messages, even dotted and short", () => {
    expect(redactMessage(`plain text ${RT} end`, [RT])).not.toContain(RT);
    expect(redactMessage(`failed for ${encodeURIComponent("a/b+c=" + RT)}`, ["a/b+c=" + RT])).not.toContain(RT);
  });

  it("redacts secrets in URL query strings and text pairs", () => {
    const url = "https://app.didar.me/api/x?apikey=KEY123456&Refresh_Token=" + encodeURIComponent(RT) + "&page=2&code=c0de&launchCode=lc";
    const out = redactUrl(url, [RT]);
    for (const s of ["KEY123456", RT, encodeURIComponent(RT), "c0de", "=lc"]) expect(out).not.toContain(s);
    expect(out).toContain("page=2");
    expect(redactedQuery(new URL("https://x/?access_token=abcdef&ok=1"))).toBe(`access_token=${REDACTED}&ok=1`);
    expect(redactMessage('refresh_token=abc.def&x=1 "accessToken":"zzz"')).not.toMatch(/abc\.def|zzz/);
  });

  it("redacts secret headers", () => {
    const h = new Headers({ Authorization: "Bearer " + AT, "X-Api-Key": "k", Cookie: "didar_run=abc", "Content-Type": "application/json" });
    const out = JSON.parse(redactHeaders(h));
    expect(out.authorization).toBe(REDACTED);
    expect(out["x-api-key"]).toBe(REDACTED);
    expect(out.cookie).toBe(REDACTED);
    expect(out["content-type"]).toBe("application/json");
  });
});
