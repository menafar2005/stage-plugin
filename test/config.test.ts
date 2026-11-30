import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CONFIG } from "../src/config";
import worker from "../src/index";
import { withConfig } from "../src/util";
import { launchRequest, makeCtx, makeEnv, migratedDb, req } from "./helpers";

describe("Worker configuration", () => {
  it("reads credentials from bindings and fails closed if a required launch binding is absent", async () => {
    const db = migratedDb();
    const { DB, ...bindings } = makeEnv(db);
    const launch = await launchRequest("link");
    expect(withConfig({ DB }).DIDAR_CLIENT_SECRET).toBe("");
    expect((await worker.fetch(launch.request(), { DB }, makeCtx().ctx)).status).toBe(503);
    expect((await worker.fetch(launch.request(), { DB, ...bindings }, makeCtx().ctx)).status).toBe(303);
  });

  it("keeps dashboard variables and excludes request URL logs and traces", () => {
    const cfg = readFileSync(join(__dirname, "..", "wrangler.jsonc"), "utf8").replace(/^\s*\/\/.*$/gm, "");
    expect(cfg).toMatch(/"keep_vars"\s*:\s*true/);
    expect(cfg).toMatch(/"invocation_logs"\s*:\s*false/);
    expect(cfg).toMatch(/"redact_query_string"\s*:\s*true/);
    expect(cfg).toMatch(/"traces"\s*:\s*\{\s*"enabled"\s*:\s*false/);
    expect(cfg).not.toMatch(/"vars"\s*:/);
  });

  it("commits a local bindings example without credential values", () => {
    const root = join(__dirname, "..");
    expect(readFileSync(join(root, ".gitignore"), "utf8")).toMatch(/^\.dev\.vars\*$/m);
    const example = readFileSync(join(root, ".dev.vars.example"), "utf8");
    for (const line of example.matchAll(/^(DIDAR_\w+|JWT_SECRET_\w+|ENCRYPTION_KEY)="([^"]*)"/gm)) {
      expect(line[2], line[1]).toBe("");
    }
  });

  it("uses the committed Didar origin for CORS", async () => {
    const db = migratedDb();
    const env = { ...makeEnv(db), DIDAR_ORIGIN: "https://other.test" };
    const result = await worker.fetch(req("/didar/json-panel", { method: "OPTIONS" }), env, makeCtx().ctx);
    expect(result.status).toBe(204);
    expect(result.headers.get("Access-Control-Allow-Origin")).toBe(CONFIG.DIDAR_ORIGIN);
    expect(result.headers.get("Access-Control-Allow-Methods")).toBe("POST, OPTIONS");
    expect(result.headers.get("Access-Control-Allow-Headers")).toBe("Content-Type");
    expect(result.headers.get("Vary")).toBe("Origin");
  });
});
