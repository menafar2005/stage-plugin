import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { encryptSecret, launchSecretContext } from "../src/crypto.ts";

const kinds = ["link", "custom_modal", "custom_panel", "json_modal", "json_panel", "settings"];
const [kind, target, ...extra] = process.argv.slice(2);
if (!kinds.includes(kind) || !["--local", "--remote"].includes(target) || extra.length) {
  console.error(`Usage: node scripts/set-jwt-secret.mjs <${kinds.join("|")}> <--local|--remote>`);
  process.exit(1);
}

let input;
try {
  input = JSON.parse(readFileSync(0, "utf8").replace(/^\uFEFF/, ""));
} catch {
  console.error("Expected JSON on stdin with secret and encryptionKey fields.");
  process.exit(1);
}
const { secret, encryptionKey } = input ?? {};
if (typeof secret !== "string" || !secret.trim() || Buffer.byteLength(secret, "utf8") < 32 || typeof encryptionKey !== "string") {
  console.error("Provide a nonblank JWT secret of at least 32 UTF-8 bytes and the Worker's ENCRYPTION_KEY.");
  process.exit(1);
}

let encrypted;
try {
  encrypted = await encryptSecret(encryptionKey, secret, launchSecretContext(kind));
} catch {
  console.error("ENCRYPTION_KEY must be 32 bytes encoded as base64.");
  process.exit(1);
}

// kind comes from the fixed allowlist and encrypted is base64. Wrangler only receives ciphertext.
const sql = `INSERT INTO app_launch_secrets (extension_kind, secret_encrypted) VALUES ('${kind}', '${encrypted}')
  ON CONFLICT(extension_kind) DO UPDATE SET secret_encrypted = excluded.secret_encrypted, updated_at = CURRENT_TIMESTAMP`;
const wrangler = fileURLToPath(new URL("../node_modules/wrangler/bin/wrangler.js", import.meta.url));
const result = spawnSync(process.execPath, [wrangler, "d1", "execute", "stage-plugin-db", target, "--command", sql], {
  stdio: ["ignore", "pipe", "pipe"],
});
if (result.status !== 0) {
  console.error("Wrangler could not save the key. Check database access and that migration 0009 has been applied.");
  process.exit(1);
}
console.log(`Saved the encrypted signing secret for ${kind} in ${target.slice(2)} D1.`);
