// App configuration, kept in the project (not in the Worker's Cloudflare variables).
// These values were the Worker's "vars" until 2026-11-17. They are bundled into the code, so changing one needs a
// deploy. Values set in Cloudflare under the same names are IGNORED: this file always wins (see withConfig in util.ts).
// Only non-secret values belong here. The repo is on GitHub: never put a client secret, API key or encryption key here.
// Didar STAGING (the stage-plugin app is registered in the staging Developer Hub, stapp.didar.me).
// Production would be app.didar.me / marketplace.didar.me; client credentials of one environment don't work on the other.
export const CONFIG = {
  /** Didar app origin: allowed to frame the iframe pages (CSP frame-ancestors) and to call the JSON endpoints (CORS). */
  DIDAR_ORIGIN: "https://stapp.didar.me",
  /** Didar OpenAPI base URL (POST <path>?apikey=...). */
  DIDAR_APP_URL: "https://stapp.didar.me",
  /** Marketplace base URL for the install token endpoint. */
  MARKETPLACE_URL: "https://stmarketplace.didar.me",
  /** Requests per minute per IP and route (rate_limits table). */
  RATE_LIMIT_PER_MINUTE: "120",
  /** Exactly the Callback URL registered in Developer Hub; sent as redirect_uri to /install/auth/token. */
  DIDAR_REDIRECT_URI: "https://stage-plugin.ehsan2005-ir.workers.dev/didar/callback",
} as const;

export type AppConfig = { readonly [K in keyof typeof CONFIG]: string };

/** Server bindings configured in Wrangler. Optional ID bindings restrict the signed Marketplace context. */
export interface Secrets {
  /** Developer Hub -> OAuth & access scopes. */
  DIDAR_CLIENT_ID: string;
  DIDAR_CLIENT_SECRET: string;
  /** 32 random bytes, base64. Encrypts installation API keys and D1 launch signing secrets (AES-GCM). */
  ENCRYPTION_KEY: string;
  /** Developer Hub -> Share install link (used by /didar/install to add a one-time state). */
  DIDAR_INSTALLATION_URL: string;
  DIDAR_APP_ID?: string;
  DIDAR_RUNTIME_ID_LINK?: string;
  DIDAR_RUNTIME_ID_CUSTOM_MODAL?: string;
  DIDAR_RUNTIME_ID_CUSTOM_PANEL?: string;
  DIDAR_RUNTIME_ID_JSON_MODAL?: string;
  DIDAR_RUNTIME_ID_JSON_PANEL?: string;
  JWT_SECRET_LINK?: string;
  JWT_SECRET_CUSTOM_MODAL?: string;
  JWT_SECRET_CUSTOM_PANEL?: string;
  JWT_SECRET_JSON_MODAL?: string;
  JWT_SECRET_JSON_PANEL?: string;
  JWT_SECRET_SETTINGS?: string;
}

export const LAUNCH_SECRET_KEYS = [
  "JWT_SECRET_LINK", "JWT_SECRET_CUSTOM_MODAL", "JWT_SECRET_CUSTOM_PANEL",
  "JWT_SECRET_JSON_MODAL", "JWT_SECRET_JSON_PANEL", "JWT_SECRET_SETTINGS",
] as const satisfies readonly (keyof Secrets)[];
