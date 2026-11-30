import { escapeHtml, LAUNCH_HEADERS } from "./util";

/** Plain white page used by every iframe / link extension. */
function helloPage(message: string, diagnostics?: object): string {
  const debug = diagnostics ? `<pre dir="ltr" aria-label="Launch diagnostics">${escapeHtml(JSON.stringify(diagnostics, null, 2))}</pre>` : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hello Didar</title>
<style>
  html, body { margin: 0; height: 100%; background: #ffffff; color: #111111; color-scheme: light; }
  body { display: flex; flex-direction: column; align-items: center; justify-content: center; font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif; }
  h1 { font-size: 28px; font-weight: 600; margin: 0; padding: 16px; text-align: center; }
  pre { max-width: 90%; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
</head>
<body><h1 dir="auto">${escapeHtml(message)}</h1>${debug}</body>
</html>`;
}

export function launchPage(frameAncestor: string, message: string, status: number, diagnostics?: object): Response {
  return new Response(helloPage(message, diagnostics), {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors ${frameAncestor}`,
      ...LAUNCH_HEADERS,
    },
  });
}
