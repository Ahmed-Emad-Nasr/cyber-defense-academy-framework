/**
 * Serves dist/ the way GitHub Pages does: under the repository name, with gzip, addresses without ".html", and 404.html for the rest.
 * Used by the browser check when no live address is given. By hand: node tests/live/pages-server.ts 8080
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

export const BASE = "/cyber-defense-academy-framework/";
const TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".webmanifest": "application/manifest+json",
  ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp", ".xml": "application/xml", ".txt": "text/plain; charset=utf-8", ".csv": "text/csv; charset=utf-8" };

export function pagesServer(dist: string, port = 0): Promise<{ url: string; close: () => void }> {
  const server = http.createServer((req, res) => {
    const u = decodeURIComponent(new URL(req.url!, "http://x").pathname);
    let f = u.startsWith(BASE) ? path.join(dist, u.slice(BASE.length) || "index.html") : "", status = 200;
    if (f && !fs.existsSync(f) && fs.existsSync(f + ".html")) f += ".html";
    if (f && fs.existsSync(f) && fs.statSync(f).isDirectory()) f = path.join(f, "index.html");
    if (!f || !f.startsWith(dist) || !fs.existsSync(f)) { f = path.join(dist, "404.html"); status = 404; }
    let body: Buffer = fs.readFileSync(f); const type = TYPES[path.extname(f)] ?? "application/octet-stream";
    const headers: Record<string, string | number> = { "content-type": type, "cache-control": "max-age=600" };
    if (/text|javascript|json|xml|svg/.test(type) && /\bgzip\b/.test(String(req.headers["accept-encoding"] ?? ""))) { body = zlib.gzipSync(body, { level: 1 }); headers["content-encoding"] = "gzip"; }
    res.writeHead(status, { ...headers, "content-length": body.length }).end(req.method === "HEAD" ? undefined : body);
  });
  return new Promise(ok => server.listen(port, "127.0.0.1", () => ok({ url: `http://127.0.0.1:${(server.address() as { port: number }).port}${BASE}`, close: () => { server.closeAllConnections(); server.close(); } })));
}

if (process.argv[1] && import.meta.filename === path.resolve(process.argv[1])) console.log((await pagesServer(path.resolve(import.meta.dirname, "../../dist"), Number(process.argv[2] ?? 8080))).url);
