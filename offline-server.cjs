"use strict";

const fs = require("fs");
const http = require("http");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");

// Serves the built site (dist/). Build it first with `npm run build`, or use the offline package from GitHub Actions.
const DIST = path.join(__dirname, "dist");
if (!fs.existsSync(path.join(DIST, "index.html"))) {
  console.error("dist/index.html not found. Run `npm install` then `npm run build` first (or download the offline package).");
  process.exit(1);
}
const ROOT = fs.realpathSync(DIST);
const portArgument = process.argv.find(function (arg) {
  return arg.indexOf("--port=") === 0;
});
const PORT = portArgument ? Number(portArgument.slice(7)) : 8765;
const TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".ico": "image/x-icon",
  ".jsonl": "text/plain; charset=utf-8",
  ".log": "text/plain; charset=utf-8",
  ".pcap": "application/vnd.tcpdump.pcap",
  ".pcapng": "application/x-pcapng",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
  ".webp": "image/webp",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".woff2": "font/woff2"
};

function isInsideRoot(file) {
  const relative = path.relative(ROOT, file);
  return relative !== ".." && relative.indexOf(".." + path.sep) !== 0 &&
    !path.isAbsolute(relative);
}

if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error("Port must be an integer between 1 and 65535.");
}

// node offline-server.cjs --check : compares every file with the list made at build time (a copy on a USB stick can be cut short)
if (process.argv.includes("--check")) {
  const list = JSON.parse(fs.readFileSync(path.join(ROOT, "assets", "offline-files.json"), "utf8")).files;
  const bad = list.filter(function (f) {
    try { return crypto.createHash("sha256").update(fs.readFileSync(path.join(ROOT, decodeURI(f[0])))).digest("hex").slice(0, 10) !== f[2]; } catch (e) { return true; }
  });
  console.log(bad.length ? bad.length + " of " + list.length + " files are missing or damaged. Copy or extract the package again.\n" + bad.slice(0, 20).map(function (f) { return "  " + f[0]; }).join("\n") : "All " + list.length + " files are complete.");
  process.exit(bad.length ? 1 : 0);
}

const server = http.createServer(function (request, response) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, { "Allow": "GET, HEAD" });
    response.end("Method not allowed");
    return;
  }

  let target;
  try {
    const pathname = decodeURIComponent(new URL(request.url, "http://127.0.0.1").pathname);
    target = path.resolve(ROOT, "." + pathname);
  } catch (error) {
    response.writeHead(400);
    response.end("Invalid request path");
    return;
  }
  if (!isInsideRoot(target)) {
    response.writeHead(403);
    response.end("Forbidden");
    return;
  }
  if (target === ROOT) target = path.join(ROOT, "index.html");

  fs.realpath(target, function (realPathError, realTarget) {
    if (realPathError || !isInsideRoot(realTarget)) {
      response.writeHead(realPathError ? 404 : 403);
      response.end(realPathError ? "Not found" : "Forbidden");
      return;
    }
    fs.stat(realTarget, function (statError, stat) {
      if (statError || !stat.isFile()) {
        response.writeHead(404);
        response.end("Not found");
        return;
      }
      const type = TYPES[path.extname(realTarget).toLowerCase()] || "application/octet-stream";
      const zip = /text|javascript|json|svg/.test(type) && stat.size > 1400 && /\bgzip\b/.test(String(request.headers["accept-encoding"]));
      const headers = { "Content-Type": type, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache", "Vary": "Accept-Encoding" };
      if (zip) headers["Content-Encoding"] = "gzip"; else headers["Content-Length"] = stat.size;
      response.writeHead(200, headers);
      if (request.method === "HEAD") {
        response.end();
        return;
      }
      const stream = fs.createReadStream(realTarget);
      stream.on("error", function () {
        response.destroy();
      });
      if (zip) stream.pipe(zlib.createGzip({ level: 5 })).pipe(response); else stream.pipe(response);
    });
  });
});

server.on("error", function (error) {
  console.error(error.code === "EADDRINUSE" ? "Port " + PORT + " is busy. The academy may already be running: open http://127.0.0.1:" + PORT + "/ or start again with another port, for example --port=9000." : error.message);
  process.exit(1);
});
server.listen(PORT, "127.0.0.1", function () {
  console.log("Offline training site server listening on http://127.0.0.1:" + PORT + "/");
});
