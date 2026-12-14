"use strict";

const fs = require("fs");
const http = require("http");
const path = require("path");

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
  ".ico": "image/x-icon",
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
      response.writeHead(200, {
        "Content-Length": stat.size,
        "Content-Type": TYPES[path.extname(realTarget).toLowerCase()] || "application/octet-stream",
        "X-Content-Type-Options": "nosniff"
      });
      if (request.method === "HEAD") {
        response.end();
        return;
      }
      const stream = fs.createReadStream(realTarget);
      stream.on("error", function () {
        response.destroy();
      });
      stream.pipe(response);
    });
  });
});

server.listen(PORT, "127.0.0.1", function () {
  console.log("Offline training site server listening on http://127.0.0.1:" + PORT + "/");
});
