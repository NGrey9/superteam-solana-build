#!/usr/bin/env node
// Hardened zero-dependency static server for SolScope (case-insensitive blocklist,
// protocol-relative // guard, traversal & null-byte rejection, stream error safety).

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".md": "text/markdown; charset=utf-8",
};

const BLOCKED_PREFIXES = ["/tests/", "/scripts/", "/.git/", "/node_modules/"];
const BLOCKED_EXACT = new Set(["/package.json", "/package-lock.json", "/.gitignore"]);

export function createStaticServer(rootDir = ROOT) {
  const absRoot = path.resolve(rootDir);
  return http.createServer((req, res) => {
    const method = req.method || "GET";
    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const rawUrl = req.url || "/";
    if (rawUrl.startsWith("//") || /(?:\.\.|%2e%2e|%2f\.\.|\.\.%2f|%5c)/i.test(rawUrl)) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    let reqPath;
    try {
      reqPath = decodeURIComponent(new URL(rawUrl, "http://127.0.0.1").pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    if (reqPath.includes("\0") || reqPath.includes("\\") || reqPath.includes("..")) {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const normPath = path.posix.normalize(reqPath);
    const lower = normPath.toLowerCase();
    const hasDotSegment = lower.split("/").some((seg) => seg.startsWith(".") && seg.length > 1);
    if (
      normPath.startsWith("..") ||
      hasDotSegment ||
      BLOCKED_EXACT.has(lower) ||
      BLOCKED_PREFIXES.some((p) => lower.startsWith(p))
    ) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    let rel = normPath === "/" ? "index.html" : normPath.replace(/^\/+/, "");
    let full = path.resolve(absRoot, rel);
    if (!full.startsWith(absRoot + path.sep) && full !== absRoot) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }
    if (fs.existsSync(full) && fs.statSync(full).isDirectory()) {
      full = path.join(full, "index.html");
    }
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const ext = path.extname(full).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME[ext] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-cache",
    });
    if (method === "HEAD") {
      res.end();
      return;
    }
    const stream = fs.createReadStream(full);
    stream.on("error", () => {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
    stream.pipe(res);
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  let port = 8099;
  let host = "127.0.0.1";
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--port" && args[i + 1]) port = Number(args[i + 1]);
    if (args[i] === "--host" && args[i + 1]) host = args[i + 1];
  }
  createStaticServer(ROOT).listen(port, host, () => {
    console.log(`SolScope serving at http://${host}:${port}/`);
  });
}
