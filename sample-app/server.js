// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const { TokenError, verifyIdToken, publicClaims } = require("./token");

const root = path.join(__dirname, "public");
const CLIENT_ID = "sample-school-app";
const BODY_LIMIT = 64 * 1024;

const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

const routes = {
  "/": "index.html",
  "/callback": "index.html",
  "/index.html": "index.html",
  "/app.js": "app.js",
  "/styles.css": "styles.css",
};

function readPort(env, name, fallback) {
  const raw = env[name];
  const value = raw == null || raw === "" ? String(fallback) : String(raw).trim();
  if (!/^[0-9]+$/.test(value)) {
    throw new Error(name + " must be a TCP port from 1 to 65535");
  }
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(name + " must be a TCP port from 1 to 65535");
  }
  return port;
}

function buildConfig(env = process.env) {
  const port = readPort(env, "PORT", 3000);
  const keycloakPort = readPort(env, "KEYCLOAK_PORT", 8080);
  const sampleAppPort = readPort(env, "SAMPLE_APP_PORT", 3000);
  const internalUrl = String(env.KEYCLOAK_INTERNAL_URL || "http://keycloak:8080").replace(/\/$/, "");
  if (!/^http:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(internalUrl)) {
    throw new Error("KEYCLOAK_INTERNAL_URL must be an http origin");
  }
  const issuer = "http://localhost:" + keycloakPort + "/realms/k12";
  return {
    port,
    keycloakPort,
    sampleAppPort,
    internalUrl,
    issuer,
    clientId: CLIENT_ID,
    jwksUrl: internalUrl + "/realms/k12/protocol/openid-connect/certs",
    allowedOrigins: new Set([
      "http://localhost:" + sampleAppPort,
      "http://127.0.0.1:" + sampleAppPort,
    ]),
    csp: [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "connect-src 'self' http://localhost:" + keycloakPort + " http://127.0.0.1:" + keycloakPort,
      "base-uri 'none'",
      "form-action 'self'",
    ].join("; "),
  };
}

function securityHeaders(config) {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": config.csp,
  };
}

function sendJson(res, status, body, config) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    ...securityHeaders(config),
  });
  res.end(payload);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > BODY_LIMIT) {
        reject(new Error("too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function createJwksFetcher(config, fetchImpl) {
  const request = fetchImpl || fetch;
  let cache = null;
  return async function getJwks(force) {
    if (!force && cache && Date.now() < cache.expires) return cache.value;
    let response;
    try {
      response = await request(config.jwksUrl, { headers: { Accept: "application/json" } });
    } catch {
      throw new TokenError("The realm signing keys could not be loaded.", "JWKS");
    }
    if (!response.ok) throw new TokenError("The realm signing keys could not be loaded.", "JWKS");
    let value;
    try {
      value = await response.json();
    } catch {
      throw new TokenError("The realm signing keys could not be loaded.", "JWKS");
    }
    cache = { expires: Date.now() + 60 * 1000, value };
    return value;
  };
}

async function verifyPresentedToken(idToken, nonce, config, getJwks) {
  const options = {
    issuer: config.issuer,
    audience: config.clientId,
    nonce,
  };
  try {
    return verifyIdToken(idToken, await getJwks(false), options);
  } catch (error) {
    if (!(error instanceof TokenError) || error.code !== "UNKNOWN_KID") throw error;
    return verifyIdToken(idToken, await getJwks(true), options);
  }
}

async function handleSession(req, res, config, getJwks) {
  if (!config.allowedOrigins.has(req.headers.origin)) {
    sendJson(res, 403, { error: "Sign-in could not be verified." }, config);
    return;
  }
  const contentType = String(req.headers["content-type"] || "");
  if (!contentType.startsWith("application/json")) {
    sendJson(res, 400, { error: "Sign-in could not be verified." }, config);
    return;
  }
  let body;
  try {
    body = JSON.parse(await readBody(req));
  } catch {
    sendJson(res, 400, { error: "Sign-in could not be verified." }, config);
    return;
  }
  if (!body || typeof body.idToken !== "string" || typeof body.nonce !== "string") {
    sendJson(res, 400, { error: "Sign-in could not be verified." }, config);
    return;
  }
  try {
    const claims = await verifyPresentedToken(body.idToken, body.nonce, config, getJwks);
    sendJson(res, 200, {
      expiresAt: claims.exp * 1000,
      claims: publicClaims(claims),
    }, config);
  } catch (error) {
    const message = error instanceof TokenError ? error.message : "Sign-in could not be verified.";
    if (!(error instanceof TokenError)) console.error("K12Keyring: sign-in check failed:", error && error.name);
    sendJson(res, 401, { error: message }, config);
  }
}

function createServer(options = {}) {
  const config = options.config || buildConfig(options.env || process.env);
  const getJwks = options.getJwks || createJwksFetcher(config, options.fetch);

  const server = http.createServer((req, res) => {
    let url;
    try {
      url = new URL(req.url, "http://127.0.0.1");
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad request");
      return;
    }

    if (url.pathname === "/session") {
      if (req.method !== "POST") {
        res.writeHead(405, { Allow: "POST", ...securityHeaders(config) });
        res.end();
        return;
      }
      handleSession(req, res, config, getJwks).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { error: "Sign-in could not be verified." }, config);
      });
      return;
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { Allow: "GET, HEAD", ...securityHeaders(config) });
      res.end();
      return;
    }
    if (url.pathname === "/favicon.ico") {
      res.writeHead(204, securityHeaders(config));
      res.end();
      return;
    }
    if (url.pathname === "/health") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      res.end(req.method === "HEAD" ? "" : "ok");
      return;
    }
    if (url.pathname === "/config.json") {
      if (req.method === "HEAD") {
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          ...securityHeaders(config),
        });
        res.end();
        return;
      }
      sendJson(res, 200, { issuer: config.issuer, clientId: config.clientId }, config);
      return;
    }

    const fileName = routes[url.pathname];
    if (!fileName) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8", ...securityHeaders(config) });
      res.end(req.method === "HEAD" ? "" : "Not found");
      return;
    }
    fs.readFile(path.join(root, fileName), (err, body) => {
      if (err) {
        res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(req.method === "HEAD" ? undefined : "Failed to read file");
        return;
      }
      res.writeHead(200, {
        "Content-Type": types[path.extname(fileName)],
        ...securityHeaders(config),
      });
      if (req.method === "HEAD") {
        res.end();
        return;
      }
      res.end(body);
    });
  });

  return server;
}

if (require.main === module) {
  const config = buildConfig(process.env);
  const server = createServer({ config });
  server.listen(config.port, "0.0.0.0", () => {
    console.log("Sample school app listening on " + config.port);
  });
}

module.exports = {
  CLIENT_ID,
  buildConfig,
  createServer,
  createJwksFetcher,
};
