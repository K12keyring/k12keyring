// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const {
  SamlError,
  certificatesFromDescriptor,
  verifySamlResponse,
  randomId,
  authnRequestXml,
  logoutRequestXml,
  redirectUrl,
} = require("./saml");

const root = path.join(__dirname, "public");
const CLIENT_ID = "sample-school-app-saml";
const BODY_LIMIT = 256 * 1024;
const REQUEST_TTL_MS = 10 * 60 * 1000;

const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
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
  const port = readPort(env, "PORT", 3001);
  const keycloakPort = readPort(env, "KEYCLOAK_PORT", 8080);
  const samlAppPort = readPort(env, "SAML_APP_PORT", 3001);
  const internalUrl = String(env.KEYCLOAK_INTERNAL_URL || "http://keycloak:8080").replace(/\/$/, "");
  if (!/^http:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(internalUrl)) {
    throw new Error("KEYCLOAK_INTERNAL_URL must be an http origin");
  }
  const issuer = "http://localhost:" + keycloakPort + "/realms/k12";
  const origins = [
    "http://localhost:" + samlAppPort,
    "http://127.0.0.1:" + samlAppPort,
  ];
  return {
    port,
    keycloakPort,
    samlAppPort,
    internalUrl,
    issuer,
    clientId: CLIENT_ID,
    ssoUrl: issuer + "/protocol/saml",
    descriptorUrl: internalUrl + "/realms/k12/protocol/saml/descriptor",
    origins: new Set(origins),
    destinations: new Set(origins.map((origin) => origin + "/saml/acs")),
    logoutDestinations: new Set(origins.map((origin) => origin + "/saml/logout")),
    csp: [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "base-uri 'none'",
      "form-action 'self' http://localhost:" + keycloakPort + " http://127.0.0.1:" + keycloakPort,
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

function parseCookies(header) {
  const out = {};
  String(header || "").split(";").forEach((part) => {
    const eq = part.indexOf("=");
    if (eq > 0) out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
  });
  return out;
}

function cookie(name, value, maxAge) {
  return name + "=" + encodeURIComponent(value) + "; HttpOnly; Path=/; SameSite=Lax; Max-Age=" + maxAge;
}

function requestOrigin(req, config) {
  const host = String(req.headers.host || "");
  const origin = "http://" + host;
  if (!config.origins.has(origin)) return null;
  return origin;
}

function htmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderHome({ profile, status, error }) {
  const template = fs.readFileSync(path.join(root, "index.html"), "utf8");
  const signedIn = Boolean(profile);
  return template
    .replace("{{SIGNED_OUT_HIDDEN}}", signedIn ? "hidden" : "")
    .replace("{{PROFILE_HIDDEN}}", signedIn ? "" : "hidden")
    .replace("{{NAME}}", htmlEscape(profile && profile.name ? profile.name : ""))
    .replace("{{EMAIL}}", htmlEscape(profile && profile.email ? profile.email : ""))
    .replace("{{ROLE}}", htmlEscape(profile && profile.role ? profile.role : ""))
    .replace("{{EXTERNAL_ID}}", htmlEscape(profile ? (profile.external_id || "Not provided") : ""))
    .replace("{{CLAIMS}}", htmlEscape(profile ? JSON.stringify(profile, null, 2) : ""))
    .replace("{{STATUS}}", htmlEscape(status || ""))
    .replace("{{STATUS_CLASS}}", error ? "status error" : "status");
}

function createDescriptorFetcher(config, fetchImpl) {
  const request = fetchImpl || fetch;
  let cache = null;
  return async function getCertificates(force) {
    if (!force && cache && Date.now() < cache.expires) return cache.value;
    let response;
    try {
      response = await request(config.descriptorUrl, { headers: { Accept: "application/xml" } });
    } catch {
      throw new SamlError("The realm SAML signing certificate could not be loaded.", "CERT");
    }
    if (!response.ok) throw new SamlError("The realm SAML signing certificate could not be loaded.", "CERT");
    const xml = await response.text();
    const value = certificatesFromDescriptor(xml);
    cache = { expires: Date.now() + 60 * 1000, value };
    return value;
  };
}

function createServer(options = {}) {
  const config = options.config || buildConfig(options.env || process.env);
  const getCertificates = options.getCertificates || createDescriptorFetcher(config, options.fetch);
  const sessions = options.sessions || new Map();
  const pending = options.pending || new Map();
  const seen = options.seen || new Map();
  const macKey = options.macKey || crypto.randomBytes(32);

  function signRelay(id) {
    const mac = crypto.createHmac("sha256", macKey).update(id).digest("base64url");
    return id + "." + mac;
  }

  function readRelay(value) {
    if (typeof value !== "string") return null;
    const dot = value.lastIndexOf(".");
    if (dot <= 0) return null;
    const id = value.slice(0, dot);
    const mac = value.slice(dot + 1);
    const expected = crypto.createHmac("sha256", macKey).update(id).digest("base64url");
    const left = Buffer.from(mac);
    const right = Buffer.from(expected);
    if (left.length !== right.length || !crypto.timingSafeEqual(left, right)) return null;
    return id;
  }

  function prune() {
    const now = Date.now();
    for (const [id, item] of pending) {
      if (item.expires <= now) pending.delete(id);
    }
    for (const [id, expires] of seen) {
      if (expires <= now) seen.delete(id);
    }
    for (const [id, session] of sessions) {
      if (session.expiresAt <= now) sessions.delete(id);
    }
  }

  function send(res, status, headers, body) {
    res.writeHead(status, headers);
    res.end(body);
  }

  function sendHtml(res, status, config, html, extra) {
    send(res, status, {
      "Content-Type": "text/html; charset=utf-8",
      ...securityHeaders(config),
      ...(extra || {}),
    }, html);
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((error) => {
      if (!res.headersSent) {
        sendHtml(res, 500, config, renderHome({ status: "Sign-in could not be verified.", error: true }));
      }
      if (!(error instanceof SamlError)) console.error("K12Keyring: SAML request failed:", error && error.name);
    });
  });

  async function handle(req, res) {
    prune();
    let url;
    try {
      url = new URL(req.url, "http://127.0.0.1");
    } catch {
      send(res, 400, { "Content-Type": "text/plain; charset=utf-8" }, "Bad request");
      return;
    }

    const origin = requestOrigin(req, config);
    if (url.pathname !== "/health" && !origin) {
      send(res, 400, { "Content-Type": "text/plain; charset=utf-8", ...securityHeaders(config) }, "Bad request");
      return;
    }

    if (url.pathname === "/health") {
      send(res, 200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }, req.method === "HEAD" ? "" : "ok");
      return;
    }

    if (url.pathname === "/favicon.ico") {
      send(res, 204, securityHeaders(config), "");
      return;
    }

    if (url.pathname === "/styles.css") {
      if (req.method !== "GET" && req.method !== "HEAD") {
        send(res, 405, { Allow: "GET, HEAD", ...securityHeaders(config) }, "");
        return;
      }
      const body = fs.readFileSync(path.join(root, "styles.css"));
      send(res, 200, { "Content-Type": types[".css"], ...securityHeaders(config) }, req.method === "HEAD" ? "" : body);
      return;
    }

    if (url.pathname === "/" && (req.method === "GET" || req.method === "HEAD")) {
      const cookies = parseCookies(req.headers.cookie);
      const session = cookies.k12saml && sessions.get(cookies.k12saml);
      const profile = session && session.expiresAt > Date.now() ? session.profile : null;
      const html = renderHome({
        profile,
        status: url.searchParams.get("signedOut") ? "Signed out." : "",
      });
      sendHtml(res, 200, config, req.method === "HEAD" ? "" : html);
      return;
    }

    if (url.pathname === "/login" && req.method === "GET") {
      const acs = origin + "/saml/acs";
      const id = randomId();
      pending.set(id, { acs, expires: Date.now() + REQUEST_TTL_MS });
      const xml = authnRequestXml({
        id,
        issueInstant: new Date().toISOString(),
        destination: config.ssoUrl,
        acs,
        issuer: config.clientId,
      });
      let location = redirectUrl(config.ssoUrl, xml, signRelay(id));
      const idp = url.searchParams.get("idp");
      if (idp === "google" || idp === "microsoft") {
        location += "&kc_idp_hint=" + encodeURIComponent(idp);
      }
      send(res, 302, { Location: location, ...securityHeaders(config) }, "");
      return;
    }

    if (url.pathname === "/saml/acs" && req.method === "POST") {
      const contentType = String(req.headers["content-type"] || "");
      if (!contentType.startsWith("application/x-www-form-urlencoded")) {
        sendHtml(res, 400, config, renderHome({ status: "Sign-in could not be verified.", error: true }));
        return;
      }
      let params;
      try {
        params = new URLSearchParams(await readBody(req));
      } catch {
        sendHtml(res, 400, config, renderHome({ status: "Sign-in could not be verified.", error: true }));
        return;
      }
      const requestId = readRelay(params.get("RelayState"));
      const pendingRequest = requestId && pending.get(requestId);
      if (!pendingRequest || pendingRequest.acs !== origin + "/saml/acs") {
        sendHtml(res, 401, config, renderHome({ status: "Sign-in could not be bound to the original request.", error: true }));
        return;
      }
      pending.delete(requestId);
      try {
        const verified = verifySamlResponse(params.get("SAMLResponse"), {
          certificates: await getCertificates(false),
          issuer: config.issuer,
          audience: config.clientId,
          destinations: config.destinations,
          inResponseTo: requestId,
        });
        if (seen.has(verified.assertionId)) {
          throw new SamlError("The SAML assertion was already used.", "REPLAY");
        }
        const missing = ["name", "email", "role", "external_id"].filter((field) => !verified.profile[field]);
        if (missing.length) {
          throw new SamlError("The profile is missing: " + missing.join(", ") + ".", "PROFILE");
        }
        seen.set(verified.assertionId, verified.expiresAt + 60 * 1000);
        const sessionId = crypto.randomBytes(24).toString("base64url");
        sessions.set(sessionId, {
          profile: verified.profile,
          nameId: verified.nameId,
          sessionIndex: verified.sessionIndex,
          expiresAt: verified.expiresAt,
        });
        send(res, 302, {
          Location: origin + "/",
          "Set-Cookie": cookie("k12saml", sessionId, Math.max(1, Math.floor((verified.expiresAt - Date.now()) / 1000))),
          ...securityHeaders(config),
        }, "");
      } catch (error) {
        const retry = error instanceof SamlError && error.code === "CERT";
        if (retry) {
          try {
            await getCertificates(true);
          } catch {
            // The original error is enough for the browser.
          }
        }
        const message = error instanceof SamlError ? error.message : "Sign-in could not be verified.";
        sendHtml(res, 401, config, renderHome({ status: message, error: true }));
      }
      return;
    }

    if (url.pathname === "/logout" && req.method === "POST") {
      const cookies = parseCookies(req.headers.cookie);
      const session = cookies.k12saml && sessions.get(cookies.k12saml);
      if (cookies.k12saml) sessions.delete(cookies.k12saml);
      const clear = cookie("k12saml", "", 0);
      if (!session) {
        send(res, 302, { Location: origin + "/?signedOut=1", "Set-Cookie": clear, ...securityHeaders(config) }, "");
        return;
      }
      const id = randomId();
      pending.set(id, { logout: true, expires: Date.now() + REQUEST_TTL_MS });
      const xml = logoutRequestXml({
        id,
        issueInstant: new Date().toISOString(),
        destination: config.ssoUrl,
        issuer: config.clientId,
        nameId: session.nameId,
        sessionIndex: session.sessionIndex,
      });
      send(res, 302, {
        Location: redirectUrl(config.ssoUrl, xml, signRelay(id)),
        "Set-Cookie": clear,
        ...securityHeaders(config),
      }, "");
      return;
    }

    if (url.pathname === "/saml/logout" && (req.method === "GET" || req.method === "POST")) {
      send(res, 302, {
        Location: origin + "/?signedOut=1",
        "Set-Cookie": cookie("k12saml", "", 0),
        ...securityHeaders(config),
      }, "");
      return;
    }

    send(res, 404, { "Content-Type": "text/plain; charset=utf-8", ...securityHeaders(config) }, req.method === "HEAD" ? "" : "Not found");
  }

  return server;
}

if (require.main === module) {
  const config = buildConfig(process.env);
  const server = createServer({ config });
  server.listen(config.port, "0.0.0.0", () => {
    console.log("SAML sample school app listening on " + config.port);
  });
}

module.exports = {
  CLIENT_ID,
  buildConfig,
  createServer,
  createDescriptorFetcher,
};
