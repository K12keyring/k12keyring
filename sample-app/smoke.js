// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

// Live check for a running demo. Defaults match docker compose:
//   node sample-app/smoke.js
// Override KEYCLOAK_PORT and SAMPLE_APP_PORT when those .env values change.

"use strict";

const crypto = require("crypto");
const http = require("http");

const keycloakPort = process.env.KEYCLOAK_PORT || "8080";
const samplePort = process.env.SAMPLE_APP_PORT || "3000";
const clientId = "sample-school-app";
const redirectLocalhost = "http://localhost:" + samplePort + "/";
const redirectLoopback = "http://127.0.0.1:" + samplePort + "/";
const issuer = "http://localhost:" + keycloakPort + "/realms/k12";

const checks = [];

function check(name, ok, detail) {
  checks.push({ name, ok, detail: detail || "" });
  if (!ok) {
    const error = new Error(name + (detail ? ": " + detail : ""));
    error.checks = checks;
    throw error;
  }
}

function request(urlString, options = {}) {
  const url = new URL(urlString);
  const headers = { ...(options.headers || {}) };
  headers.Host = url.host;
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: "127.0.0.1",
      port: url.port || 80,
      path: url.pathname + url.search,
      method: options.method || "GET",
      headers,
    }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
          url: urlString,
        });
      });
    });
    req.on("error", reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

function cookieHeader(jar) {
  return [...jar].map(([name, value]) => name + "=" + value).join("; ");
}

function storeCookies(jar, headers) {
  const raw = headers["set-cookie"] || [];
  const list = Array.isArray(raw) ? raw : [raw];
  for (const cookie of list) {
    const pair = String(cookie).split(";")[0];
    const eq = pair.indexOf("=");
    if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
  }
}

async function send(jar, urlString, options = {}) {
  const headers = { ...(options.headers || {}) };
  const cookies = cookieHeader(jar);
  if (cookies) headers.Cookie = cookies;
  const response = await request(urlString, { ...options, headers });
  storeCookies(jar, response.headers);
  return response;
}

async function follow(jar, urlString, options = {}) {
  let current = urlString;
  let method = options.method || "GET";
  let body = options.body;
  let extraHeaders = options.headers || {};
  for (let hop = 0; hop < 12; hop += 1) {
    const response = await send(jar, current, {
      method,
      body,
      headers: extraHeaders,
    });
    if (![301, 302, 303, 307, 308].includes(response.status) || !response.headers.location) {
      return { response, url: current };
    }
    current = new URL(response.headers.location, current).toString();
    if (method !== "GET" && method !== "HEAD") {
      method = "GET";
      body = undefined;
      extraHeaders = {};
    }
  }
  throw new Error("too many redirects from " + urlString);
}

function decodeHtml(value) {
  return value
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, "\"")
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">");
}

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

function authUrl(redirectUri, extra) {
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
  const state = b64url(crypto.randomBytes(16));
  const nonce = b64url(crypto.randomBytes(16));
  const url = new URL(issuer + "/protocol/openid-connect/auth");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid profile email");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (extra) {
    for (const [key, value] of Object.entries(extra)) url.searchParams.set(key, value);
  }
  return { url: url.toString(), verifier, state, nonce };
}

async function main() {
  const config = await request("http://127.0.0.1:" + samplePort + "/config.json");
  check("sample app config", config.status === 200, "status " + config.status);
  const configBody = JSON.parse(config.body);
  check("issuer follows KEYCLOAK_PORT", configBody.issuer === issuer, configBody.issuer);
  const csp = config.headers["content-security-policy"] || "";
  check(
    "connect-src follows KEYCLOAK_PORT",
    csp.includes("http://localhost:" + keycloakPort) && csp.includes("http://127.0.0.1:" + keycloakPort),
    csp,
  );

  const wildcard = authUrl("http://localhost:" + samplePort + "/not-a-real-page");
  const rejected = await request(wildcard.url);
  check(
    "wildcard redirect URI is rejected",
    rejected.status === 400 && /redirect_uri/i.test(rejected.body),
    "status " + rejected.status,
  );

  for (const redirectUri of [redirectLocalhost, redirectLoopback]) {
    const exact = authUrl(redirectUri);
    const login = await request(exact.url);
    check(
      "exact redirect URI is accepted: " + redirectUri,
      login.status === 200 && login.body.includes("kc-form-login") && !/Invalid parameter: redirect_uri/.test(login.body),
      "status " + login.status,
    );
  }

  const flow = authUrl(redirectLocalhost);
  const jar = new Map();
  const first = await follow(jar, flow.url);
  const formTag = first.response.body.match(/<form\b[^>]*id="kc-form-login"[^>]*>/i)
    || first.response.body.match(/<form\b[^>]*>/i);
  check("demo student login form", Boolean(formTag), "status " + first.response.status);
  const actionMatch = formTag[0].match(/action="([^"]+)"/i);
  check("login form action", Boolean(actionMatch));
  const action = new URL(decodeHtml(actionMatch[1]), first.url).toString();
  const posted = await follow(jar, action, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username: "demo.student",
      password: "demo-student",
      credentialId: "",
    }).toString(),
  });
  const landed = new URL(posted.url);
  check(
    "authorization code returned",
    landed.origin + landed.pathname === "http://localhost:" + samplePort + "/" && landed.searchParams.get("code") && landed.searchParams.get("state") === flow.state,
    landed.origin + landed.pathname + " error=" + (landed.searchParams.get("error") || ""),
  );
  check(
    "demo.student OIDC login has no MFA prompt",
    !/Mobile Authenticator|CONFIGURE_TOTP|name="otp"|Passkey Registration|webauthn/i.test(posted.response.body + posted.url),
    posted.url,
  );

  const staffFlow = authUrl(redirectLocalhost);
  const staffJar = new Map();
  const staffFirst = await follow(staffJar, staffFlow.url);
  const staffForm = staffFirst.response.body.match(/<form\b[^>]*id="kc-form-login"[^>]*>/i)
    || staffFirst.response.body.match(/<form\b[^>]*>/i);
  check("demo staff login form", Boolean(staffForm), "status " + staffFirst.response.status);
  const staffActionMatch = staffForm[0].match(/action="([^"]+)"/i);
  check("staff login form action", Boolean(staffActionMatch));
  const staffAction = new URL(decodeHtml(staffActionMatch[1]), staffFirst.url).toString();
  const staffPosted = await follow(staffJar, staffAction, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username: "demo.staff",
      password: "demo-staff",
      credentialId: "",
    }).toString(),
  });
  const staffLanded = new URL(staffPosted.url);
  check(
    "demo.staff OIDC login does not receive an app session",
    !(staffLanded.origin + staffLanded.pathname === "http://localhost:" + samplePort + "/" && staffLanded.searchParams.get("code")),
    staffLanded.origin + staffLanded.pathname + staffLanded.search,
  );
  check(
    "demo.staff OIDC login stops at MFA setup or challenge",
    /CONFIGURE_TOTP|Mobile Authenticator|name="otp"|Passkey Registration|webauthn|kc-totp/i.test(staffPosted.response.body + staffPosted.url),
    staffPosted.url + " " + staffPosted.response.body.slice(0, 180).replace(/\s+/g, " "),
  );

  const tokenResponse = await request(issuer + "/protocol/openid-connect/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code: landed.searchParams.get("code"),
      redirect_uri: redirectLocalhost,
      code_verifier: flow.verifier,
    }).toString(),
  });
  check("token endpoint accepts the code", tokenResponse.status === 200, "status " + tokenResponse.status);
  const tokens = JSON.parse(tokenResponse.body);
  check("ID token present", typeof tokens.id_token === "string" && tokens.id_token.split(".").length === 3);

  const session = await request("http://127.0.0.1:" + samplePort + "/session", {
    method: "POST",
    headers: {
      Origin: "http://localhost:" + samplePort,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ idToken: tokens.id_token, nonce: flow.nonce }),
  });
  check("sample app accepts the ID token", session.status === 200, session.body.slice(0, 240));
  const profile = JSON.parse(session.body);
  check("profile name", profile.claims && profile.claims.name === "Demo Student", JSON.stringify(profile.claims));
  check("profile email", profile.claims.email === "demo.student@example.com");
  check("profile role", profile.claims.role === "student");
  check("profile external_id", profile.claims.external_id === "local:demo-student", JSON.stringify(profile.claims));
  check("profile expiry is in the future", typeof profile.expiresAt === "number" && profile.expiresAt > Date.now());

  const payload = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url").toString("utf8"));
  check("token issuer is the public hostname", payload.iss === issuer, payload.iss);
  check("stored expiry matches the token exp", profile.expiresAt === payload.exp * 1000);

  const badNonce = await request("http://127.0.0.1:" + samplePort + "/session", {
    method: "POST",
    headers: {
      Origin: "http://localhost:" + samplePort,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ idToken: tokens.id_token, nonce: "not-the-nonce" }),
  });
  check("wrong nonce is rejected", badNonce.status === 401, "status " + badNonce.status);

  const parts = tokens.id_token.split(".");
  const flipped = (parts[2][0] === "a" ? "b" : "a") + parts[2].slice(1);
  const tampered = parts[0] + "." + parts[1] + "." + flipped;
  const badSig = await request("http://127.0.0.1:" + samplePort + "/session", {
    method: "POST",
    headers: {
      Origin: "http://localhost:" + samplePort,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ idToken: tampered, nonce: flow.nonce }),
  });
  check("bad signature is rejected", badSig.status === 401, "status " + badSig.status);

  const logoutBad = await request(issuer + "/protocol/openid-connect/logout?" + new URLSearchParams({
    client_id: clientId,
    post_logout_redirect_uri: "http://localhost:" + samplePort + "/not-a-real-page",
    id_token_hint: tokens.id_token,
  }).toString());
  const badLocation = logoutBad.headers.location || "";
  const badRedirect = "http://localhost:" + samplePort + "/not-a-real-page";
  check(
    "post-logout wildcard is rejected",
    !badLocation.startsWith(badRedirect) && (logoutBad.status === 400 || /invalid (parameter|redirect)/i.test(logoutBad.body)),
    "status " + logoutBad.status + " location " + badLocation.slice(0, 160) + " body " + logoutBad.body.slice(0, 180).replace(/\s+/g, " "),
  );

  const logoutGood = await request(issuer + "/protocol/openid-connect/logout?" + new URLSearchParams({
    client_id: clientId,
    post_logout_redirect_uri: redirectLocalhost,
    id_token_hint: tokens.id_token,
  }).toString());
  const goodLocation = logoutGood.headers.location || "";
  check(
    "exact post-logout URI is accepted",
    logoutGood.status === 302 && goodLocation.startsWith(redirectLocalhost),
    "status " + logoutGood.status + " location " + goodLocation.slice(0, 120),
  );

  console.log("smoke ok (" + checks.length + " checks)");
  for (const item of checks) console.log("  ok  " + item.name);
}

main().catch((error) => {
  console.error("smoke failed: " + error.message);
  if (error.checks) {
    for (const item of error.checks) {
      console.error((item.ok ? "  ok  " : "  fail ") + item.name + (item.detail ? " — " + item.detail : ""));
    }
  }
  process.exit(1);
});
