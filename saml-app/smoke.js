// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

// Live check for a running demo. Defaults match docker compose:
//   node saml-app/smoke.js
// Override KEYCLOAK_PORT and SAML_APP_PORT when those .env values change.

"use strict";

const http = require("http");

const keycloakPort = process.env.KEYCLOAK_PORT || "8080";
const samlPort = process.env.SAML_APP_PORT || "3001";
const samplePort = process.env.SAMPLE_APP_PORT || "3000";
const acsLocalhost = "http://localhost:" + samlPort + "/saml/acs";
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

function hiddenValue(html, name) {
  const pattern = new RegExp("name=\"" + name + "\"[^>]*value=\"([^\"]*)\"|value=\"([^\"]*)\"[^>]*name=\"" + name + "\"", "i");
  const match = html.match(pattern);
  return match ? decodeHtml(match[1] || match[2] || "") : "";
}

async function main() {
  const health = await request("http://127.0.0.1:" + samlPort + "/health");
  check("SAML app health", health.status === 200 && health.body === "ok", "status " + health.status);

  const home = await request("http://localhost:" + samlPort + "/");
  check("SAML app home", home.status === 200 && home.body.includes("Sample SAML school app"), "status " + home.status);

  const descriptor = await request(issuer + "/protocol/saml/descriptor");
  check(
    "realm SAML metadata publishes a signing certificate",
    descriptor.status === 200 && /X509Certificate/.test(descriptor.body),
    "status " + descriptor.status,
  );

  const jar = new Map();
  const start = await follow(jar, "http://localhost:" + samlPort + "/login");
  const formTag = start.response.body.match(/<form\b[^>]*id="kc-form-login"[^>]*>/i)
    || start.response.body.match(/<form\b[^>]*>/i);
  check("demo student login form", Boolean(formTag), "status " + start.response.status);
  const actionMatch = formTag[0].match(/action="([^"]+)"/i);
  check("login form action", Boolean(actionMatch));
  const action = new URL(decodeHtml(actionMatch[1]), start.url).toString();
  const posted = await follow(jar, action, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username: "demo.student",
      password: "demo-student",
      credentialId: "",
    }).toString(),
  });
  const samlResponse = hiddenValue(posted.response.body, "SAMLResponse");
  const relayState = hiddenValue(posted.response.body, "RelayState");
  const acsAction = (posted.response.body.match(/<form\b[^>]*action="([^"]+)"/i) || [])[1];
  check("SAML POST form returned", Boolean(samlResponse && relayState && acsAction), posted.response.body.slice(0, 240));
  check("ACS is the exact localhost URL", decodeHtml(acsAction) === acsLocalhost, decodeHtml(acsAction || ""));
  check(
    "demo.student SAML login has no MFA prompt",
    !/Mobile Authenticator|CONFIGURE_TOTP|name="otp"|Passkey Registration|webauthn/i.test(posted.response.body + posted.url),
    posted.url,
  );

  const staffJar = new Map();
  const staffStart = await follow(staffJar, "http://localhost:" + samlPort + "/login");
  const staffForm = staffStart.response.body.match(/<form\b[^>]*id="kc-form-login"[^>]*>/i)
    || staffStart.response.body.match(/<form\b[^>]*>/i);
  check("demo staff SAML login form", Boolean(staffForm), "status " + staffStart.response.status);
  const staffActionMatch = staffForm[0].match(/action="([^"]+)"/i);
  check("staff SAML login form action", Boolean(staffActionMatch));
  const staffAction = new URL(decodeHtml(staffActionMatch[1]), staffStart.url).toString();
  const staffPosted = await follow(staffJar, staffAction, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username: "demo.staff",
      password: "demo-staff",
      credentialId: "",
    }).toString(),
  });
  check(
    "demo.staff SAML login does not receive an assertion",
    !hiddenValue(staffPosted.response.body, "SAMLResponse"),
    staffPosted.url,
  );
  check(
    "demo.staff SAML login stops at MFA setup or challenge",
    /CONFIGURE_TOTP|Mobile Authenticator|name="otp"|Passkey Registration|webauthn|kc-totp/i.test(staffPosted.response.body + staffPosted.url),
    staffPosted.url + " " + staffPosted.response.body.slice(0, 180).replace(/\s+/g, " "),
  );

  const acs = await send(jar, decodeHtml(acsAction), {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      SAMLResponse: samlResponse,
      RelayState: relayState,
    }).toString(),
  });
  check("ACS accepts the signed response", acs.status === 302 && String(acs.headers.location || "").startsWith("http://localhost:" + samlPort + "/"), "status " + acs.status + " location " + (acs.headers.location || ""));

  const profilePage = await send(jar, "http://localhost:" + samlPort + "/");
  check("profile name", /data-field="name">Demo Student</.test(profilePage.body), profilePage.body.slice(0, 400));
  check("profile email", /data-field="email">demo\.student@example\.com</.test(profilePage.body));
  check("profile role", /data-field="role">student</.test(profilePage.body));
  check("profile external_id", /data-field="external_id">local:demo-student</.test(profilePage.body), profilePage.body.slice(0, 500));

  const oidc = await request("http://127.0.0.1:" + samplePort + "/health");
  check("OIDC sample app is still up", oidc.status === 200, "status " + oidc.status);

  const replay = await request(acsLocalhost, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      SAMLResponse: samlResponse,
      RelayState: relayState,
    }).toString(),
  });
  check("replayed SAML response is rejected", replay.status === 401, "status " + replay.status);

  const unsignedXml = Buffer.from(
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_unsigned" Version="2.0" Destination="' + acsLocalhost + '" InResponseTo="_missing"><saml:Issuer>' + issuer + '</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a" Version="2.0"><saml:Issuer>' + issuer + "</saml:Issuer></saml:Assertion></samlp:Response>",
    "utf8",
  ).toString("base64");
  const unsigned = await request(acsLocalhost, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ SAMLResponse: unsignedXml, RelayState: relayState }).toString(),
  });
  check("unsigned assertion is rejected", unsigned.status === 401, "status " + unsigned.status);

  const logout = await send(jar, "http://localhost:" + samlPort + "/logout", { method: "POST" });
  check("sign-out starts", logout.status === 302, "status " + logout.status);
  const after = await follow(jar, new URL(logout.headers.location, "http://localhost:" + samlPort + "/logout").toString());
  const signedOut = await send(jar, "http://localhost:" + samlPort + "/");
  check(
    "sign-out returns to the signed-out page",
    signedOut.status === 200 && signedOut.body.includes("Sign in as the demo student") && !/data-field="name">Demo Student</.test(signedOut.body),
    "status " + signedOut.status + " landed " + after.url,
  );

  console.log("saml smoke ok (" + checks.length + " checks)");
  for (const item of checks) console.log("  ok  " + item.name);
}

main().catch((error) => {
  console.error("saml smoke failed: " + error.message);
  if (error.checks) {
    for (const item of error.checks) {
      console.error((item.ok ? "  ok  " : "  fail ") + item.name + (item.detail ? " — " + item.detail : ""));
    }
  }
  process.exit(1);
});
