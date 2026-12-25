// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

// Live lockout and event-log check for a running demo.
//   node keycloak/smoke-security.js
// Uses a throwaway lockout.probe account so demo.student is never left locked.

"use strict";

const { execFileSync } = require("child_process");
const crypto = require("crypto");
const http = require("http");

const keycloakPort = process.env.KEYCLOAK_PORT || "8080";
const samplePort = process.env.SAMPLE_APP_PORT || "3000";
const issuer = "http://localhost:" + keycloakPort + "/realms/k12";
const probeUser = "lockout.probe";
const probePassword = "lockout-probe";

const checks = [];

function check(name, ok, detail) {
  checks.push({ name, ok, detail: detail || "" });
  if (!ok) {
    const error = new Error(name + (detail ? ": " + detail : ""));
    error.checks = checks;
    throw error;
  }
}

function composeExec(args) {
  return execFileSync("docker", ["compose", "exec", "-T", "keycloak", ...args], {
    encoding: "utf8",
    cwd: process.cwd(),
  });
}

function kcadm(args) {
  return composeExec(["/opt/keycloak/bin/kcadm.sh", ...args, "--config", "/tmp/kcadm.config"]);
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

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function userId(username) {
  const csv = kcadm(["get", "users", "-r", "k12", "-q", "username=" + username, "--format", "csv", "--noquotes", "--fields", "id,username"]);
  for (const line of csv.split(/\r?\n/)) {
    const [id, name] = line.split(",");
    if (name === username) return id;
  }
  return "";
}

function ensureProbeUser() {
  let id = userId(probeUser);
  if (!id) {
    kcadm([
      "create", "users", "-r", "k12",
      "-s", "username=" + probeUser,
      "-s", "enabled=true",
      "-s", "emailVerified=true",
      "-s", "email=lockout.probe@example.com",
      "-s", "firstName=Lockout",
      "-s", "lastName=Probe",
    ]);
    id = userId(probeUser);
  }
  check("lockout probe user exists", Boolean(id), probeUser);
  kcadm(["set-password", "-r", "k12", "--username", probeUser, "--new-password", probePassword]);
  try {
    kcadm(["add-roles", "-r", "k12", "--uusername", probeUser, "--rolename", "student"]);
  } catch (error) {
    // Role may already be present on a repeated run.
  }
  kcadm(["delete", "attack-detection/brute-force/users/" + id, "-r", "k12"]);
  return id;
}

function clearLockouts(probeId) {
  const studentId = userId("demo.student");
  const staffId = userId("demo.staff");
  for (const id of [probeId, studentId, staffId]) {
    if (!id) continue;
    try {
      kcadm(["delete", "attack-detection/brute-force/users/" + id, "-r", "k12"]);
    } catch (error) {
      // Clearing an unlocked user is still success for the next run.
    }
  }
  if (probeId) {
    try {
      kcadm(["delete", "users/" + probeId, "-r", "k12"]);
    } catch (error) {
      // Leave cleanup best-effort; the next run recreates the probe if needed.
    }
  }
}

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

async function passwordAttempt(username, password) {
  const jar = new Map();
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
  const auth = issuer + "/protocol/openid-connect/auth?" + new URLSearchParams({
    client_id: "sample-school-app",
    redirect_uri: "http://localhost:" + samplePort + "/",
    response_type: "code",
    scope: "openid",
    state: "lockout",
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  const first = await follow(jar, auth);
  const formTag = first.response.body.match(/<form\b[^>]*id="kc-form-login"[^>]*>/i)
    || first.response.body.match(/<form\b[^>]*>/i);
  if (!formTag) {
    return { landed: new URL(first.url), body: first.response.body };
  }
  const actionMatch = formTag[0].match(/action="([^"]+)"/i);
  const action = new URL(decodeHtml(actionMatch[1]), first.url).toString();
  const posted = await follow(jar, action, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username,
      password,
      credentialId: "",
    }).toString(),
  });
  return { landed: new URL(posted.url), body: posted.response.body };
}

async function main() {
  const realm = JSON.parse(kcadm(["get", "realms/k12"]));
  check("brute force protection is enabled", realm.bruteForceProtected === true);
  check("lockout is temporary", realm.permanentLockout === false);
  check("failureFactor is 5", realm.failureFactor === 5, String(realm.failureFactor));
  check("max lockout wait is 15 minutes", realm.maxFailureWaitSeconds === 900, String(realm.maxFailureWaitSeconds));
  check("login events are enabled", realm.eventsEnabled === true);
  check("admin events are enabled", realm.adminEventsEnabled === true);
  check("admin event details are enabled", realm.adminEventsDetailsEnabled === true);
  check("event retention is 30 days", Number(realm.eventsExpiration) === 2592000, String(realm.eventsExpiration));

  const probeId = ensureProbeUser();
  try {
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const failed = await passwordAttempt(probeUser, "wrong-password");
      check(
        "failed password attempt " + attempt + " does not create a session",
        !failed.landed.searchParams.get("code"),
        failed.landed.toString(),
      );
      await sleep(1100);
    }

    const locked = await passwordAttempt(probeUser, probePassword);
    check(
      "correct password is refused while the account is temporarily locked",
      !locked.landed.searchParams.get("code"),
      locked.landed.toString(),
    );

    const status = JSON.parse(kcadm(["get", "attack-detection/brute-force/users/" + probeId, "-r", "k12"]));
    check("brute-force detector reports the probe disabled", status.disabled === true, JSON.stringify(status));

    const events = JSON.parse(kcadm(["get", "events", "-r", "k12", "-q", "max=50"]));
    const loginErrors = events.filter((event) => event.type === "LOGIN_ERROR");
    const lockouts = events.filter((event) => event.type === "USER_DISABLED_BY_TEMPORARY_LOCKOUT" || (event.details && event.details.reason === "brute_force_attack detected"));
    check("LOGIN_ERROR events were recorded", loginErrors.length > 0, "count " + loginErrors.length);
    check(
      "temporary lockout events were recorded",
      lockouts.length > 0 || loginErrors.some((event) => event.error === "user_temporarily_disabled"),
      JSON.stringify(events.slice(0, 5)),
    );
    const serialized = JSON.stringify(events);
    check("event records do not contain the probe password", !serialized.includes(probePassword));
    check("event records do not contain the student password", !serialized.includes("demo-student"));
  } finally {
    clearLockouts(probeId);
  }

  const studentId = userId("demo.student");
  const studentStatus = JSON.parse(kcadm(["get", "attack-detection/brute-force/users/" + studentId, "-r", "k12"]));
  check("demo.student is not left locked", studentStatus.disabled !== true, JSON.stringify(studentStatus));

  const studentLogin = await passwordAttempt("demo.student", "demo-student");
  check(
    "demo.student can still sign in after the lockout check",
    studentLogin.landed.searchParams.get("code"),
    studentLogin.landed.toString(),
  );

  console.log("security smoke ok (" + checks.length + " checks)");
  for (const item of checks) console.log("  ok  " + item.name);
}

main().catch((error) => {
  console.error("security smoke failed: " + error.message);
  if (error.checks) {
    for (const item of error.checks) {
      console.error((item.ok ? "  ok  " : "  fail ") + item.name + (item.detail ? " — " + item.detail : ""));
    }
  }
  process.exit(1);
});
