// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { buildConfig, createServer } = require("./server");

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = publicKey.export({ format: "jwk" });
jwk.kid = "test-key";
jwk.use = "sig";
jwk.alg = "RS256";

function b64url(value) {
  const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return buffer.toString("base64url");
}

function signToken(payload) {
  const now = Math.floor(Date.now() / 1000);
  const full = {
    iss: "http://localhost:8080/realms/k12",
    aud: "sample-school-app",
    azp: "sample-school-app",
    typ: "ID",
    exp: now + 300,
    iat: now,
    nonce: "nonce-value",
    name: "Demo Student",
    email: "demo.student@example.com",
    role: "student",
    external_id: "local:demo-student",
    ...payload,
  };
  const header = b64url(JSON.stringify({ alg: "RS256", kid: "test-key", typ: "JWT" }));
  const body = b64url(JSON.stringify(full));
  const data = header + "." + body;
  const signature = crypto.sign("RSA-SHA256", Buffer.from(data), privateKey);
  return { token: data + "." + signature.toString("base64url"), claims: full };
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

function request(port, method, requestPath, { headers, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: "127.0.0.1",
      port,
      path: requestPath,
      method,
      headers: headers || {},
    }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

test("ports in the environment drive the issuer and connect-src", () => {
  const config = buildConfig({ KEYCLOAK_PORT: "18080", SAMPLE_APP_PORT: "13000" });
  assert.equal(config.issuer, "http://localhost:18080/realms/k12");
  assert.match(config.csp, /connect-src 'self' http:\/\/localhost:18080 http:\/\/127\.0\.0\.1:18080/);
  assert.doesNotMatch(config.csp, /:8080/);
  assert.equal(config.allowedOrigins.has("http://localhost:13000"), true);
  assert.equal(config.allowedOrigins.has("http://127.0.0.1:13000"), true);
  assert.equal(config.jwksUrl, "http://keycloak:8080/realms/k12/protocol/openid-connect/certs");
  assert.throws(() => buildConfig({ KEYCLOAK_PORT: "8080; evil" }), /KEYCLOAK_PORT/);
  assert.throws(() => buildConfig({ KEYCLOAK_INTERNAL_URL: "http://keycloak:8080/realms" }), /KEYCLOAK_INTERNAL_URL/);
});

test("session endpoint returns only a verified profile and drops bad tokens", async () => {
  const server = createServer({
    env: { KEYCLOAK_PORT: "8080", SAMPLE_APP_PORT: "3000" },
    getJwks: async () => ({ keys: [jwk] }),
  });
  const port = await listen(server);
  try {
    const config = await request(port, "GET", "/config.json");
    assert.equal(config.status, 200);
    assert.deepEqual(JSON.parse(config.body), {
      issuer: "http://localhost:8080/realms/k12",
      clientId: "sample-school-app",
    });
    assert.match(config.headers["content-security-policy"], /http:\/\/localhost:8080/);

    const home = await request(port, "GET", "/app.js");
    assert.equal(home.status, 200);
    assert.doesNotMatch(home.body, /decodeJwt/);
    assert.doesNotMatch(home.body, /localhost:8080/);
    assert.match(home.body, /expiresAt/);

    const good = signToken();
    const origin = { Origin: "http://localhost:3000", "Content-Type": "application/json" };
    const accepted = await request(port, "POST", "/session", {
      headers: origin,
      body: JSON.stringify({ idToken: good.token, nonce: "nonce-value" }),
    });
    assert.equal(accepted.status, 200);
    const profile = JSON.parse(accepted.body);
    assert.equal(profile.claims.name, "Demo Student");
    assert.equal(profile.claims.email, "demo.student@example.com");
    assert.equal(profile.claims.role, "student");
    assert.equal(profile.claims.external_id, "local:demo-student");
    assert.equal(profile.expiresAt, good.claims.exp * 1000);

    const missingExternalId = signToken({ external_id: "" });
    const missingResponse = await request(port, "POST", "/session", {
      headers: origin,
      body: JSON.stringify({ idToken: missingExternalId.token, nonce: "nonce-value" }),
    });
    assert.equal(missingResponse.status, 200);
    assert.equal(Object.hasOwn(JSON.parse(missingResponse.body).claims, "external_id"), false);
    assert.equal(Object.hasOwn(profile, "idToken"), false);

    const missingNonce = await request(port, "POST", "/session", {
      headers: origin,
      body: JSON.stringify({ idToken: good.token }),
    });
    assert.equal(missingNonce.status, 400);

    const wrongNonce = await request(port, "POST", "/session", {
      headers: origin,
      body: JSON.stringify({ idToken: good.token, nonce: "other" }),
    });
    assert.equal(wrongNonce.status, 401);
    assert.match(wrongNonce.body, /nonce/);

    const expired = signToken({ exp: Math.floor(Date.now() / 1000) - 120 });
    const expiredResponse = await request(port, "POST", "/session", {
      headers: origin,
      body: JSON.stringify({ idToken: expired.token, nonce: "nonce-value" }),
    });
    assert.equal(expiredResponse.status, 401);
    assert.match(expiredResponse.body, /expired/);

    const foreign = await request(port, "POST", "/session", {
      headers: { Origin: "http://evil.example", "Content-Type": "application/json" },
      body: JSON.stringify({ idToken: good.token, nonce: "nonce-value" }),
    });
    assert.equal(foreign.status, 403);
  } finally {
    await close(server);
  }
});

test("realm redirect URIs are exact placeholders and the entrypoint derives them", () => {
  const realmPath = path.join(__dirname, "../keycloak/realm/k12-realm.json");
  const realm = JSON.parse(fs.readFileSync(realmPath, "utf8"));
  const client = realm.clients.find((item) => item.clientId === "sample-school-app");
  const externalIdMapper = client.protocolMappers.find((item) => item.name === "external-id");
  assert.equal(externalIdMapper.protocolMapper, "oidc-usermodel-attribute-mapper");
  assert.equal(externalIdMapper.config["user.attribute"], "external_id");
  assert.equal(externalIdMapper.config["claim.name"], "external_id");
  assert.equal(externalIdMapper.config["id.token.claim"], "true");
  assert.equal(externalIdMapper.config["access.token.claim"], "true");
  assert.equal(externalIdMapper.config["userinfo.token.claim"], "true");
  assert.equal(realm.users[0].attributes.external_id[0], "local:demo-student");
  assert.equal(realm.identityProviders.find((item) => item.alias === "google").trustEmail, false);
  assert.equal(realm.identityProviders.find((item) => item.alias === "microsoft").trustEmail, false);
  assert.deepEqual(client.redirectUris, [
    "${SAMPLE_APP_REDIRECT_LOCALHOST}",
    "${SAMPLE_APP_REDIRECT_LOOPBACK}",
  ]);
  assert.deepEqual(client.webOrigins, [
    "${SAMPLE_APP_ORIGIN_LOCALHOST}",
    "${SAMPLE_APP_ORIGIN_LOOPBACK}",
  ]);
  assert.equal(client.attributes["post.logout.redirect.uris"], "${SAMPLE_APP_POST_LOGOUT_URIS}");
  assert.equal(client.attributes["post.logout.redirect.uris"].includes("+"), false);
  const realmText = fs.readFileSync(realmPath, "utf8");
  assert.doesNotMatch(realmText, /\*/);

  const entry = fs.readFileSync(path.join(__dirname, "../keycloak/entrypoint.sh"), "utf8");
  for (const name of [
    "SAMPLE_APP_ORIGIN_LOCALHOST",
    "SAMPLE_APP_ORIGIN_LOOPBACK",
    "SAMPLE_APP_REDIRECT_LOCALHOST",
    "SAMPLE_APP_REDIRECT_LOOPBACK",
    "SAMPLE_APP_POST_LOGOUT_URIS",
  ]) {
    assert.match(entry, new RegExp("export " + name + "="));
  }
  assert.match(entry, /--hostname="http:\/\/localhost:\$\{KEYCLOAK_PORT\}"/);
  assert.doesNotMatch(entry, /--hostname=http:\/\/localhost:8080/);

  const readme = fs.readFileSync(path.join(__dirname, "../README.md"), "utf8");
  assert.match(readme, /KEYCLOAK_PORT/);
  assert.match(readme, /SAMPLE_APP_PORT/);
  assert.match(readme, /SAML_APP_PORT/);
  assert.match(readme, /entrypoint\.sh/);
  assert.match(readme, /sample-app\/server\.js/);
  assert.match(readme, /sample-app\/public\/app\.js/);
  const app = fs.readFileSync(path.join(__dirname, "public/app.js"), "utf8");
  assert.doesNotMatch(app, /decodeJwt/);
  assert.match(app, /\/session/);
  assert.match(app, /expiresAt <= Date\.now\(\)/);
});
