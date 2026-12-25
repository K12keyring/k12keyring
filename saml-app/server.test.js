// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { buildConfig, createServer } = require("./server");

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

test("ports in the environment drive the SAML issuer and ACS URLs", () => {
  const config = buildConfig({ KEYCLOAK_PORT: "18080", SAML_APP_PORT: "13001" });
  assert.equal(config.issuer, "http://localhost:18080/realms/k12");
  assert.equal(config.ssoUrl, "http://localhost:18080/realms/k12/protocol/saml");
  assert.equal(config.destinations.has("http://localhost:13001/saml/acs"), true);
  assert.equal(config.destinations.has("http://127.0.0.1:13001/saml/acs"), true);
  assert.equal(config.descriptorUrl, "http://keycloak:8080/realms/k12/protocol/saml/descriptor");
  assert.throws(() => buildConfig({ SAML_APP_PORT: "3001; evil" }), /SAML_APP_PORT/);
});

test("ACS rejects an unsigned response and a missing request binding", async () => {
  const server = createServer({
    env: { KEYCLOAK_PORT: "8080", SAML_APP_PORT: "3001" },
    getCertificates: async () => ["-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"],
  });
  const port = await listen(server);
  try {
    const home = await request(port, "GET", "/", { headers: { Host: "localhost:3001" } });
    assert.equal(home.status, 200);
    assert.match(home.body, /Sample SAML school app/);
    assert.match(home.body, /Sign in as the demo student/);

    const unbound = await request(port, "POST", "/saml/acs", {
      headers: {
        Host: "localhost:3001",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "SAMLResponse=PHNhbWxwOlJlc3BvbnNlLz4=&RelayState=missing",
    });
    assert.equal(unbound.status, 401);
    assert.match(unbound.body, /bound to the original request/);
  } finally {
    await close(server);
  }
});

test("realm SAML client uses exact ACS URIs and signed assertions", () => {
  const realmPath = path.join(__dirname, "../keycloak/realm/k12-realm.json");
  const realm = JSON.parse(fs.readFileSync(realmPath, "utf8"));
  const client = realm.clients.find((item) => item.clientId === "sample-school-app-saml");
  assert.equal(client.protocol, "saml");
  assert.equal(client.attributes["saml.assertion.signature"], "true");
  assert.equal(client.attributes["saml.server.signature"], "true");
  assert.deepEqual(client.redirectUris, [
    "${SAML_APP_ACS_LOCALHOST}",
    "${SAML_APP_ACS_LOOPBACK}",
    "${SAML_APP_SLO_LOCALHOST}",
    "${SAML_APP_SLO_LOOPBACK}",
  ]);
  const names = client.protocolMappers.map((item) => item.config["attribute.name"]).sort();
  assert.deepEqual(names, ["email", "external_id", "firstName", "lastName", "name", "role"]);
  const realmText = fs.readFileSync(realmPath, "utf8");
  assert.doesNotMatch(realmText, /\*/);

  const entry = fs.readFileSync(path.join(__dirname, "../keycloak/entrypoint.sh"), "utf8");
  for (const name of [
    "SAML_APP_ACS_LOCALHOST",
    "SAML_APP_ACS_LOOPBACK",
    "SAML_APP_SLO_LOCALHOST",
    "SAML_APP_SLO_LOOPBACK",
  ]) {
    assert.match(entry, new RegExp("export " + name + "="));
  }
  assert.match(entry, /require_port SAML_APP_PORT/);

  const readme = fs.readFileSync(path.join(__dirname, "../README.md"), "utf8");
  assert.match(readme, /SAML_APP_PORT/);
  assert.match(readme, /localhost:3001/);
});
