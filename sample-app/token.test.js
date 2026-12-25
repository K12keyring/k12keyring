// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const { SKEW_MS, TokenError, verifyIdToken, publicClaims } = require("./token");

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const { privateKey: otherPrivate } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = publicKey.export({ format: "jwk" });
jwk.kid = "test-key";
jwk.use = "sig";
jwk.alg = "RS256";
const jwks = { keys: [jwk] };
const otherJwk = crypto.createPublicKey(otherPrivate).export({ format: "jwk" });

const issuer = "http://localhost:8080/realms/k12";
const audience = "sample-school-app";
const nonce = "nonce-value";

function b64url(value) {
  const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value);
  return buffer.toString("base64url");
}

function claims(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: issuer,
    aud: audience,
    azp: audience,
    typ: "ID",
    exp: now + 300,
    iat: now,
    nonce,
    name: "Demo Student",
    given_name: "Demo",
    family_name: "Student",
    email: "demo.student@example.com",
    role: "student",
    external_id: "local:demo-student",
    ...overrides,
  };
}

function signToken(payload, header = { alg: "RS256", kid: "test-key", typ: "JWT" }, key = privateKey) {
  const encodedHeader = b64url(JSON.stringify(header));
  const encodedPayload = b64url(JSON.stringify(payload));
  const data = encodedHeader + "." + encodedPayload;
  const signature = crypto.sign("RSA-SHA256", Buffer.from(data), key);
  return data + "." + signature.toString("base64url");
}

function options(overrides = {}) {
  return { issuer, audience, nonce, ...overrides };
}

test("accepts a realm-signed ID token and returns the profile claims", () => {
  const payload = claims();
  const verified = verifyIdToken(signToken(payload), jwks, options());
  assert.equal(verified.email, "demo.student@example.com");
  assert.deepEqual(publicClaims(verified), {
    name: "Demo Student",
    given_name: "Demo",
    family_name: "Student",
    email: "demo.student@example.com",
    role: "student",
    external_id: "local:demo-student",
  });
});

test("copies external_id and drops a missing or empty value", () => {
  const verified = verifyIdToken(signToken(claims()), jwks, options());
  assert.equal(publicClaims(verified).external_id, "local:demo-student");

  const missing = claims();
  delete missing.external_id;
  assert.equal(Object.hasOwn(publicClaims(verifyIdToken(signToken(missing), jwks, options())), "external_id"), false);

  assert.equal(Object.hasOwn(publicClaims(verifyIdToken(signToken(claims({ external_id: "" })), jwks, options())), "external_id"), false);
  assert.equal(Object.hasOwn(publicClaims({ external_id: 12 }), "external_id"), false);
});

test("rejects a bad signature, including one that embeds another key in the header", () => {
  const token = signToken(claims());
  const parts = token.split(".");
  const flipped = parts[2].slice(0, -2) + (parts[2].endsWith("a") ? "b" : "a");
  assert.throws(() => verifyIdToken(parts[0] + "." + parts[1] + "." + flipped, jwks, options()), (error) => {
    assert.equal(error.code, "SIGNATURE");
    return true;
  });

  const embedded = signToken(claims(), { alg: "RS256", kid: "test-key", jwk: otherJwk }, otherPrivate);
  assert.throws(() => verifyIdToken(embedded, jwks, options()), (error) => error instanceof TokenError && error.code === "SIGNATURE");
});

test("rejects alg none and unexpected algorithms", () => {
  const header = b64url(JSON.stringify({ alg: "none", typ: "JWT" }));
  const payload = b64url(JSON.stringify(claims()));
  assert.throws(() => verifyIdToken(header + "." + payload + ".", jwks, options()), (error) => error.code === "ALG");
  assert.throws(() => verifyIdToken(signToken(claims(), { alg: "HS256", kid: "test-key" }), jwks, options()), (error) => error.code === "ALG");
});

test("rejects the wrong issuer, audience, or token type", () => {
  assert.throws(() => verifyIdToken(signToken(claims({ iss: "http://evil.example/realms/k12" })), jwks, options()), (error) => error.code === "ISS");
  assert.throws(() => verifyIdToken(signToken(claims({ aud: "other-app" })), jwks, options()), (error) => error.code === "AUD");
  const arrayWithoutAzp = claims({ aud: [audience] });
  delete arrayWithoutAzp.azp;
  assert.throws(() => verifyIdToken(signToken(arrayWithoutAzp), jwks, options()), (error) => error.code === "AUD");
  const withAzp = claims({ aud: [audience, "account"], azp: audience });
  assert.equal(verifyIdToken(signToken(withAzp), jwks, options()).aud[0], audience);
  assert.throws(() => verifyIdToken(signToken(claims({ typ: "Bearer" })), jwks, options()), (error) => error.code === "TYP");
});

test("rejects an expired token and a token that is not valid yet", () => {
  const expired = claims({ exp: Math.floor(Date.now() / 1000) - 120 });
  assert.throws(() => verifyIdToken(signToken(expired), jwks, options()), (error) => error.code === "EXP");

  const exp = Math.floor(Date.now() / 1000) - 30;
  const withinSkew = signToken(claims({ exp }));
  assert.equal(verifyIdToken(withinSkew, jwks, options({ now: exp * 1000 + SKEW_MS - 1 })).exp, exp);
  assert.throws(() => verifyIdToken(withinSkew, jwks, options({ now: exp * 1000 + SKEW_MS })), (error) => error.code === "EXP");

  const nbf = Math.floor(Date.now() / 1000) + 120;
  assert.throws(() => verifyIdToken(signToken(claims({ nbf })), jwks, options()), (error) => error.code === "NBF");
});

test("requires the nonce and rejects a missing or different one", () => {
  const payload = claims();
  delete payload.nonce;
  assert.throws(() => verifyIdToken(signToken(payload), jwks, options()), (error) => error.code === "NONCE");
  assert.throws(() => verifyIdToken(signToken(claims()), jwks, options({ nonce: "other-nonce" })), (error) => error.code === "NONCE");
  assert.throws(() => verifyIdToken(signToken(claims()), jwks, options({ nonce: "" })), (error) => error.code === "NONCE");
});

test("rejects a key id the realm JWKS does not publish", () => {
  assert.throws(() => verifyIdToken(signToken(claims(), { alg: "RS256", kid: "missing" }), jwks, options()), (error) => error.code === "UNKNOWN_KID");
});
