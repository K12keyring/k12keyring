// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const crypto = require("crypto");

// Clock difference allowed when checking exp and nbf. The stored profile still
// uses the token's own exp, so the browser drops it at that time.
const SKEW_MS = 60 * 1000;

class TokenError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "TokenError";
    this.code = code;
  }
}

function decodePart(part, code) {
  try {
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    throw new TokenError("The ID token was not a signed token.", code);
  }
}

function sameString(left, right) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function selectJwk(jwks, kid) {
  const keys = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
  const signing = keys.filter((key) => {
    if (!key || key.kty !== "RSA" || typeof key.n !== "string" || typeof key.e !== "string") return false;
    if (key.use && key.use !== "sig") return false;
    if (key.alg && key.alg !== "RS256") return false;
    return true;
  });
  if (typeof kid === "string" && kid) {
    const match = signing.find((key) => key.kid === kid);
    if (!match) throw new TokenError("The realm signing key was not found.", "UNKNOWN_KID");
    return match;
  }
  if (signing.length === 1) return signing[0];
  throw new TokenError("The realm signing key was not found.", "UNKNOWN_KID");
}

function audienceAllows(audience, clientId) {
  if (audience === clientId) return true;
  return Array.isArray(audience) && audience.length > 0 && audience.every((value) => typeof value === "string") && audience.includes(clientId);
}

function verifyIdToken(token, jwks, options) {
  if (typeof token !== "string" || token.split(".").length !== 3) {
    throw new TokenError("The ID token was not a signed token.", "FORMAT");
  }
  const parts = token.split(".");
  const header = decodePart(parts[0], "FORMAT");
  // Ignore any key embedded in the header. Only the realm JWKS can verify.
  if (!header || header.alg !== "RS256") {
    throw new TokenError("The ID token used an unexpected signature algorithm.", "ALG");
  }
  if (!parts[1] || !parts[2]) {
    throw new TokenError("The ID token was not a signed token.", "FORMAT");
  }
  const jwk = selectJwk(jwks, header.kid);
  let valid = false;
  try {
    const key = crypto.createPublicKey({ key: { kty: "RSA", n: jwk.n, e: jwk.e }, format: "jwk" });
    valid = crypto.verify(
      "RSA-SHA256",
      Buffer.from(parts[0] + "." + parts[1]),
      key,
      Buffer.from(parts[2], "base64url"),
    );
  } catch (error) {
    if (error instanceof TokenError) throw error;
    throw new TokenError("The ID token signature was not valid.", "SIGNATURE");
  }
  if (!valid) throw new TokenError("The ID token signature was not valid.", "SIGNATURE");

  const claims = decodePart(parts[1], "CLAIMS");
  const now = options.now == null ? Date.now() : options.now;
  if (!claims || claims.iss !== options.issuer) {
    throw new TokenError("The ID token issuer was not this realm.", "ISS");
  }
  if (!audienceAllows(claims.aud, options.audience)) {
    throw new TokenError("The ID token audience was not this app.", "AUD");
  }
  if (Array.isArray(claims.aud) || (typeof claims.azp === "string" && claims.azp)) {
    if (claims.azp !== options.audience) {
      throw new TokenError("The ID token audience was not this app.", "AUD");
    }
  }
  if (claims.typ !== "ID") {
    throw new TokenError("The ID token was not an ID token.", "TYP");
  }
  if (!Number.isSafeInteger(claims.exp) || now >= claims.exp * 1000 + SKEW_MS) {
    throw new TokenError("The ID token has expired.", "EXP");
  }
  if (Number.isSafeInteger(claims.nbf) && now + SKEW_MS < claims.nbf * 1000) {
    throw new TokenError("The ID token is not valid yet.", "NBF");
  }
  if (typeof options.nonce !== "string" || !options.nonce || typeof claims.nonce !== "string" || !claims.nonce || !sameString(claims.nonce, options.nonce)) {
    throw new TokenError("Sign-in nonce did not match.", "NONCE");
  }
  return claims;
}

function publicClaims(claims) {
  const out = {};
  for (const field of ["name", "given_name", "family_name", "email", "role", "external_id", "identity_provider"]) {
    if (typeof claims[field] === "string" && claims[field]) out[field] = claims[field];
  }
  const roles = claims.realm_access && claims.realm_access.roles;
  if (Array.isArray(roles)) {
    const kept = roles.filter((role) => typeof role === "string" && role);
    if (kept.length) out.realm_access = { roles: kept };
  }
  return out;
}

module.exports = {
  SKEW_MS,
  TokenError,
  verifyIdToken,
  publicClaims,
};
