// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const { SignedXml } = require("xml-crypto");
const {
  SKEW_MS,
  SamlError,
  verifySamlResponse,
  certificatesFromDescriptor,
  pemFromCert,
  profileFromAttributes,
} = require("./saml");

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const { privateKey: otherPrivate } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicPem = publicKey.export({ type: "spki", format: "pem" });
const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
const otherPrivatePem = otherPrivate.export({ type: "pkcs8", format: "pem" });

const issuer = "http://localhost:8080/realms/k12";
const audience = "sample-school-app-saml";
const acs = "http://localhost:3001/saml/acs";
const requestId = "_request123";

function iso(ms) {
  return new Date(ms).toISOString();
}

function unsignedXml(overrides = {}) {
  const now = Date.now();
  const values = {
    issuer,
    audience,
    destination: acs,
    recipient: acs,
    inResponseTo: requestId,
    assertionId: "_assertion123",
    responseId: "_response123",
    notBefore: iso(now - 60 * 1000),
    notOnOrAfter: iso(now + 5 * 60 * 1000),
    name: "Demo Student",
    email: "demo.student@example.com",
    role: "student",
    external_id: "local:demo-student",
    signAssertion: true,
    signResponse: false,
    ...overrides,
  };
  const xml =
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"' +
    ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"' +
    ' ID="' + values.responseId + '" Version="2.0" IssueInstant="' + iso(now) + '"' +
    ' Destination="' + values.destination + '" InResponseTo="' + values.inResponseTo + '">' +
    "<saml:Issuer>" + values.issuer + "</saml:Issuer>" +
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>' +
    '<saml:Assertion ID="' + values.assertionId + '" Version="2.0" IssueInstant="' + iso(now) + '">' +
    "<saml:Issuer>" + values.issuer + "</saml:Issuer>" +
    "<saml:Subject>" +
    '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' + values.email + "</saml:NameID>" +
    '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">' +
    '<saml:SubjectConfirmationData InResponseTo="' + values.inResponseTo + '" Recipient="' + values.recipient + '" NotOnOrAfter="' + values.notOnOrAfter + '"/>' +
    "</saml:SubjectConfirmation></saml:Subject>" +
    '<saml:Conditions NotBefore="' + values.notBefore + '" NotOnOrAfter="' + values.notOnOrAfter + '">' +
    "<saml:AudienceRestriction><saml:Audience>" + values.audience + "</saml:Audience></saml:AudienceRestriction>" +
    "</saml:Conditions>" +
    '<saml:AuthnStatement AuthnInstant="' + iso(now) + '" SessionIndex="session-1">' +
    "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext>" +
    "</saml:AuthnStatement>" +
    "<saml:AttributeStatement>" +
    '<saml:Attribute Name="name"><saml:AttributeValue>' + values.name + "</saml:AttributeValue></saml:Attribute>" +
    '<saml:Attribute Name="email"><saml:AttributeValue>' + values.email + "</saml:AttributeValue></saml:Attribute>" +
    '<saml:Attribute Name="role"><saml:AttributeValue>' + values.role + "</saml:AttributeValue></saml:Attribute>" +
    (values.external_id == null ? "" : '<saml:Attribute Name="external_id"><saml:AttributeValue>' + values.external_id + "</saml:AttributeValue></saml:Attribute>") +
    "</saml:AttributeStatement>" +
    "</saml:Assertion></samlp:Response>";
  return { xml, values };
}

function signXml(xml, xpath, privateKeyPem) {
  const sig = new SignedXml({
    privateKey: privateKeyPem || privatePem,
    signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
  });
  sig.addReference({
    xpath,
    transforms: [
      "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
      "http://www.w3.org/2001/10/xml-exc-c14n#",
    ],
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
  });
  const issuerXpath = xpath.indexOf("Assertion") >= 0
    ? "//*[local-name(.)='Assertion']/*[local-name(.)='Issuer']"
    : "//*[local-name(.)='Response']/*[local-name(.)='Issuer']";
  sig.computeSignature(xml, {
    location: { reference: issuerXpath, action: "after" },
  });
  return sig.getSignedXml();
}

function signedResponse(overrides = {}, key = privatePem) {
  const built = unsignedXml(overrides);
  let xml = built.xml;
  if (built.values.signAssertion !== false) {
    xml = signXml(xml, "//*[local-name(.)='Assertion']", key);
  }
  if (built.values.signResponse) {
    xml = signXml(xml, "//*[local-name(.)='Response']", key);
  }
  return { encoded: Buffer.from(xml, "utf8").toString("base64"), xml, values: built.values };
}

function options(overrides = {}) {
  return {
    certificates: [publicPem],
    issuer,
    audience,
    destinations: new Set([acs, "http://127.0.0.1:3001/saml/acs"]),
    inResponseTo: requestId,
    ...overrides,
  };
}

test("accepts a realm-signed assertion and returns the profile claims", () => {
  const signed = signedResponse();
  const verified = verifySamlResponse(signed.encoded, options());
  assert.equal(verified.profile.name, "Demo Student");
  assert.equal(verified.profile.email, "demo.student@example.com");
  assert.equal(verified.profile.role, "student");
  assert.equal(verified.profile.external_id, "local:demo-student");
  assert.equal(verified.assertionId, "_assertion123");
});

test("reads external_id and treats a missing or empty value as empty", () => {
  assert.equal(profileFromAttributes({
    name: "Demo Student",
    email: "demo.student@example.com",
    role: "student",
    external_id: "local:demo-student",
  }).external_id, "local:demo-student");
  assert.equal(profileFromAttributes({
    name: "Demo Student",
    email: "demo.student@example.com",
    role: "student",
  }).external_id, "");
  assert.equal(profileFromAttributes({
    name: "Demo Student",
    email: "demo.student@example.com",
    role: "student",
    external_id: "",
  }).external_id, "");

  const missing = signedResponse({ external_id: null });
  assert.equal(verifySamlResponse(missing.encoded, options()).profile.external_id, "");
  const empty = signedResponse({ external_id: "" });
  assert.equal(verifySamlResponse(empty.encoded, options()).profile.external_id, "");
});

test("rejects a bad signature and a signature from another key", () => {
  const signed = signedResponse();
  const tampered = signed.xml.replace("Demo Student", "Other Student");
  assert.throws(
    () => verifySamlResponse(Buffer.from(tampered, "utf8").toString("base64"), options()),
    (error) => error instanceof SamlError && error.code === "SIGNATURE",
  );
  const foreign = signedResponse({}, otherPrivatePem);
  assert.throws(
    () => verifySamlResponse(foreign.encoded, options()),
    (error) => error instanceof SamlError && error.code === "SIGNATURE",
  );
});

test("rejects an unsigned assertion", () => {
  const unsigned = signedResponse({ signAssertion: false });
  assert.throws(
    () => verifySamlResponse(unsigned.encoded, options()),
    (error) => error instanceof SamlError && error.code === "UNSIGNED",
  );
});

test("rejects the wrong issuer or audience", () => {
  const badIssuer = signedResponse({ issuer: "http://evil.example/realms/k12" });
  assert.throws(
    () => verifySamlResponse(badIssuer.encoded, options()),
    (error) => error instanceof SamlError && error.code === "ISS",
  );
  const badAudience = signedResponse({ audience: "other-app" });
  assert.throws(
    () => verifySamlResponse(badAudience.encoded, options()),
    (error) => error instanceof SamlError && error.code === "AUD",
  );
});

test("rejects an expired assertion and an assertion that is not valid yet", () => {
  const expired = signedResponse({
    notBefore: iso(Date.now() - 10 * 60 * 1000),
    notOnOrAfter: iso(Date.now() - 2 * 60 * 1000),
  });
  assert.throws(
    () => verifySamlResponse(expired.encoded, options()),
    (error) => error instanceof SamlError && error.code === "EXP",
  );

  const future = signedResponse({
    notBefore: iso(Date.now() + 2 * 60 * 1000),
    notOnOrAfter: iso(Date.now() + 10 * 60 * 1000),
  });
  assert.throws(
    () => verifySamlResponse(future.encoded, options()),
    (error) => error instanceof SamlError && error.code === "NBF",
  );

  const stillValid = signedResponse({
    notOnOrAfter: iso(Date.now() - 30 * 1000),
  });
  const expiry = Date.parse(stillValid.values.notOnOrAfter);
  assert.equal(
    verifySamlResponse(stillValid.encoded, options({ now: expiry + SKEW_MS - 1 })).profile.role,
    "student",
  );
  assert.throws(
    () => verifySamlResponse(stillValid.encoded, options({ now: expiry + SKEW_MS })),
    (error) => error instanceof SamlError && error.code === "EXP",
  );
});

test("rejects a mismatched InResponseTo or destination", () => {
  const signed = signedResponse();
  assert.throws(
    () => verifySamlResponse(signed.encoded, options({ inResponseTo: "_other" })),
    (error) => error instanceof SamlError && error.code === "IN_RESPONSE_TO",
  );
  const wrongDest = signedResponse({ destination: "http://localhost:3001/not-acs", recipient: "http://localhost:3001/not-acs" });
  assert.throws(
    () => verifySamlResponse(wrongDest.encoded, options()),
    (error) => error instanceof SamlError && error.code === "DEST",
  );
});

test("reads the signing certificate from realm SAML metadata", () => {
  const descriptor =
    '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">' +
    '<IDPSSODescriptor>' +
    '<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">' +
    "<X509Data><X509Certificate>QUJD</X509Certificate></X509Data></KeyInfo></KeyDescriptor>" +
    "</IDPSSODescriptor></EntityDescriptor>";
  const certs = certificatesFromDescriptor(descriptor);
  assert.equal(certs.length, 1);
  assert.match(certs[0], /BEGIN CERTIFICATE/);
  assert.equal(pemFromCert("QUJD").includes("QUJD"), true);
});
