// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const crypto = require("crypto");
const zlib = require("zlib");
const { DOMParser } = require("@xmldom/xmldom");
const { SignedXml } = require("xml-crypto");

const SKEW_MS = 60 * 1000;
const NS = {
  samlp: "urn:oasis:names:tc:SAML:2.0:protocol",
  saml: "urn:oasis:names:tc:SAML:2.0:assertion",
  ds: "http://www.w3.org/2000/09/xmldsig#",
};
const SIG_ALG = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const DIGEST_ALG = "http://www.w3.org/2001/04/xmlenc#sha256";
const C14N_EXC = "http://www.w3.org/2001/10/xml-exc-c14n#";
const C14N_EXC_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
const CM_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

class SamlError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "SamlError";
    this.code = code;
  }
}

function parseXml(xml) {
  if (typeof xml !== "string" || !xml.trim()) {
    throw new SamlError("The SAML message was empty.", "FORMAT");
  }
  if (/<!DOCTYPE/i.test(xml) || /<!ENTITY/i.test(xml)) {
    throw new SamlError("The SAML message was not a signed assertion.", "FORMAT");
  }
  let doc;
  try {
    doc = new DOMParser({
      onError: (level, message) => {
        if (level !== "warning") throw new Error(message);
      },
    }).parseFromString(xml, "text/xml");
  } catch {
    throw new SamlError("The SAML message was not valid XML.", "FORMAT");
  }
  if (!doc || !doc.documentElement) {
    throw new SamlError("The SAML message was not valid XML.", "FORMAT");
  }
  return doc;
}

function localName(node) {
  return node && (node.localName || node.nodeName.replace(/^.*:/, ""));
}

function childElements(node) {
  const out = [];
  if (!node) return out;
  for (let child = node.firstChild; child; child = child.nextSibling) {
    if (child.nodeType === 1) out.push(child);
  }
  return out;
}

function childrenNS(node, ns, name) {
  return childElements(node).filter((child) => child.namespaceURI === ns && localName(child) === name);
}

function firstChildNS(node, ns, name) {
  return childrenNS(node, ns, name)[0] || null;
}

function descendantsNS(node, ns, name) {
  const out = [];
  const walk = (current) => {
    if (!current) return;
    if (current.nodeType === 1 && current.namespaceURI === ns && localName(current) === name) {
      out.push(current);
    }
    for (let child = current.firstChild; child; child = child.nextSibling) walk(child);
  };
  walk(node);
  return out;
}

function textOf(node) {
  return node ? String(node.textContent || "").trim() : "";
}

function attr(node, name) {
  if (!node || !node.getAttribute) return "";
  return node.getAttribute(name) || node.getAttributeNS(null, name) || "";
}

function parseTime(value, code) {
  if (!value) throw new SamlError("The SAML assertion was missing a time bound.", code);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new SamlError("The SAML assertion had an invalid time bound.", code);
  return ms;
}

function pemFromCert(cert) {
  const body = String(cert || "").replace(/-----BEGIN CERTIFICATE-----/g, "").replace(/-----END CERTIFICATE-----/g, "").replace(/\s+/g, "");
  if (!body) throw new SamlError("The realm SAML signing certificate was missing.", "CERT");
  const lines = body.match(/.{1,64}/g) || [];
  return "-----BEGIN CERTIFICATE-----\n" + lines.join("\n") + "\n-----END CERTIFICATE-----\n";
}

function certificatesFromDescriptor(xml) {
  const doc = parseXml(xml);
  const keys = descendantsNS(doc.documentElement, "urn:oasis:names:tc:SAML:2.0:metadata", "KeyDescriptor");
  const certs = [];
  for (const key of keys) {
    const use = attr(key, "use");
    if (use && use !== "signing") continue;
    for (const certNode of descendantsNS(key, NS.ds, "X509Certificate")) {
      const pem = pemFromCert(textOf(certNode));
      if (!certs.includes(pem)) certs.push(pem);
    }
  }
  if (!certs.length) {
    throw new SamlError("The realm SAML metadata did not include a signing certificate.", "CERT");
  }
  return certs;
}

function signatureAlgorithm(signature) {
  const signedInfo = firstChildNS(signature, NS.ds, "SignedInfo");
  const method = signedInfo && firstChildNS(signedInfo, NS.ds, "SignatureMethod");
  return method ? attr(method, "Algorithm") : "";
}

function digestAlgorithms(signature) {
  const signedInfo = firstChildNS(signature, NS.ds, "SignedInfo");
  if (!signedInfo) return [];
  return childrenNS(signedInfo, NS.ds, "Reference").map((reference) => {
    const digest = firstChildNS(reference, NS.ds, "DigestMethod");
    return digest ? attr(digest, "Algorithm") : "";
  });
}

function canonicalizationAlgorithm(signature) {
  const signedInfo = firstChildNS(signature, NS.ds, "SignedInfo");
  const method = signedInfo && firstChildNS(signedInfo, NS.ds, "CanonicalizationMethod");
  return method ? attr(method, "Algorithm") : "";
}

function envelopedTransforms(signature) {
  const signedInfo = firstChildNS(signature, NS.ds, "SignedInfo");
  if (!signedInfo) return false;
  const references = childrenNS(signedInfo, NS.ds, "Reference");
  if (references.length !== 1) return false;
  const transforms = firstChildNS(references[0], NS.ds, "Transforms");
  if (!transforms) return false;
  const list = childrenNS(transforms, NS.ds, "Transform").map((item) => attr(item, "Algorithm"));
  return list.includes(ENVELOPED) && list.every((item) => item === ENVELOPED || item === C14N_EXC || item === C14N_EXC_COMMENTS);
}

function verifySignature(xml, signature, certificates) {
  if (signatureAlgorithm(signature) !== SIG_ALG) {
    throw new SamlError("The SAML signature used an unexpected algorithm.", "ALG");
  }
  const digests = digestAlgorithms(signature);
  if (!digests.length || digests.some((item) => item !== DIGEST_ALG)) {
    throw new SamlError("The SAML signature used an unexpected digest.", "ALG");
  }
  const c14n = canonicalizationAlgorithm(signature);
  if (c14n !== C14N_EXC && c14n !== C14N_EXC_COMMENTS) {
    throw new SamlError("The SAML signature used an unexpected canonicalization.", "ALG");
  }
  if (!envelopedTransforms(signature)) {
    throw new SamlError("The SAML signature did not cover the assertion.", "SIGNATURE");
  }

  let lastError = null;
  for (const cert of certificates) {
    try {
      const verifier = new SignedXml({
        publicCert: cert,
        getCertFromKeyInfo: () => null,
      });
      verifier.loadSignature(signature);
      if (verifier.checkSignature(xml)) {
        const signed = verifier.getSignedReferences();
        if (!signed || !signed.length) {
          throw new SamlError("The SAML signature did not cover the assertion.", "SIGNATURE");
        }
        return signed[0];
      }
    } catch (error) {
      if (error instanceof SamlError) throw error;
      lastError = error;
    }
  }
  if (lastError && lastError instanceof SamlError) throw lastError;
  throw new SamlError("The SAML assertion signature was not valid.", "SIGNATURE");
}

function directSignature(node) {
  const signatures = childrenNS(node, NS.ds, "Signature");
  if (signatures.length > 1) {
    throw new SamlError("The SAML message had more than one signature.", "SIGNATURE");
  }
  return signatures[0] || null;
}

function attributeMap(assertion) {
  const values = {};
  for (const statement of childrenNS(assertion, NS.saml, "AttributeStatement")) {
    for (const attribute of childrenNS(statement, NS.saml, "Attribute")) {
      const name = attr(attribute, "Name") || attr(attribute, "FriendlyName");
      if (!name) continue;
      const collected = childrenNS(attribute, NS.saml, "AttributeValue").map(textOf).filter(Boolean);
      if (!collected.length) continue;
      values[name] = collected.length === 1 ? collected[0] : collected;
    }
  }
  return values;
}

function profileFromAttributes(attributes) {
  const first = typeof attributes.firstName === "string" ? attributes.firstName : "";
  const last = typeof attributes.lastName === "string" ? attributes.lastName : "";
  const composed = [first, last].filter(Boolean).join(" ");
  const name = (typeof attributes.name === "string" && attributes.name.trim()) || composed;
  const email = typeof attributes.email === "string" ? attributes.email : "";
  let role = typeof attributes.role === "string" ? attributes.role : "";
  if (!role && Array.isArray(attributes.role) && attributes.role.length === 1) role = attributes.role[0];
  let externalId = typeof attributes.external_id === "string" ? attributes.external_id : "";
  if (!externalId && Array.isArray(attributes.external_id) && attributes.external_id.length === 1) {
    externalId = attributes.external_id[0];
  }
  return { name, email, role, external_id: externalId };
}

function audienceMatches(assertion, audience) {
  const conditions = firstChildNS(assertion, NS.saml, "Conditions");
  if (!conditions) return false;
  const restrictions = childrenNS(conditions, NS.saml, "AudienceRestriction");
  if (!restrictions.length) return false;
  return restrictions.every((restriction) => {
    const audiences = childrenNS(restriction, NS.saml, "Audience").map(textOf);
    return audiences.includes(audience);
  });
}

function checkTimes(node, now, notBeforeCode, notOnOrAfterCode) {
  const notBefore = attr(node, "NotBefore");
  const notOnOrAfter = attr(node, "NotOnOrAfter");
  if (notBefore && now + SKEW_MS < parseTime(notBefore, notBeforeCode)) {
    throw new SamlError("The SAML assertion is not valid yet.", notBeforeCode);
  }
  if (notOnOrAfter && now >= parseTime(notOnOrAfter, notOnOrAfterCode) + SKEW_MS) {
    throw new SamlError("The SAML assertion has expired.", notOnOrAfterCode);
  }
}

function verifySamlResponse(encoded, options) {
  if (typeof encoded !== "string" || !encoded) {
    throw new SamlError("The SAML response was missing.", "FORMAT");
  }
  let xml;
  try {
    xml = Buffer.from(encoded, "base64").toString("utf8");
  } catch {
    throw new SamlError("The SAML response was not valid.", "FORMAT");
  }
  if (!xml.includes("<")) {
    throw new SamlError("The SAML response was not valid.", "FORMAT");
  }

  const certificates = (options.certificates || []).map((item) => {
    const value = String(item || "");
    if (value.includes("BEGIN CERTIFICATE") || value.includes("BEGIN PUBLIC KEY")) return value;
    return pemFromCert(value);
  });
  if (!certificates.length) {
    throw new SamlError("The realm SAML signing certificate was missing.", "CERT");
  }

  const doc = parseXml(xml);
  const response = doc.documentElement;
  if (response.namespaceURI !== NS.samlp || localName(response) !== "Response") {
    throw new SamlError("The SAML message was not a response.", "FORMAT");
  }

  const assertions = childrenNS(response, NS.saml, "Assertion");
  const encrypted = childrenNS(response, NS.saml, "EncryptedAssertion");
  if (encrypted.length) {
    throw new SamlError("Encrypted SAML assertions are not accepted.", "FORMAT");
  }
  if (assertions.length !== 1) {
    throw new SamlError("The SAML response did not contain one assertion.", "FORMAT");
  }
  const assertion = assertions[0];

  const assertionSignature = directSignature(assertion);
  if (!assertionSignature) {
    throw new SamlError("The SAML assertion was not signed.", "UNSIGNED");
  }
  const signedAssertionXml = verifySignature(xml, assertionSignature, certificates);
  const signedAssertionDoc = parseXml(signedAssertionXml);
  const signedAssertion = signedAssertionDoc.documentElement;
  if (localName(signedAssertion) !== "Assertion") {
    throw new SamlError("The SAML signature did not cover the assertion.", "SIGNATURE");
  }

  const responseSignature = directSignature(response);
  if (responseSignature) {
    verifySignature(xml, responseSignature, certificates);
  }

  const now = options.now == null ? Date.now() : options.now;
  const responseIssuer = textOf(firstChildNS(response, NS.saml, "Issuer"));
  const assertionIssuer = textOf(firstChildNS(signedAssertion, NS.saml, "Issuer"));
  if (responseIssuer !== options.issuer || assertionIssuer !== options.issuer) {
    throw new SamlError("The SAML issuer was not this realm.", "ISS");
  }

  const status = firstChildNS(response, NS.samlp, "Status");
  const statusCode = status && firstChildNS(status, NS.samlp, "StatusCode");
  if (!statusCode || attr(statusCode, "Value") !== STATUS_SUCCESS) {
    throw new SamlError("Keycloak did not complete the SAML sign-in.", "STATUS");
  }

  const destination = attr(response, "Destination");
  if (!destination || !options.destinations.has(destination)) {
    throw new SamlError("The SAML destination was not this app.", "DEST");
  }

  const expectedRequestId = options.inResponseTo;
  if (typeof expectedRequestId !== "string" || !expectedRequestId) {
    throw new SamlError("Sign-in could not be bound to the original request.", "IN_RESPONSE_TO");
  }
  if (attr(response, "InResponseTo") !== expectedRequestId) {
    throw new SamlError("Sign-in could not be bound to the original request.", "IN_RESPONSE_TO");
  }

  if (!audienceMatches(signedAssertion, options.audience)) {
    throw new SamlError("The SAML audience was not this app.", "AUD");
  }

  const conditions = firstChildNS(signedAssertion, NS.saml, "Conditions");
  if (!conditions) throw new SamlError("The SAML assertion was missing time bounds.", "EXP");
  if (!attr(conditions, "NotOnOrAfter")) {
    throw new SamlError("The SAML assertion was missing an expiry.", "EXP");
  }
  checkTimes(conditions, now, "NBF", "EXP");

  const subject = firstChildNS(signedAssertion, NS.saml, "Subject");
  const confirmation = subject && firstChildNS(subject, NS.saml, "SubjectConfirmation");
  if (!confirmation || attr(confirmation, "Method") !== CM_BEARER) {
    throw new SamlError("The SAML subject confirmation was not valid.", "SUBJECT");
  }
  const confirmationData = firstChildNS(confirmation, NS.saml, "SubjectConfirmationData");
  if (!confirmationData) {
    throw new SamlError("The SAML subject confirmation was not valid.", "SUBJECT");
  }
  if (attr(confirmationData, "InResponseTo") !== expectedRequestId) {
    throw new SamlError("Sign-in could not be bound to the original request.", "IN_RESPONSE_TO");
  }
  const recipient = attr(confirmationData, "Recipient");
  if (!recipient || recipient !== destination || !options.destinations.has(recipient)) {
    throw new SamlError("The SAML destination was not this app.", "DEST");
  }
  if (!attr(confirmationData, "NotOnOrAfter")) {
    throw new SamlError("The SAML assertion was missing an expiry.", "EXP");
  }
  checkTimes(confirmationData, now, "NBF", "EXP");

  const assertionId = attr(signedAssertion, "ID");
  if (!assertionId) throw new SamlError("The SAML assertion was missing an identifier.", "FORMAT");

  const profile = profileFromAttributes(attributeMap(signedAssertion));
  const expiresAt = Math.min(
    parseTime(attr(conditions, "NotOnOrAfter"), "EXP"),
    parseTime(attr(confirmationData, "NotOnOrAfter"), "EXP"),
  );

  return {
    assertionId,
    expiresAt,
    profile,
    nameId: textOf(firstChildNS(subject, NS.saml, "NameID")),
    sessionIndex: attr(firstChildNS(signedAssertion, NS.saml, "AuthnStatement"), "SessionIndex"),
  };
}

function deflateRedirect(xml) {
  return zlib.deflateRawSync(Buffer.from(xml, "utf8")).toString("base64");
}

function inflateRedirect(value) {
  return zlib.inflateRawSync(Buffer.from(value, "base64")).toString("utf8");
}

function randomId() {
  return "_" + crypto.randomBytes(16).toString("hex");
}

function authnRequestXml({ id, issueInstant, destination, acs, issuer }) {
  return (
    '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"' +
    ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"' +
    ' ID="' + id + '"' +
    ' Version="2.0"' +
    ' IssueInstant="' + issueInstant + '"' +
    ' Destination="' + destination + '"' +
    ' AssertionConsumerServiceURL="' + acs + '"' +
    ' ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">' +
    "<saml:Issuer>" + issuer + "</saml:Issuer>" +
    '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>' +
    "</samlp:AuthnRequest>"
  );
}

function logoutRequestXml({ id, issueInstant, destination, issuer, nameId, sessionIndex }) {
  let body = "<saml:Issuer>" + issuer + "</saml:Issuer>";
  if (nameId) {
    body += '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' + escapeXml(nameId) + "</saml:NameID>";
  }
  if (sessionIndex) {
    body += "<samlp:SessionIndex>" + escapeXml(sessionIndex) + "</samlp:SessionIndex>";
  }
  return (
    '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"' +
    ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"' +
    ' ID="' + id + '"' +
    ' Version="2.0"' +
    ' IssueInstant="' + issueInstant + '"' +
    ' Destination="' + destination + '">' +
    body +
    "</samlp:LogoutRequest>"
  );
}

function escapeXml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function redirectUrl(endpoint, requestXml, relayState) {
  const url = new URL(endpoint);
  url.searchParams.set("SAMLRequest", deflateRedirect(requestXml));
  if (relayState) url.searchParams.set("RelayState", relayState);
  return url.toString();
}

module.exports = {
  SKEW_MS,
  SamlError,
  certificatesFromDescriptor,
  verifySamlResponse,
  pemFromCert,
  parseXml,
  randomId,
  authnRequestXml,
  logoutRequestXml,
  redirectUrl,
  inflateRedirect,
  profileFromAttributes,
};
