// Copyright 2026 K12Keyring contributors
// SPDX-License-Identifier: Apache-2.0

(function () {
  const sessionKey = "k12keyring.session";
  const txKey = "k12keyring.tx";

  let clientId = "";
  let issuer = "";
  let currentIdToken = "";

  const signedOut = document.getElementById("signed-out");
  const profile = document.getElementById("profile");
  const status = document.getElementById("status");

  function redirectUri() {
    return window.location.origin + "/";
  }

  function setStatus(message, isError) {
    status.textContent = message || "";
    status.classList.toggle("error", Boolean(isError));
  }

  function base64url(bytes) {
    let binary = "";
    bytes.forEach((value) => {
      binary += String.fromCharCode(value);
    });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function randomBytes(size) {
    const bytes = new Uint8Array(size);
    crypto.getRandomValues(bytes);
    return bytes;
  }

  async function sha256(value) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return base64url(new Uint8Array(digest));
  }

  function roleOf(claims) {
    if (typeof claims.role === "string" && claims.role) return claims.role;
    const roles = claims.realm_access && claims.realm_access.roles;
    if (Array.isArray(roles)) {
      if (roles.includes("teacher")) return "teacher";
      if (roles.includes("student")) return "student";
    }
    return "";
  }

  function nameOf(claims) {
    if (typeof claims.name === "string" && claims.name.trim()) return claims.name.trim();
    return [claims.given_name, claims.family_name].filter(Boolean).join(" ");
  }

  function sourceOf(claims) {
    if (claims.identity_provider === "google") return "Google";
    if (claims.identity_provider === "microsoft") return "Microsoft Entra";
    return "Demo student account";
  }

  function showProfile(claims) {
    const shown = {
      name: nameOf(claims),
      email: typeof claims.email === "string" ? claims.email : "",
      role: roleOf(claims),
      external_id: typeof claims.external_id === "string" ? claims.external_id : "",
      identity_provider: claims.identity_provider || "",
    };
    document.getElementById("profile-source").textContent = "Signed in with " + sourceOf(claims);
    document.getElementById("profile-name").textContent = shown.name || "Not provided";
    document.getElementById("profile-email").textContent = shown.email || "Not provided";
    document.getElementById("profile-role").textContent = shown.role || "Not provided";
    document.getElementById("profile-external-id").textContent = shown.external_id || "Not provided";
    document.getElementById("profile-claims").textContent = JSON.stringify(shown, null, 2);
    signedOut.hidden = true;
    profile.hidden = false;
    const missing = ["name", "email", "role", "external_id"].filter((field) => !shown[field]);
    setStatus(missing.length ? "The profile is missing: " + missing.join(", ") + "." : "", missing.length > 0);
  }

  function showSignedOut() {
    signedOut.hidden = false;
    profile.hidden = true;
  }

  function dropSession(message) {
    sessionStorage.removeItem(sessionKey);
    currentIdToken = "";
    showSignedOut();
    if (message) setStatus(message, true);
  }

  async function loadConfig() {
    const response = await fetch("/config.json", { cache: "no-store" });
    if (!response.ok) throw new Error("The sample app could not load its Keycloak address.");
    const config = await response.json();
    if (!config || typeof config.issuer !== "string" || !config.issuer || typeof config.clientId !== "string" || !config.clientId) {
      throw new Error("The sample app could not load its Keycloak address.");
    }
    issuer = config.issuer;
    clientId = config.clientId;
  }

  async function signIn(idp) {
    setStatus("");
    if (!issuer || !clientId) {
      setStatus("The sample app could not load its Keycloak address.", true);
      return;
    }
    const verifier = base64url(randomBytes(32));
    const state = base64url(randomBytes(16));
    const nonce = base64url(randomBytes(16));
    sessionStorage.setItem(txKey, JSON.stringify({ verifier, state, nonce }));
    const url = new URL(issuer + "/protocol/openid-connect/auth");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("redirect_uri", redirectUri());
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "openid profile email");
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", await sha256(verifier));
    url.searchParams.set("code_challenge_method", "S256");
    if (idp) url.searchParams.set("kc_idp_hint", idp);
    window.location.assign(url.toString());
  }

  async function exchangeCode(code, tx) {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code: code,
      redirect_uri: redirectUri(),
      code_verifier: tx.verifier,
    });
    const response = await fetch(issuer + "/protocol/openid-connect/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body,
    });
    if (!response.ok) {
      throw new Error("Keycloak rejected the sign-in code.");
    }
    return response.json();
  }

  async function openSession(idToken, nonce) {
    const response = await fetch("/session", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ idToken: idToken, nonce: nonce }),
    });
    let result = {};
    try {
      result = await response.json();
    } catch {
      result = {};
    }
    if (!response.ok || typeof result.expiresAt !== "number" || !result.claims || typeof result.claims !== "object") {
      throw new Error(typeof result.error === "string" ? result.error : "Sign-in could not be verified.");
    }
    if (result.expiresAt <= Date.now()) {
      throw new Error("The ID token has expired.");
    }
    currentIdToken = idToken;
    sessionStorage.setItem(sessionKey, JSON.stringify({
      idToken: idToken,
      nonce: nonce,
      expiresAt: result.expiresAt,
    }));
    showProfile(result.claims);
  }

  function readSession() {
    try {
      const saved = JSON.parse(sessionStorage.getItem(sessionKey) || "null");
      if (!saved || typeof saved.idToken !== "string" || !saved.idToken || typeof saved.nonce !== "string" || !saved.nonce || typeof saved.expiresAt !== "number") {
        return null;
      }
      return saved;
    } catch {
      return null;
    }
  }

  function signOut(idToken) {
    sessionStorage.removeItem(sessionKey);
    sessionStorage.removeItem(txKey);
    const url = new URL(issuer + "/protocol/openid-connect/logout");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("post_logout_redirect_uri", redirectUri());
    if (idToken) url.searchParams.set("id_token_hint", idToken);
    window.location.assign(url.toString());
  }

  document.getElementById("signin-google").addEventListener("click", () => signIn("google"));
  document.getElementById("signin-microsoft").addEventListener("click", () => signIn("microsoft"));
  document.getElementById("signin-demo").addEventListener("click", () => signIn(""));

  document.getElementById("signout").addEventListener("click", () => signOut(currentIdToken));

  async function start() {
    try {
      await loadConfig();
    } catch (error) {
      showSignedOut();
      setStatus(error.message || "The sample app could not load its Keycloak address.", true);
      return;
    }

    const params = new URLSearchParams(window.location.search);
    if (params.get("error")) {
      showSignedOut();
      setStatus(params.get("error_description") || "Sign-in was cancelled.", true);
      window.history.replaceState({}, "", redirectUri());
      return;
    }

    const code = params.get("code");
    if (code) {
      signedOut.hidden = true;
      setStatus("Signing in…");
      let tx = null;
      try {
        tx = JSON.parse(sessionStorage.getItem(txKey) || "null");
      } catch {
        tx = null;
      }
      sessionStorage.removeItem(txKey);
      if (!tx || tx.state !== params.get("state") || typeof tx.nonce !== "string" || !tx.nonce) {
        showSignedOut();
        setStatus("Sign-in could not be verified. Start again.", true);
        window.history.replaceState({}, "", redirectUri());
        return;
      }
      try {
        const tokens = await exchangeCode(code, tx);
        if (typeof tokens.id_token !== "string" || !tokens.id_token) {
          throw new Error("Sign-in could not be verified.");
        }
        window.history.replaceState({}, "", redirectUri());
        await openSession(tokens.id_token, tx.nonce);
      } catch (error) {
        dropSession(error.message || "Sign-in failed.");
        window.history.replaceState({}, "", redirectUri());
      }
      return;
    }

    const saved = readSession();
    if (!saved) {
      sessionStorage.removeItem(sessionKey);
      showSignedOut();
      return;
    }
    if (saved.expiresAt <= Date.now()) {
      dropSession("Your sign-in expired. Sign in again.");
      return;
    }
    setStatus("Checking your sign-in…");
    try {
      await openSession(saved.idToken, saved.nonce);
    } catch (error) {
      const expired = /expired/i.test(error.message || "");
      dropSession(expired ? "Your sign-in expired. Sign in again." : (error.message || "Sign-in could not be verified."));
    }
  }

  start();
})();
