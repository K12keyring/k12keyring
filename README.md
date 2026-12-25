# K12Keyring

K12Keyring is an open-source identity broker for K-12 schools. This Phase 1 demo runs [Keycloak](https://www.keycloak.org/) as one local realm, with Google and Microsoft Entra as identity providers, and two sample school apps that always receive the same profile: **name**, **email**, **role**, and **external ID**. One app signs in with OpenID Connect. The other signs in with SAML 2.0.

Keycloak is an Apache-licensed identity and access management project. K12Keyring is not affiliated with the Keycloak project, Google, or Microsoft. Those names are used only to identify what this demo connects to.

The data in this repository is synthetic. There are no real students, staff, schools, or tenants here.

## 15-minute quickstart

You need Docker with Compose v2, and a browser on the same machine. Google and Entra are optional. The demo student and demo staff accounts work without them.

### 1. Create `.env` (about 2 minutes)

```bash
cp .env.example .env
```

Open `.env` and set:

| Variable | Where the value comes from |
| --- | --- |
| `KEYCLOAK_ADMIN_PASSWORD` | A password you choose. Leave it empty to have the container generate one and print it on first start. |
| `GOOGLE_CLIENT_ID` | Google Cloud → APIs & Services → Credentials → OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | Same OAuth client |
| `ENTRA_TENANT_ID` | Entra app registration → Overview → Directory (tenant) ID |
| `ENTRA_CLIENT_ID` | Entra app registration → Overview → Application (client) ID |
| `ENTRA_CLIENT_SECRET` | Entra app registration → Certificates & secrets → the secret **Value** |

`.env` stays on your machine. It is listed in `.gitignore`.

You can skip the Google and Entra values and still sign in as the demo student or demo staff. Leave the `your-...` placeholders in place until you have a client.

### 2. Register the redirect URIs (about 5 minutes, only for Google or Entra)

Create these clients yourself. This demo does not create cloud accounts.

**Google**

1. In Google Cloud, create an OAuth client ID of type **Web application**.
2. Add this authorized redirect URI exactly:

   `http://localhost:8080/realms/k12/broker/google/endpoint`

   The port is `KEYCLOAK_PORT`. It is 8080 unless you change it.
3. If the consent screen is in testing, add the Google account you will use as a test user.
4. Paste the client ID and secret into `.env`.

**Microsoft Entra**

1. Create an app registration in a tenant you control. Choose accounts in that single tenant.
2. Add a **Web** redirect URI exactly:

   `http://localhost:8080/realms/k12/broker/microsoft/endpoint`

   The port is `KEYCLOAK_PORT`. It is 8080 unless you change it.
3. Create a client secret and copy its value.
4. Paste the Directory (tenant) ID, the Application (client) ID, and the secret into `.env`.
5. The app registration needs the Microsoft Graph delegated `User.Read` permission. It is there by default. Grant admin consent if Entra prompts you.
6. Under Token configuration, add the optional ID token claim `email` if the account's email does not already appear.

Use the directory GUID in `ENTRA_TENANT_ID`. The words `common`, `organizations`, and `consumers` will not complete sign-in, because the token issuer will not match.

Do not register a real district tenant, and do not sign in with real student or staff accounts. Use a test user you control.

### 3. Start (about 1 minute, plus image download the first time)

```bash
docker compose up
```

The first start builds the sample app, pulls pinned images, imports `keycloak/realm/k12-realm.json`, and turns on admin one-time passwords. Wait until the log says `K12Keyring demo is ready.`

| What | URL |
| --- | --- |
| Sample school app (OpenID Connect) | http://localhost:3000 |
| Sample SAML school app | http://localhost:3001 |
| Sign-in pages used by the apps | http://localhost:8080 |
| Admin console, this machine only | http://127.0.0.1:8080/admin |

Compose publishes `KEYCLOAK_PORT` (8080), `SAMPLE_APP_PORT` (3000), and `SAML_APP_PORT` (3001) on `127.0.0.1` only. Another computer on the network cannot open them. Those three `.env` values are the only port settings. Troubleshooting lists what each one changes. To use the admin console on a remote demo host, tunnel it to your own loopback:

```bash
ssh -L 8080:127.0.0.1:8080 -L 3000:127.0.0.1:3000 -L 3001:127.0.0.1:3001 <user>@<demo-host>
```

Then open http://127.0.0.1:3000, http://127.0.0.1:3001, and http://127.0.0.1:8080/admin on your computer.

### 4. See the same profile (about 3 minutes)

Open http://localhost:3000.

**Demo student, no Google or Entra account required**

1. Choose **Sign in as the demo student**.
2. Username `demo.student`, password `demo-student`.
3. The app shows:

   - Name: Demo Student
   - Email: demo.student@example.com
   - Role: student
   - External ID: local:demo-student

The student account stays single-factor. Keycloak does not ask `demo.student` to enroll or enter a second factor.

**Demo staff, second factor required**

1. Choose **Sign in as the demo student** again, or open the same Keycloak sign-in page from the SAML app.
2. Username `demo.staff`, password `demo-staff`.
3. After the password, Keycloak stops on **Mobile Authenticator Setup**. Scan the QR code with an authenticator app and enter the 6-digit code. The sample apps do not receive a session until that second factor is finished.
4. Later staff sign-ins ask for the authenticator code. A staff user can also register a security key or passkey at http://localhost:8080/realms/k12/account and then use **Try another way** to choose that key instead of the authenticator app.

`demo.staff` is a synthetic local account: email `demo.staff@example.com`, role `staff`, external ID `local:demo-staff`.

**Google or Entra**

1. Choose **Sign in with Google** or **Sign in with Microsoft Entra**.
2. Finish that provider's prompt with a test account you control.
3. The app shows that account's name and email, the role `student`, and an external ID from the upstream provider.

The same demo student can also sign in at http://localhost:3001. That app uses SAML 2.0. After Keycloak posts the signed assertion, the SAML app checks the signature against the realm signing certificate, then the issuer, audience, destination, request binding, and time bounds, and shows the same four fields.

Phase 1 assigns the realm role `student` to every federated user, and copies email, given name, family name, and `external_id` into the Keycloak user. Both sample apps read one shape either way: `name`, `email`, `role`, and `external_id`. Google and Entra sign-in on the SAML app uses the same upstream identity providers. Clever is not part of this demo.

The local demo student uses the synthetic external ID `local:demo-student`. Google's stock Attribute Importer copies the UserInfo field `sub` into `external_id`. Keycloak's stock Microsoft provider reads Microsoft Graph `/me`, where the object ID is the field `id` (the same value Entra puts in the `oid` claim). The Microsoft Attribute Importer copies that `id` into `external_id`. Usernames stay the brokered email or the local `demo.student` name.

## Verified-email account linking

Google and Microsoft Entra use the realm flow `first broker login verified email` on Keycloak 26.8.2. The flow is also stored in `keycloak/realm/k12-realm.json`, and `keycloak/configure-demo.sh` recreates or repairs it on every start:

| Step | Authenticator | Requirement |
| --- | --- | --- |
| Review Profile | `idp-review-profile` | Disabled, so a complete brokered profile does not stop on a form |
| Create User If Unique | `idp-create-user-if-unique` | Alternative. Creates and links a new Keycloak user when no local account has the same email or username |
| Automatically set existing user | `idp-auto-link` | Alternative. Links the brokered identity to the existing local account |

On Keycloak 26.8.2, `idp-auto-link` links an existing account matched by email only when the identity provider reports a verified email, or when **Trust Email** is on. Trust Email skips that verified-email check, including when the provider sent `email_verified=false`. This demo leaves **Trust Email** off for Google and Microsoft Entra.

A live container check against a test OpenID Connect provider on this same Keycloak 26.8.2 build showed:

- `email_verified=true` auto-linked to the existing local account with the same email.
- `email_verified=false` did not auto-link. The first-broker-login flow stopped with **Invalid username or password**, and the local account stayed unlinked.
- Turning **Trust Email** on then allowed that same unverified email to auto-link.

Google can send `email_verified`. Keycloak's stock Microsoft provider never receives an `email_verified` claim, so an Entra sign-in whose email matches an existing Keycloak user is refused rather than linked silently. A first Entra or Google sign-in whose email is not already in the realm still creates a new user.

`idp-detect-existing-broker-user` is the stock "existing users only" authenticator. It is the wrong step here, because this demo still creates a Keycloak user on the first Google or Entra sign-in. Existing-user detection for linking is done by `idp-create-user-if-unique`, which records the matching local account for `idp-auto-link`.

### 5. Confirm admin MFA (about 3 minutes)

1. Open http://127.0.0.1:8080/admin on the same machine.
2. The admin realm is `master`. The school realm is `k12`. Sign in to `master`.
3. Username is `KEYCLOAK_ADMIN_USERNAME` (default `admin`). Password is `KEYCLOAK_ADMIN_PASSWORD`, or the generated password printed in the log.
4. After the password, Keycloak stops on **Configure OTP**. Scan the QR code with an authenticator app and enter the 6-digit code.
5. The next admin sign-in asks for the current code.

The master-realm admin account still uses its own TOTP requirement. In realm `k12`, students stay single-factor. Accounts with the `staff` role must enroll and use a second factor.

## Lockout, Event Logging, and Retention Guidance

Realm `k12` turns on Keycloak brute-force protection with temporary lockout. A student who mistypes a password is not left permanently disabled, so the mistake does not become an IT ticket.

| Setting | Demo value | Why |
| --- | --- | --- |
| Brute force protection | on | Repeated bad passwords pause sign-in |
| Permanent lockout | off | The account unlocks after the wait |
| Failures before lockout | 5 | School-friendly default |
| First wait | 60 seconds | Short pause after the fifth failure |
| Maximum wait | 900 seconds (15 minutes) | Caps how long a lockout can last |
| Failure reset window | 900 seconds | Older failures drop out of the count |
| Quick-login check | 1000 milliseconds | Two failures that close together add a short wait |
| Minimum quick-login wait | 60 seconds | Floor for that extra wait |

These values are stored in `keycloak/realm/k12-realm.json`. `keycloak/configure-demo.sh` writes them again on every start.

Login events and admin events are also on:

- `eventsEnabled: true`
- `eventsExpiration: 2592000` (30 days in this local demo)
- `eventsListeners: ["jboss-logging"]`
- `adminEventsEnabled: true`
- `adminEventsDetailsEnabled: true`

Keycloak records logins, login errors, temporary lockouts, identity-provider (broker) logins, and admin changes. Passwords and client secrets are never written to those events.

To view events in the local admin console, open http://127.0.0.1:8080/admin, switch to realm `k12`, and open the **Events** tab. Login events and admin events are listed there. The same records also go to the Keycloak container log through `jboss-logging`, so a school or district can ship the structured log stream to a SIEM. Change `eventsExpiration` in the realm, or in the admin console under **Realm settings → Events**, to match district or state retention policy. The 30-day demo value is only a local default.

## Staff multi-factor sign-in

Realm `k12` uses the browser flow `k12-browser-staff-mfa`. After the password:

- A user with the `student` role continues with no MFA prompt and no MFA enrollment.
- A user with the `staff` role must complete a second factor. The flow uses Keycloak's built-in **Condition - user role** check.
- If the staff user already enrolled a factor, Keycloak accepts either a TOTP authenticator app or a WebAuthn security key / passkey.
- If the staff user has no second factor yet, Keycloak requires authenticator-app enrollment before the sample app receives a session. After that first enrollment, the staff user can add a security key or passkey in the account console.

WebAuthn for this local demo uses relying-party ID `localhost`, so a browser on the same machine can register a key or passkey over HTTP. Google and Entra demo users still receive the `student` role, so federated sign-in stays single-factor.

Stop the demo with Ctrl+C, then:

```bash
docker compose down
```

## How a fresh start rebuilds the realm

`keycloak/realm/k12-realm.json` is the realm. On a new container, Keycloak imports it with `--import-realm` and replaces `${GOOGLE_CLIENT_ID}`, `${GOOGLE_CLIENT_SECRET}`, `${ENTRA_TENANT_ID}`, `${ENTRA_CLIENT_ID}`, and `${ENTRA_CLIENT_SECRET}` from the environment. Those values are not written back into the file.

Keycloak does not import again while that container's data still exists. `docker compose down` removes the container (there is no database volume). The next `docker compose up` imports the realm file again.

```bash
docker compose down
docker compose up
```

Changing the Dockerfile or the startup scripts needs a rebuild:

```bash
docker compose up --build
```

Images are pinned: `quay.io/keycloak/keycloak:26.8.2` and `node:24.23.0-alpine`. Nothing uses a `latest` tag.

## What is in the box

```
README.md
LICENSE
SECURITY.md
docker-compose.yml
.env.example
.gitignore
.github/workflows/ci.yml
keycloak/realm/k12-realm.json
keycloak/Dockerfile
keycloak/entrypoint.sh
keycloak/configure-demo.sh
keycloak/smoke-security.js
sample-app/
saml-app/
site/
site-README.md
```

`site/` is the not-yet-published landing page. It is not served by the local demo.

The sample app is a public OpenID Connect client using authorization code and PKCE. It has no client secret. The browser finishes the code exchange, then `sample-app/server.js` checks the ID token before any profile is shown: the signature against the realm's JWKS, the issuer, the audience, the expiry, and a required nonce. The browser keeps that sign-in only until the token's expiry and asks the server to check it again on the next load. Keycloak's built-in profile and email scopes supply the name and email. Protocol mappers copy the user attributes `school_role` and `external_id` to the `role` and `external_id` claims. Google and Entra mappers set `school_role` to `student` and grant the realm role `student`.

The SAML sample app is a SAML 2.0 service provider. It has no client secret. Keycloak signs the assertion with the realm SAML key. `saml-app/saml.js` checks that signature, then the issuer, audience, destination, `InResponseTo`, and `NotBefore` / `NotOnOrAfter`, and rejects unsigned, tampered, wrong-audience, or expired assertions. Protocol mappers emit `name`, `email`, `role`, and `external_id`.

Startup also copies the master realm browser flow to `browser-mfa`, requires the one-time-password form, and sets **Configure OTP** on the admin user until an authenticator is enrolled. The same startup script keeps realm `k12` lockout, event logging, `demo.staff`, and the staff MFA browser flow in place. The in-container admin CLI used for that setup is only on the container loopback. It is not the admin console.

## Troubleshooting

**Port 8080, 3000, or 3001 is already in use.** Stop the other process, or set `KEYCLOAK_PORT`, `SAMPLE_APP_PORT`, and `SAML_APP_PORT` in `.env`. Keep the host address `127.0.0.1` in `docker-compose.yml`. Do not publish these ports on `0.0.0.0`.

`KEYCLOAK_PORT` is the host port for Keycloak. The container still listens on 8080. That value is the only setting for the public hostname in `keycloak/entrypoint.sh` (`--hostname`), the issuer in `/config.json` read by `sample-app/public/app.js`, `connect-src` in `sample-app/server.js`, and the SAML issuer and SSO URL used by `saml-app/server.js`. `SAMPLE_APP_PORT` is the host port for the OpenID Connect sample app. The container still listens on 3000. `SAML_APP_PORT` is the host port for the SAML sample app. The container still listens on 3001. On startup the entrypoint turns those values into the exact redirect URIs, assertion consumer URLs, and logout URLs, and Keycloak imports them into realm `k12`. You do not edit `keycloak/realm/k12-realm.json`, `sample-app/public/app.js`, `sample-app/server.js`, `saml-app/server.js`, or `keycloak/entrypoint.sh` to move a port.

Recreate the containers after a port change so the realm imports again:

```bash
docker compose down
docker compose up
```

If you change `KEYCLOAK_PORT`, also change the redirect URI registered at Google and at Microsoft Entra. Use `http://localhost:<KEYCLOAK_PORT>/realms/k12/broker/google/endpoint` and `http://localhost:<KEYCLOAK_PORT>/realms/k12/broker/microsoft/endpoint`.

**Google reports `redirect_uri_mismatch`.** The authorized redirect URI has to be exactly `http://localhost:8080/realms/k12/broker/google/endpoint`. If `KEYCLOAK_PORT` is not 8080, use that port instead.

**Entra sign-in returns to an issuer error.** `ENTRA_TENANT_ID` has to be that app registration's Directory (tenant) ID. Recreate the container after changing `.env` (`docker compose down && docker compose up`) so the realm imports the new value.

**The realm ignored an edit.** Import runs only when the realm is absent. `docker compose down && docker compose up` starts clean.

**The admin console does not open from another machine.** That is intentional. Use the SSH tunnel above.

**The generated admin password scrolled away.** `docker compose logs keycloak` shows it. A new container generates a new one only when `.env` does not set `KEYCLOAK_ADMIN_PASSWORD`.

## Continuous Integration

Pull requests that target `main`, and pushes to `main`, run [`.github/workflows/ci.yml`](.github/workflows/ci.yml). The workflow needs no repository secrets.

- `unit-tests` installs the SAML app lockfile and runs `node --test` on the OpenID Connect and SAML sample-app tests with Node 24.23.0.
- `docker-smoke` copies `.env.example` to `.env`, starts the stack with `docker compose up --build -d`, and waits until Keycloak is healthy and the log contains `K12Keyring demo is ready.` It then runs `node sample-app/smoke.js` and `node saml-app/smoke.js` as `demo.student` (and checks that `demo.staff` is stopped at MFA), runs `node keycloak/smoke-security.js` for temporary lockout and event logging, checks that ports 8080, 3000, and 3001 are published on `127.0.0.1` only, and always tears the stack down with `docker compose down -v`.
- `container-scan` builds the Compose images and scans `keycloak`, `sample-app`, and `saml-app` with Trivy. The job prints HIGH and CRITICAL OS and library CVEs, ignores unfixed findings, and fails only when a CRITICAL finding has a vendor fix.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
