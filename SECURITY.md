# Security policy

## Reporting a vulnerability

Report security vulnerabilities privately. Do not open a public GitHub issue, and do not post exploit details in discussions or pull requests.

Use GitHub private vulnerability reporting:

https://github.com/k12keyring/k12keyring/security/advisories/new

Include the version or commit, what you expected, what happened, and a way to reproduce the issue without real student, staff, or district data. Please allow time for a response before any public disclosure.

If you cannot use GitHub private reporting, contact a repository maintainer directly and mark the message as a security report.

## Supported material

Security fixes target the current `main` branch of this demo. Phase 1 is a local demonstration you run yourself. It is not a hosted service.

## Demo credentials

The synthetic users `demo.student` with password `demo-student` and `demo.staff` with password `demo-staff` are public fixtures in the `k12` realm. They can sign in to the sample school apps only. They are not admin accounts. Do not reuse those passwords anywhere else.

The Keycloak admin password is not stored in git. Set `KEYCLOAK_ADMIN_PASSWORD` in `.env`, or let a fresh container generate one and print it in the log. The admin console requires a time-based one-time password after the password check. The startup script signs in with the admin CLI on the container loopback to apply that policy. That CLI cannot show an authenticator screen, so it is not a second admin console and it is not published on its own port.

## What this demo does not claim

This local demo turns on temporary brute-force lockout, staff multi-factor sign-in, and login and admin event logging with a 30-day retention default. It still does not provide production controls such as public TLS or backups. Ports are published on the loopback interface so the admin console is not reachable from other machines.
