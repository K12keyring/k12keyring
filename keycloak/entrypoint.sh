#!/bin/bash
# Copyright 2026 K12Keyring contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

export HOME=/opt/keycloak
ADMIN_USER="${KEYCLOAK_ADMIN_USERNAME:-admin}"
PASS_FILE=/opt/keycloak/data/demo-admin.password
READY_FILE=/tmp/k12keyring-ready
kc_pid=""

cleanup() {
  if [[ -n "${kc_pid}" ]] && kill -0 "${kc_pid}" 2>/dev/null; then
    kill -TERM "${kc_pid}" 2>/dev/null || true
    wait "${kc_pid}" 2>/dev/null || true
  fi
}
trap cleanup TERM INT

generate_password() {
  local chars='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
  local i password=""
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24; do
    password+="${chars:RANDOM%${#chars}:1}"
  done
  printf '%s' "${password}"
}

if [[ -f "${PASS_FILE}" ]]; then
  ADMIN_PASSWORD="$(<"${PASS_FILE}")"
  if [[ -n "${KEYCLOAK_ADMIN_PASSWORD:-}" && "${KEYCLOAK_ADMIN_PASSWORD}" != "${ADMIN_PASSWORD}" ]]; then
    echo "K12Keyring: this container already has an admin password. The .env value was not applied."
    echo "K12Keyring: run 'docker compose down' and start again to bootstrap with the new password."
  fi
  GENERATED=0
else
  if [[ -n "${KEYCLOAK_ADMIN_PASSWORD:-}" ]]; then
    ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD}"
    GENERATED=0
  else
    ADMIN_PASSWORD="$(generate_password)"
    GENERATED=1
  fi
  umask 077
  printf '%s' "${ADMIN_PASSWORD}" >"${PASS_FILE}"
fi

export KC_BOOTSTRAP_ADMIN_USERNAME="${ADMIN_USER}"
export KC_BOOTSTRAP_ADMIN_PASSWORD="${ADMIN_PASSWORD}"

# KEYCLOAK_PORT and SAMPLE_APP_PORT are the published host ports. Keycloak
# still listens on 8080 inside the container; the admin CLI below uses that
# in-container port. The hostname and the realm redirect URIs use the host ports.
require_port() {
  local name="$1"
  local value="$2"
  local number
  if [[ ! "${value}" =~ ^[0-9]+$ ]]; then
    echo "K12Keyring: ${name} must be a TCP port from 1 to 65535" >&2
    exit 1
  fi
  number=$((10#${value}))
  if (( number < 1 || number > 65535 )); then
    echo "K12Keyring: ${name} must be a TCP port from 1 to 65535" >&2
    exit 1
  fi
  printf -v "${name}" '%s' "${number}"
}

require_port KEYCLOAK_PORT "${KEYCLOAK_PORT:-8080}"
require_port SAMPLE_APP_PORT "${SAMPLE_APP_PORT:-3000}"
require_port SAML_APP_PORT "${SAML_APP_PORT:-3001}"
export KEYCLOAK_PORT SAMPLE_APP_PORT SAML_APP_PORT
export SAMPLE_APP_ORIGIN_LOCALHOST="http://localhost:${SAMPLE_APP_PORT}"
export SAMPLE_APP_ORIGIN_LOOPBACK="http://127.0.0.1:${SAMPLE_APP_PORT}"
export SAMPLE_APP_REDIRECT_LOCALHOST="${SAMPLE_APP_ORIGIN_LOCALHOST}/"
export SAMPLE_APP_REDIRECT_LOOPBACK="${SAMPLE_APP_ORIGIN_LOOPBACK}/"
export SAMPLE_APP_POST_LOGOUT_URIS="${SAMPLE_APP_REDIRECT_LOCALHOST}##${SAMPLE_APP_REDIRECT_LOOPBACK}"
export SAML_APP_ORIGIN_LOCALHOST="http://localhost:${SAML_APP_PORT}"
export SAML_APP_ORIGIN_LOOPBACK="http://127.0.0.1:${SAML_APP_PORT}"
export SAML_APP_ACS_LOCALHOST="${SAML_APP_ORIGIN_LOCALHOST}/saml/acs"
export SAML_APP_ACS_LOOPBACK="${SAML_APP_ORIGIN_LOOPBACK}/saml/acs"
export SAML_APP_SLO_LOCALHOST="${SAML_APP_ORIGIN_LOCALHOST}/saml/logout"
export SAML_APP_SLO_LOOPBACK="${SAML_APP_ORIGIN_LOOPBACK}/saml/logout"

echo "K12Keyring: starting Keycloak and importing realm k12 from /opt/keycloak/data/import"
/opt/keycloak/bin/kc.sh start-dev \
  --import-realm \
  --http-enabled=true \
  --http-host=0.0.0.0 \
  --http-port=8080 \
  --hostname="http://localhost:${KEYCLOAK_PORT}" \
  --hostname-strict=false &
kc_pid=$!

echo "K12Keyring: waiting for Keycloak to accept admin sign-in"
ready=0
for _ in $(seq 1 90); do
  if ! kill -0 "${kc_pid}" 2>/dev/null; then
    echo "K12Keyring: Keycloak exited during startup" >&2
    wait "${kc_pid}" || true
    exit 1
  fi
  if /opt/keycloak/bin/kcadm.sh config credentials \
      --config /tmp/kcadm.config \
      --server http://127.0.0.1:8080 \
      --realm master \
      --user "${ADMIN_USER}" \
      --password "${ADMIN_PASSWORD}" >/tmp/kcadm-login.err 2>&1; then
    ready=1
    break
  fi
  sleep 3
done

if [[ "${ready}" != "1" ]]; then
  echo "K12Keyring: timed out waiting for Keycloak" >&2
  tail -n 40 /tmp/kcadm-login.err >&2 || true
  cleanup
  exit 1
fi

echo "K12Keyring: configuring admin MFA and identity-provider profile mapping"
if ! bash /opt/keycloak/configure-demo.sh "${ADMIN_USER}"; then
  echo "K12Keyring: demo configuration failed" >&2
  cleanup
  exit 1
fi

touch "${READY_FILE}"
echo "K12Keyring demo is ready."
echo "Sample school app:    http://localhost:${SAMPLE_APP_PORT}"
echo "SAML sample app:      http://localhost:${SAML_APP_PORT}"
echo "Admin console (local): http://127.0.0.1:${KEYCLOAK_PORT}/admin"
echo "Google redirect URI:   http://localhost:${KEYCLOAK_PORT}/realms/k12/broker/google/endpoint"
echo "Entra redirect URI:    http://localhost:${KEYCLOAK_PORT}/realms/k12/broker/microsoft/endpoint"
if [[ "${GENERATED}" == "1" ]]; then
  echo "Generated admin username: ${ADMIN_USER}"
  echo "Generated admin password: ${ADMIN_PASSWORD}"
  echo "This password exists only in this container. Set KEYCLOAK_ADMIN_PASSWORD in .env before the next fresh start if you want to choose it."
else
  echo "Admin username: ${ADMIN_USER}"
  echo "Admin password: value of KEYCLOAK_ADMIN_PASSWORD from the environment used on first start."
fi

wait "${kc_pid}"
