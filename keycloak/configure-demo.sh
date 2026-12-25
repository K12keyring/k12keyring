#!/bin/bash
# Copyright 2026 K12Keyring contributors
# SPDX-License-Identifier: Apache-2.0
#
# Idempotent demo setup that a realm file cannot apply to the built-in master
# realm: require TOTP before the admin console opens, and make sure Google and
# Entra users receive the same name, email, and role profile.

set -euo pipefail

ADMIN_USER="${1:-admin}"

kcadm() {
  local command="$1"
  shift
  /opt/keycloak/bin/kcadm.sh "${command}" --config /tmp/kcadm.config "$@"
}

require_execution() {
  local realm="$1"
  local flow="$2"
  local id="$3"
  local requirement="$4"
  printf '{"id":"%s","requirement":"%s"}\n' "${id}" "${requirement}" \
    | kcadm update "authentication/flows/${flow}/executions" -r "${realm}" -n -f -
}

execution_csv() {
  local realm="$1"
  local flow="$2"
  kcadm get "authentication/flows/${flow}/executions" -r "${realm}" \
    --format csv --noquotes --fields id,providerId,displayName,level
}

# First id whose providerId matches. Optional display suffix must already have been seen.
execution_id() {
  local csv="$1"
  local provider="$2"
  local after_display="${3:-}"
  local seen=0
  local line id row_provider display level
  if [[ -z "${after_display}" ]]; then
    seen=1
  fi
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" == id,* ]] && continue
    IFS=, read -r id row_provider display level <<<"${line}"
    if [[ "${seen}" -eq 0 ]]; then
      if [[ "${display}" == *"${after_display}" ]]; then
        seen=1
      fi
      continue
    fi
    if [[ "${row_provider}" == "${provider}" ]]; then
      printf '%s' "${id}"
      return 0
    fi
  done <<<"${csv}"
  return 1
}

echo "K12Keyring: requiring TOTP on the master realm browser flow"
if ! kcadm get authentication/flows/browser-mfa -r master >/dev/null 2>&1; then
  kcadm create authentication/flows/browser/copy -r master -s newName=browser-mfa >/dev/null
fi

master_csv="$(execution_csv master browser-mfa)"
cond_id="$(execution_id "${master_csv}" conditional-user-configured "Conditional 2FA" \
  || execution_id "${master_csv}" conditional-user-configured "Conditional OTP" \
  || true)"
otp_id="$(execution_id "${master_csv}" auth-otp-form || true)"
if [[ -z "${cond_id}" || -z "${otp_id}" ]]; then
  echo "K12Keyring: could not find the conditional OTP steps in browser-mfa" >&2
  printf '%s\n' "${master_csv}" >&2
  exit 1
fi
require_execution master browser-mfa "${cond_id}" DISABLED
require_execution master browser-mfa "${otp_id}" REQUIRED

kcadm update realms/master \
  -s browserFlow=browser-mfa \
  -s otpPolicyType=totp \
  -s otpPolicyAlgorithm=HmacSHA1 \
  -s otpPolicyDigits=6 \
  -s otpPolicyPeriod=30 \
  -s otpPolicyLookAheadWindow=1 \
  -s otpPolicyCodeReusable=false

admin_id="$(kcadm get users -r master -q "username=${ADMIN_USER}" \
  --format csv --noquotes --fields id,username \
  | while IFS=, read -r id username; do
      if [[ "${username}" == "${ADMIN_USER}" ]]; then
        printf '%s' "${id}"
        break
      fi
    done)"
if [[ -z "${admin_id}" ]]; then
  echo "K12Keyring: admin user ${ADMIN_USER} was not found in the master realm" >&2
  exit 1
fi

if ! kcadm get "users/${admin_id}/credentials" -r master --format csv --noquotes --fields type \
  | grep -x otp >/dev/null; then
  kcadm update "users/${admin_id}" -r master -s 'requiredActions=["CONFIGURE_TOTP"]'
fi

echo "K12Keyring: skipping the first-login profile form in realm k12"
broker_csv="$(execution_csv k12 "first%20broker%20login")"
review_id="$(execution_id "${broker_csv}" idp-review-profile || true)"
if [[ -z "${review_id}" ]]; then
  echo "K12Keyring: could not find the review-profile step" >&2
  printf '%s\n' "${broker_csv}" >&2
  exit 1
fi
require_execution k12 "first%20broker%20login" "${review_id}" DISABLED

mapper_exists() {
  local alias="$1"
  local name="$2"
  kcadm get "identity-provider/instances/${alias}/mappers" -r k12 \
    --format csv --noquotes --fields name \
    | grep -x "${name}" >/dev/null
}

ensure_mapper() {
  local alias="$1"
  local name="$2"
  local body="$3"
  if mapper_exists "${alias}" "${name}"; then
    return 0
  fi
  printf '%s\n' "${body}" | kcadm create "identity-provider/instances/${alias}/mappers" -r k12 -f - >/dev/null
}

attribute_mapper() {
  local alias="$1"
  local name="$2"
  local claim="$3"
  local attribute="$4"
  ensure_mapper "${alias}" "${name}" "$(cat <<EOF
{
  "name": "${name}",
  "identityProviderAlias": "${alias}",
  "identityProviderMapper": "oidc-user-attribute-idp-mapper",
  "config": {
    "syncMode": "FORCE",
    "claim": "${claim}",
    "user.attribute": "${attribute}"
  }
}
EOF
)"
}

role_mappers() {
  local alias="$1"
  local prefix="$2"
  attribute_mapper "${alias}" "${prefix}-email" email email
  attribute_mapper "${alias}" "${prefix}-given-name" given_name firstName
  attribute_mapper "${alias}" "${prefix}-family-name" family_name lastName
  ensure_mapper "${alias}" "${prefix}-school-role" "$(cat <<EOF
{
  "name": "${prefix}-school-role",
  "identityProviderAlias": "${alias}",
  "identityProviderMapper": "hardcoded-attribute-idp-mapper",
  "config": {
    "syncMode": "FORCE",
    "attribute": "school_role",
    "attribute.value": "student"
  }
}
EOF
)"
  ensure_mapper "${alias}" "${prefix}-student-role" "$(cat <<EOF
{
  "name": "${prefix}-student-role",
  "identityProviderAlias": "${alias}",
  "identityProviderMapper": "oidc-hardcoded-role-idp-mapper",
  "config": {
    "syncMode": "FORCE",
    "role": "student"
  }
}
EOF
)"
}

for alias in google microsoft; do
  client_id="$(kcadm get "identity-provider/instances/${alias}" -r k12 --fields 'config(clientId)' \
    | sed -n 's/.*"clientId"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | sed -n '1p')"
  if [[ -z "${client_id}" || "${client_id}" == *'${'* ]]; then
    echo "K12Keyring: ${alias} client id was not substituted from the environment" >&2
    exit 1
  fi
done

role_mappers google google
role_mappers microsoft entra

kcadm set-password -r k12 --username demo.student --new-password 'demo-student' >/dev/null

if ! kcadm get-roles -r k12 --uusername demo.student \
  | grep -E '"name"[[:space:]]*:[[:space:]]*"student"' >/dev/null; then
  kcadm add-roles -r k12 --uusername demo.student --rolename student >/dev/null
fi

demo_id="$(kcadm get users -r k12 -q username=demo.student \
  --format csv --noquotes --fields id,username \
  | while IFS=, read -r id username; do
      if [[ "${username}" == "demo.student" ]]; then
        printf '%s' "${id}"
        break
      fi
    done)"
if [[ -z "${demo_id}" ]]; then
  echo "K12Keyring: demo.student was not imported" >&2
  exit 1
fi

if ! kcadm get "users/${demo_id}" -r k12 --fields 'attributes(school_role)' \
  | grep -E '"school_role"' >/dev/null; then
  kcadm update "users/${demo_id}" -r k12 \
    -s 'firstName=Demo' \
    -s 'lastName=Student' \
    -s 'email=demo.student@example.com' \
    -s 'emailVerified=true' \
    -s 'attributes.school_role=["student"]' \
    -s 'attributes.name=["Demo Student"]'
fi

echo "K12Keyring: admin browser flow is browser-mfa and broker profile mappers are present"
