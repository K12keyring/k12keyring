#!/bin/bash
# Copyright 2026 K12Keyring contributors
# SPDX-License-Identifier: Apache-2.0
#
# Idempotent demo setup that a realm file cannot apply to the built-in master
# realm: require TOTP before the admin console opens, and make sure Google and
# Entra users receive the same name, email, role, and external ID profile.
# Also keeps the Keycloak 26.8.2 verified-email first-broker-login flow in place.

set -euo pipefail

ADMIN_USER="${1:-admin}"
BROKER_FLOW="first broker login verified email"
BROKER_FLOW_PATH="first%20broker%20login%20verified%20email"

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
    --format csv --noquotes --fields id,providerId,displayName,requirement,level
}

execution_requirement() {
  local csv="$1"
  local provider="$2"
  local line id row_provider display requirement level
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" == id,* ]] && continue
    IFS=, read -r id row_provider display requirement level <<<"${line}"
    if [[ "${row_provider}" == "${provider}" ]]; then
      printf '%s' "${requirement}"
      return 0
    fi
  done <<<"${csv}"
  return 1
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
    IFS=, read -r id row_provider display requirement level <<<"${line}"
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

ensure_execution() {
  local realm="$1"
  local flow_path="$2"
  local provider="$3"
  local csv id
  csv="$(execution_csv "${realm}" "${flow_path}")"
  id="$(execution_id "${csv}" "${provider}" || true)"
  if [[ -n "${id}" ]]; then
    printf '%s' "${id}"
    return 0
  fi
  kcadm create "authentication/flows/${flow_path}/executions/execution" -r "${realm}" -s "provider=${provider}" >/dev/null
  csv="$(execution_csv "${realm}" "${flow_path}")"
  id="$(execution_id "${csv}" "${provider}" || true)"
  if [[ -z "${id}" ]]; then
    echo "K12Keyring: could not add ${provider} to ${flow_path}" >&2
    printf '%s\n' "${csv}" >&2
    exit 1
  fi
  printf '%s' "${id}"
}

echo "K12Keyring: requiring TOTP on the master realm browser flow"
if ! kcadm get authentication/flows -r master --format csv --noquotes --fields alias \
  | grep -x browser-mfa >/dev/null; then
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

echo "K12Keyring: ensuring the verified-email first broker login flow in realm k12"
if ! kcadm get authentication/flows -r k12 --format csv --noquotes --fields alias \
  | grep -x "${BROKER_FLOW}" >/dev/null; then
  kcadm create authentication/flows -r k12 \
    -s "alias=${BROKER_FLOW}" \
    -s providerId=basic-flow \
    -s topLevel=true \
    -s builtIn=false \
    -s 'description=Skip the profile form. Create a new user when the brokered identity is unique. Auto-link an existing user only when Keycloak 26.8.2 treats the brokered email as verified.' >/dev/null
fi

review_id="$(ensure_execution k12 "${BROKER_FLOW_PATH}" idp-review-profile)"
create_id="$(ensure_execution k12 "${BROKER_FLOW_PATH}" idp-create-user-if-unique)"
autolink_id="$(ensure_execution k12 "${BROKER_FLOW_PATH}" idp-auto-link)"
require_execution k12 "${BROKER_FLOW_PATH}" "${review_id}" DISABLED
require_execution k12 "${BROKER_FLOW_PATH}" "${create_id}" ALTERNATIVE
require_execution k12 "${BROKER_FLOW_PATH}" "${autolink_id}" ALTERNATIVE

kcadm update realms/k12 -s "firstBrokerLoginFlow=${BROKER_FLOW}"

broker_csv="$(execution_csv k12 "${BROKER_FLOW_PATH}")"
review_id="$(execution_id "${broker_csv}" idp-review-profile || true)"
create_id="$(execution_id "${broker_csv}" idp-create-user-if-unique || true)"
autolink_id="$(execution_id "${broker_csv}" idp-auto-link || true)"
if [[ -z "${review_id}" || -z "${create_id}" || -z "${autolink_id}" ]]; then
  echo "K12Keyring: verified-email first broker login flow is missing a required step" >&2
  printf '%s\n' "${broker_csv}" >&2
  exit 1
fi
if [[ "$(execution_requirement "${broker_csv}" idp-review-profile || true)" != "DISABLED" ]]; then
  echo "K12Keyring: review-profile must stay disabled on ${BROKER_FLOW}" >&2
  exit 1
fi
if [[ "$(execution_requirement "${broker_csv}" idp-create-user-if-unique || true)" != "ALTERNATIVE" ]]; then
  echo "K12Keyring: create-user-if-unique must stay alternative on ${BROKER_FLOW}" >&2
  exit 1
fi
if [[ "$(execution_requirement "${broker_csv}" idp-auto-link || true)" != "ALTERNATIVE" ]]; then
  echo "K12Keyring: auto-link must stay alternative on ${BROKER_FLOW}" >&2
  exit 1
fi

mapper_names() {
  local alias="$1"
  kcadm get "identity-provider/instances/${alias}/mappers" -r k12 \
    --format csv --noquotes --fields name
}

mapper_exists() {
  local names="$1"
  local name="$2"
  printf '%s\n' "${names}" | grep -x "${name}" >/dev/null
}

ensure_mapper() {
  local alias="$1"
  local name="$2"
  local body="$3"
  local names="$4"
  if mapper_exists "${names}" "${name}"; then
    return 0
  fi
  printf '%s\n' "${body}" | kcadm create "identity-provider/instances/${alias}/mappers" -r k12 -f - >/dev/null
}

attribute_mapper() {
  local alias="$1"
  local name="$2"
  local claim="$3"
  local attribute="$4"
  local names="$5"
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
)" "${names}"
}

social_attribute_mapper() {
  local alias="$1"
  local name="$2"
  local mapper="$3"
  local field="$4"
  local attribute="$5"
  local names="$6"
  ensure_mapper "${alias}" "${name}" "$(cat <<EOF
{
  "name": "${name}",
  "identityProviderAlias": "${alias}",
  "identityProviderMapper": "${mapper}",
  "config": {
    "syncMode": "FORCE",
    "jsonField": "${field}",
    "userAttribute": "${attribute}"
  }
}
EOF
)" "${names}"
}

role_mappers() {
  local alias="$1"
  local prefix="$2"
  local names="$3"
  attribute_mapper "${alias}" "${prefix}-email" email email "${names}"
  attribute_mapper "${alias}" "${prefix}-given-name" given_name firstName "${names}"
  attribute_mapper "${alias}" "${prefix}-family-name" family_name lastName "${names}"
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
)" "${names}"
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
)" "${names}"
}

client_uuid() {
  local client_id="$1"
  kcadm get clients -r k12 -q "clientId=${client_id}" \
    --format csv --noquotes --fields id,clientId \
    | while IFS=, read -r id row_client; do
        if [[ "${row_client}" == "${client_id}" ]]; then
          printf '%s' "${id}"
          break
        fi
      done
}

protocol_mapper_exists() {
  local uuid="$1"
  local name="$2"
  kcadm get "clients/${uuid}/protocol-mappers/models" -r k12 \
    --format csv --noquotes --fields name \
    | grep -x "${name}" >/dev/null
}

ensure_protocol_mapper() {
  local client_id="$1"
  local name="$2"
  local body="$3"
  local uuid
  uuid="$(client_uuid "${client_id}")"
  if [[ -z "${uuid}" ]]; then
    echo "K12Keyring: client ${client_id} was not imported" >&2
    exit 1
  fi
  if protocol_mapper_exists "${uuid}" "${name}"; then
    return 0
  fi
  printf '%s\n' "${body}" | kcadm create "clients/${uuid}/protocol-mappers/models" -r k12 -f - >/dev/null
}

for alias in google microsoft; do
  client_id="$(kcadm get "identity-provider/instances/${alias}" -r k12 --fields 'config(clientId)' \
    | sed -n 's/.*"clientId"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | sed -n '1p')"
  if [[ -z "${client_id}" || "${client_id}" == *'${'* ]]; then
    echo "K12Keyring: ${alias} client id was not substituted from the environment" >&2
    exit 1
  fi
  kcadm update "identity-provider/instances/${alias}" -r k12 \
    -s trustEmail=false \
    -s "firstBrokerLoginFlowAlias=${BROKER_FLOW}"
done

google_mappers="$(mapper_names google)"
microsoft_mappers="$(mapper_names microsoft)"
role_mappers google google "${google_mappers}"
role_mappers microsoft entra "${microsoft_mappers}"
social_attribute_mapper google google-external-id google-user-attribute-mapper sub external_id "${google_mappers}"
social_attribute_mapper microsoft entra-external-id microsoft-user-attribute-mapper id external_id "${microsoft_mappers}"

ensure_protocol_mapper sample-school-app external-id "$(cat <<'EOF'
{
  "name": "external-id",
  "protocol": "openid-connect",
  "protocolMapper": "oidc-usermodel-attribute-mapper",
  "consentRequired": false,
  "config": {
    "user.attribute": "external_id",
    "claim.name": "external_id",
    "jsonType.label": "String",
    "id.token.claim": "true",
    "access.token.claim": "true",
    "userinfo.token.claim": "true",
    "introspection.token.claim": "true",
    "multivalued": "false",
    "aggregate.attrs": "false"
  }
}
EOF
)"

ensure_protocol_mapper sample-school-app-saml external_id "$(cat <<'EOF'
{
  "name": "external_id",
  "protocol": "saml",
  "protocolMapper": "saml-user-attribute-mapper",
  "consentRequired": false,
  "config": {
    "user.attribute": "external_id",
    "attribute.name": "external_id",
    "friendly.name": "external_id",
    "attribute.nameformat": "Basic"
  }
}
EOF
)"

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

kcadm update "users/${demo_id}" -r k12 \
  -s 'firstName=Demo' \
  -s 'lastName=Student' \
  -s 'email=demo.student@example.com' \
  -s 'emailVerified=true' \
  -s 'attributes.school_role=["student"]' \
  -s 'attributes.name=["Demo Student"]' \
  -s 'attributes.external_id=["local:demo-student"]'

# Keycloak 26.8.2 admin user GET does not echo unmanaged attributes, even when
# they are stored. The live smoke scripts check that demo.student tokens and
# assertions carry external_id=local:demo-student.

echo "K12Keyring: admin browser flow is browser-mfa, verified-email broker linking is on, and profile mappers are present"
