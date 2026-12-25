#!/bin/bash
# Copyright 2026 K12Keyring contributors
# SPDX-License-Identifier: Apache-2.0
#
# Idempotent demo setup that a realm file cannot apply to the built-in master
# realm: require TOTP before the admin console opens, and make sure Google and
# Entra users receive the same name, email, role, and external ID profile.
# Also keeps the Keycloak 26.8.2 verified-email first-broker-login flow in place,
# school-friendly brute-force lockout, login and admin event logging, and the
# staff-only second-factor browser flow.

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

echo "K12Keyring: enforcing lockout, event logging, staff MFA, and the demo.staff account"

if ! kcadm get roles/staff -r k12 >/dev/null 2>&1; then
  kcadm create roles -r k12 -s name=staff \
    -s 'description=Synthetic staff role. Browser sign-in requires a second factor: an authenticator app, security key, or passkey.' >/dev/null
fi

staff_id="$(kcadm get users -r k12 -q username=demo.staff \
  --format csv --noquotes --fields id,username \
  | while IFS=, read -r id username; do
      if [[ "${username}" == "demo.staff" ]]; then
        printf '%s' "${id}"
        break
      fi
    done)"
if [[ -z "${staff_id}" ]]; then
  kcadm create users -r k12 \
    -s username=demo.staff \
    -s enabled=true \
    -s emailVerified=true \
    -s firstName=Demo \
    -s lastName=Staff \
    -s email=demo.staff@example.com >/dev/null
  staff_id="$(kcadm get users -r k12 -q username=demo.staff \
    --format csv --noquotes --fields id,username \
    | while IFS=, read -r id username; do
        if [[ "${username}" == "demo.staff" ]]; then
          printf '%s' "${id}"
          break
        fi
      done)"
fi
if [[ -z "${staff_id}" ]]; then
  echo "K12Keyring: demo.staff could not be created" >&2
  exit 1
fi

kcadm update "users/${staff_id}" -r k12 \
  -s 'firstName=Demo' \
  -s 'lastName=Staff' \
  -s 'email=demo.staff@example.com' \
  -s 'emailVerified=true' \
  -s 'enabled=true' \
  -s 'attributes.school_role=["staff"]' \
  -s 'attributes.name=["Demo Staff"]' \
  -s 'attributes.external_id=["local:demo-staff"]'
kcadm set-password -r k12 --username demo.staff --new-password 'demo-staff' >/dev/null
if ! kcadm get-roles -r k12 --uusername demo.staff \
  | grep -E '"name"[[:space:]]*:[[:space:]]*"staff"' >/dev/null; then
  kcadm add-roles -r k12 --uusername demo.staff --rolename staff >/dev/null
fi

kc_origin="http://localhost:${KEYCLOAK_PORT:-8080}"
kcadm update realms/k12 \
  -s bruteForceProtected=true \
  -s permanentLockout=false \
  -s failureFactor=5 \
  -s waitIncrementSeconds=60 \
  -s maxFailureWaitSeconds=900 \
  -s maxDeltaTimeSeconds=900 \
  -s quickLoginCheckMilliSeconds=1000 \
  -s minimumQuickLoginWaitSeconds=60 \
  -s eventsEnabled=true \
  -s eventsExpiration=2592000 \
  -s 'eventsListeners=["jboss-logging"]' \
  -s adminEventsEnabled=true \
  -s adminEventsDetailsEnabled=true \
  -s otpPolicyType=totp \
  -s otpPolicyAlgorithm=HmacSHA1 \
  -s otpPolicyDigits=6 \
  -s otpPolicyPeriod=30 \
  -s otpPolicyLookAheadWindow=1 \
  -s otpPolicyCodeReusable=false \
  -s webAuthnPolicyRpEntityName=K12Keyring \
  -s webAuthnPolicyRpId=localhost \
  -s 'webAuthnPolicySignatureAlgorithms=["ES256","RS256"]' \
  -s webAuthnPolicyAttestationConveyancePreference=none \
  -s 'webAuthnPolicyAuthenticatorAttachment=not specified' \
  -s 'webAuthnPolicyRequireResidentKey=not specified' \
  -s webAuthnPolicyUserVerificationRequirement=preferred \
  -s webAuthnPolicyCreateTimeout=0 \
  -s webAuthnPolicyAvoidSameAuthenticatorRegister=false \
  -s "webAuthnPolicyExtraOrigins=[\"${kc_origin}\"]" \
  -s webAuthnPolicyPasswordlessRpEntityName=K12Keyring \
  -s webAuthnPolicyPasswordlessRpId=localhost \
  -s 'webAuthnPolicyPasswordlessSignatureAlgorithms=["ES256","RS256"]' \
  -s webAuthnPolicyPasswordlessAttestationConveyancePreference=none \
  -s 'webAuthnPolicyPasswordlessAuthenticatorAttachment=not specified' \
  -s 'webAuthnPolicyPasswordlessRequireResidentKey=not specified' \
  -s webAuthnPolicyPasswordlessUserVerificationRequirement=preferred \
  -s webAuthnPolicyPasswordlessCreateTimeout=0 \
  -s webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister=false \
  -s "webAuthnPolicyPasswordlessExtraOrigins=[\"${kc_origin}\"]"

# Keep demo accounts usable if a previous lockout is still in the reused container.
kcadm delete "attack-detection/brute-force/users/${demo_id}" -r k12 >/dev/null || true
kcadm delete "attack-detection/brute-force/users/${staff_id}" -r k12 >/dev/null || true

STAFF_FLOW="k12-browser-staff-mfa"
STAFF_FORMS="${STAFF_FLOW} forms"
STAFF_2FA="${STAFF_FLOW} Browser - Conditional 2FA"
STAFF_ENROLL="${STAFF_FLOW} staff enrollment"
staff_flow_path="${STAFF_FLOW}"
staff_forms_path="${STAFF_FORMS// /%20}"
staff_2fa_path="${STAFF_2FA// /%20}"
staff_enroll_path="${STAFF_ENROLL// /%20}"

flow_exists() {
  local alias="$1"
  kcadm get authentication/flows -r k12 --format csv --noquotes --fields alias \
    | grep -x "${alias}" >/dev/null
}

execution_id_by_display() {
  local csv="$1"
  local display="$2"
  local line id row_provider row_display requirement level
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" == id,* ]] && continue
    IFS=, read -r id row_provider row_display requirement level <<<"${line}"
    if [[ "${row_display}" == "${display}" ]]; then
      printf '%s' "${id}"
      return 0
    fi
  done <<<"${csv}"
  return 1
}

execution_id_by_provider_after() {
  local csv="$1"
  local provider="$2"
  local after_display="$3"
  execution_id "${csv}" "${provider}" "${after_display}"
}

ensure_config() {
  local execution_id="$1"
  local alias="$2"
  local body="$3"
  local current
  current="$(kcadm get "authentication/executions/${execution_id}" -r k12 2>/dev/null || true)"
  if printf '%s' "${current}" | grep -q '"authenticatorConfig"'; then
    return 0
  fi
  printf '%s\n' "${body}" | kcadm create "authentication/executions/${execution_id}/config" -r k12 -f - >/dev/null
}

subflow_children() {
  local csv="$1"
  local parent_display="$2"
  local line id row_provider display requirement level seen=0
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" == id,* ]] && continue
    IFS=, read -r id row_provider display requirement level <<<"${line}"
    if [[ "${seen}" -eq 0 ]]; then
      if [[ "${display}" == "${parent_display}" ]]; then
        seen=1
      fi
      continue
    fi
    if [[ "${level}" -le 1 ]]; then
      break
    fi
    if [[ "${level}" -eq 2 ]]; then
      printf '%s,%s,%s\n' "${id}" "${row_provider}" "${display}"
    fi
  done <<<"${csv}"
}

raise_until_first_child() {
  local parent_display="$1"
  local execution_id="$2"
  local _
  for _ in 1 2 3 4 5 6 7 8; do
    local csv first
    csv="$(execution_csv k12 "${staff_flow_path}")"
    first="$(subflow_children "${csv}" "${parent_display}" | sed -n '1p' | cut -d, -f1)"
    if [[ "${first}" == "${execution_id}" ]]; then
      return 0
    fi
    kcadm create "authentication/executions/${execution_id}/raise-priority" -r k12 -b '{}' >/dev/null
  done
  echo "K12Keyring: could not move ${execution_id} to the start of ${parent_display}" >&2
  exit 1
}

raise_until_after() {
  local parent_display="$1"
  local execution_id="$2"
  local previous_id="$3"
  local _
  for _ in 1 2 3 4 5 6 7 8; do
    local csv prev="" found=0
    csv="$(execution_csv k12 "${staff_flow_path}")"
    while IFS=, read -r id provider display; do
      if [[ "${found}" -eq 1 ]]; then
        if [[ "${id}" == "${execution_id}" && "${prev}" == "${previous_id}" ]]; then
          return 0
        fi
        break
      fi
      if [[ "${id}" == "${previous_id}" ]]; then
        found=1
      fi
      prev="${id}"
    done <<<"$(subflow_children "${csv}" "${parent_display}")"
    # If the target is currently before the previous item, lower it; otherwise raise it.
    local target_index=0 previous_index=0 index=0
    while IFS=, read -r id provider display; do
      index=$((index + 1))
      if [[ "${id}" == "${execution_id}" ]]; then
        target_index="${index}"
      fi
      if [[ "${id}" == "${previous_id}" ]]; then
        previous_index="${index}"
      fi
    done <<<"$(subflow_children "${csv}" "${parent_display}")"
    if [[ "${target_index}" -gt 0 && "${previous_index}" -gt 0 && "${target_index}" -lt "${previous_index}" ]]; then
      kcadm create "authentication/executions/${execution_id}/lower-priority" -r k12 -b '{}' >/dev/null
    else
      kcadm create "authentication/executions/${execution_id}/raise-priority" -r k12 -b '{}' >/dev/null
    fi
  done
  echo "K12Keyring: could not place ${execution_id} after ${previous_id} in ${parent_display}" >&2
  exit 1
}

if ! flow_exists "${STAFF_FLOW}"; then
  kcadm create authentication/flows/browser/copy -r k12 -s "newName=${STAFF_FLOW}" >/dev/null
fi

staff_csv="$(execution_csv k12 "${staff_flow_path}")"
webauthn_id="$(execution_id "${staff_csv}" webauthn-authenticator || true)"
otp_id="$(execution_id "${staff_csv}" auth-otp-form || true)"
cred_id="$(execution_id "${staff_csv}" conditional-credential || true)"
if [[ -z "${webauthn_id}" || -z "${otp_id}" ]]; then
  echo "K12Keyring: copied browser flow is missing OTP or WebAuthn steps" >&2
  printf '%s\n' "${staff_csv}" >&2
  exit 1
fi
require_execution k12 "${staff_flow_path}" "${webauthn_id}" ALTERNATIVE
require_execution k12 "${staff_flow_path}" "${otp_id}" ALTERNATIVE
if [[ -n "${cred_id}" ]]; then
  require_execution k12 "${staff_flow_path}" "${cred_id}" DISABLED
fi

role_2fa_id="$(execution_id_by_provider_after "${staff_csv}" conditional-user-role "${STAFF_2FA}" || true)"
if [[ -z "${role_2fa_id}" ]]; then
  kcadm create "authentication/flows/${staff_2fa_path}/executions/execution" -r k12 -s provider=conditional-user-role >/dev/null
  staff_csv="$(execution_csv k12 "${staff_flow_path}")"
  role_2fa_id="$(execution_id_by_provider_after "${staff_csv}" conditional-user-role "${STAFF_2FA}" || true)"
fi
if [[ -z "${role_2fa_id}" ]]; then
  echo "K12Keyring: could not add the staff role condition to ${STAFF_2FA}" >&2
  exit 1
fi
ensure_config "${role_2fa_id}" k12-staff-role-2fa '{"alias":"k12-staff-role-2fa","config":{"condUserRole":"staff","negate":"false"}}'
require_execution k12 "${staff_flow_path}" "${role_2fa_id}" REQUIRED
raise_until_first_child "${STAFF_2FA}" "${role_2fa_id}"

staff_csv="$(execution_csv k12 "${staff_flow_path}")"
if ! execution_id_by_display "${staff_csv}" "${STAFF_ENROLL}" >/dev/null; then
  kcadm create "authentication/flows/${staff_forms_path}/executions/flow" -r k12 \
    -s "alias=${STAFF_ENROLL}" \
    -s type=basic-flow \
    -s 'description=If the staff second-factor subflow did not run, require the staff user to enroll an authenticator app.' >/dev/null
fi

staff_csv="$(execution_csv k12 "${staff_flow_path}")"
enroll_exec_id="$(execution_id_by_display "${staff_csv}" "${STAFF_ENROLL}" || true)"
if [[ -z "${enroll_exec_id}" ]]; then
  echo "K12Keyring: staff enrollment subflow is missing from ${STAFF_FORMS}" >&2
  printf '%s\n' "${staff_csv}" >&2
  exit 1
fi
require_execution k12 "${staff_flow_path}" "${enroll_exec_id}" CONDITIONAL

# Enrollment must run after Conditional 2FA so the not-executed check is meaningful.
for _ in 1 2 3 4 5 6; do
  staff_csv="$(execution_csv k12 "${staff_flow_path}")"
  twofa_seen=0
  enroll_after=0
  while IFS= read -r line; do
    [[ -z "${line}" || "${line}" == id,* ]] && continue
    IFS=, read -r id row_provider display requirement level <<<"${line}"
    if [[ "${display}" == "${STAFF_2FA}" ]]; then
      twofa_seen=1
    elif [[ "${display}" == "${STAFF_ENROLL}" && "${twofa_seen}" -eq 1 ]]; then
      enroll_after=1
    fi
  done <<<"${staff_csv}"
  if [[ "${enroll_after}" -eq 1 ]]; then
    break
  fi
  kcadm create "authentication/executions/${enroll_exec_id}/lower-priority" -r k12 -b '{}' >/dev/null || true
done

ensure_execution k12 "${staff_enroll_path}" conditional-user-role >/dev/null
ensure_execution k12 "${staff_enroll_path}" conditional-sub-flow-executed >/dev/null
ensure_execution k12 "${staff_enroll_path}" auth-otp-form >/dev/null

staff_csv="$(execution_csv k12 "${staff_flow_path}")"
role_enroll_id="$(execution_id_by_provider_after "${staff_csv}" conditional-user-role "${STAFF_ENROLL}" || true)"
subflow_id="$(execution_id_by_provider_after "${staff_csv}" conditional-sub-flow-executed "${STAFF_ENROLL}" || true)"
enroll_otp_id="$(execution_id_by_provider_after "${staff_csv}" auth-otp-form "${STAFF_ENROLL}" || true)"
if [[ -z "${role_enroll_id}" || -z "${subflow_id}" || -z "${enroll_otp_id}" ]]; then
  echo "K12Keyring: staff enrollment subflow is missing a required step" >&2
  printf '%s\n' "${staff_csv}" >&2
  exit 1
fi
ensure_config "${role_enroll_id}" k12-staff-role-enroll '{"alias":"k12-staff-role-enroll","config":{"condUserRole":"staff","negate":"false"}}'
ensure_config "${subflow_id}" k12-staff-2fa-not-executed "{\"alias\":\"k12-staff-2fa-not-executed\",\"config\":{\"flow_to_check\":\"${STAFF_2FA}\",\"check_result\":\"not-executed\"}}"
require_execution k12 "${staff_flow_path}" "${role_enroll_id}" REQUIRED
require_execution k12 "${staff_flow_path}" "${subflow_id}" REQUIRED
require_execution k12 "${staff_flow_path}" "${enroll_otp_id}" REQUIRED

staff_csv="$(execution_csv k12 "${staff_flow_path}")"
user_configured_2fa_id="$(execution_id_by_provider_after "${staff_csv}" conditional-user-configured "${STAFF_2FA}" || true)"
otp_2fa_id="$(execution_id_by_provider_after "${staff_csv}" auth-otp-form "${STAFF_2FA}" || true)"
webauthn_2fa_id="$(execution_id_by_provider_after "${staff_csv}" webauthn-authenticator "${STAFF_2FA}" || true)"
if [[ -z "${user_configured_2fa_id}" || -z "${otp_2fa_id}" || -z "${webauthn_2fa_id}" ]]; then
  echo "K12Keyring: staff second-factor subflow is missing a required step" >&2
  printf '%s\n' "${staff_csv}" >&2
  exit 1
fi
raise_until_first_child "${STAFF_2FA}" "${role_2fa_id}"
raise_until_after "${STAFF_2FA}" "${user_configured_2fa_id}" "${role_2fa_id}"
raise_until_first_child "${STAFF_ENROLL}" "${role_enroll_id}"
raise_until_after "${STAFF_ENROLL}" "${subflow_id}" "${role_enroll_id}"
raise_until_after "${STAFF_ENROLL}" "${enroll_otp_id}" "${subflow_id}"

kcadm update realms/k12 -s "browserFlow=${STAFF_FLOW}"

staff_csv="$(execution_csv k12 "${staff_flow_path}")"
if [[ "$(execution_requirement "${staff_csv}" webauthn-authenticator || true)" != "ALTERNATIVE" ]]; then
  echo "K12Keyring: WebAuthn Authenticator must stay alternative on ${STAFF_FLOW}" >&2
  exit 1
fi
if ! kcadm get "realms/k12" --fields browserFlow | grep -F "${STAFF_FLOW}" >/dev/null; then
  echo "K12Keyring: realm k12 browser flow is not ${STAFF_FLOW}" >&2
  exit 1
fi
if ! kcadm get realms/k12 --fields bruteForceProtected,permanentLockout,failureFactor,eventsEnabled,adminEventsEnabled \
  | grep -E '"bruteForceProtected"[[:space:]]*:[[:space:]]*true' >/dev/null; then
  echo "K12Keyring: brute-force protection is not enabled on realm k12" >&2
  exit 1
fi

echo "K12Keyring: admin browser flow is browser-mfa, verified-email broker linking is on, profile mappers are present, lockout and event logging are on, and staff sign-in requires a second factor"
