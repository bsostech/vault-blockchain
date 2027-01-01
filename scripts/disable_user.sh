#!/usr/bin/env bash
# Disable or restore a userpass user without deleting them. Keys are stored under the username, and the
# master token can register any name that no userpass user has, so deleting a user frees their name and
# their keys for whoever registers it next. Disabling keeps the user, so the name stays taken.
#
#   disable USER   Disables the user's entity, which stops their tokens at once and refuses logins; sets a
#                  random password that nobody learns; removes the user's policies; and revokes every token
#                  issued by their logins. Their wallets and accounts are kept.
#   restore USER   Sets a new password (NEW_PASSWORD, or a random one printed once), gives back USER_POLICY,
#                  and enables the entity. Tokens revoked by disable stay revoked; the user logs in again.
#
# Run it with an admin token, not the master token. The admin token needs:
#
#   path "sys/auth"                               { capabilities = [ "read" ] }
#   path "auth/userpass/users/*"                  { capabilities = [ "read", "update" ] }
#   path "identity/lookup/entity"                 { capabilities = [ "update" ] }
#   path "identity/entity/id/*"                   { capabilities = [ "update" ] }
#   path "sys/revoke-prefix/auth/userpass/login/*" { capabilities = [ "update", "sudo" ] }
#
# These can change any user's password and identity, so keep that token away from the registration service.
#
#   VAULT_ADDR=https://vault.example:8200 VAULT_TOKEN=<admin token> bash scripts/disable_user.sh disable alice
#   VAULT_ADDR=https://vault.example:8200 VAULT_TOKEN=<admin token> bash scripts/disable_user.sh restore alice
#
# Env: USERPASS_PATH (default userpass), USER_POLICY (default blockchain_user, restore only),
#      NEW_PASSWORD (restore only; read from the environment so it does not appear in the process list).
# Needs: curl, jq, openssl.
set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
: "${VAULT_TOKEN:?set VAULT_TOKEN to an admin token}"
USERPASS_PATH="${USERPASS_PATH:-userpass}"
USER_POLICY="${USER_POLICY:-blockchain_user}"

usage() { echo "usage: $0 disable|restore USERNAME" >&2; exit 2; }
[ $# -eq 2 ] || usage
ACTION="$1"
USERNAME="$(printf '%s' "$2" | tr 'A-Z' 'a-z')" # userpass stores names in lower case
case "$USERNAME" in "" | */* | *..*) echo "error: invalid username" >&2; exit 2 ;; esac

BODY=""
STATUS=""
api() { # api METHOD PATH [JSON]  -> sets STATUS and BODY
	local out
	out="$(mktemp)"
	local args=(-sS -o "$out" -w '%{http_code}' -X "$1" -H "X-Vault-Token: $VAULT_TOKEN")
	[ -n "${3:-}" ] && args+=(--data-binary @-)
	if [ -n "${3:-}" ]; then
		STATUS="$(printf '%s' "$3" | curl "${args[@]}" "$VAULT_ADDR/v1/$2")"
	else
		STATUS="$(curl "${args[@]}" "$VAULT_ADDR/v1/$2")"
	fi
	BODY="$(cat "$out")"
	rm -f "$out"
}
must() { # must WANT... -> exits unless STATUS is one of WANT
	local want
	for want in "$@"; do [ "$STATUS" = "$want" ] && return 0; done
	echo "error: $STEP: HTTP $STATUS $(printf '%s' "$BODY" | head -c 300)" >&2
	exit 1
}

STEP="read user $USERNAME"
api GET "auth/$USERPASS_PATH/users/$USERNAME"
[ "$STATUS" = 404 ] && { echo "error: no userpass user $USERNAME on auth/$USERPASS_PATH" >&2; exit 1; }
must 200

STEP="read the userpass mount accessor"
api GET "sys/auth"
must 200
ACCESSOR="$(printf '%s' "$BODY" | jq -r --arg m "$USERPASS_PATH/" '.data[$m].accessor // empty')"
[ -n "$ACCESSOR" ] || { echo "error: no auth mount $USERPASS_PATH/" >&2; exit 1; }

STEP="look up the entity"
api POST "identity/lookup/entity" "$(jq -n --arg n "$USERNAME" --arg a "$ACCESSOR" '{alias_name:$n,alias_mount_accessor:$a}')"
must 200 204
ENTITY_ID="$(printf '%s' "$BODY" | jq -r '.data.id // empty' 2>/dev/null || true)"

set_entity_disabled() { # set_entity_disabled true|false
	if [ -z "$ENTITY_ID" ]; then
		echo "  no entity (the user never logged in); nothing to $([ "$1" = true ] && echo disable || echo enable)"
		return
	fi
	STEP="set entity $ENTITY_ID disabled=$1"
	api POST "identity/entity/id/$ENTITY_ID" "$(jq -n --argjson d "$1" '{disabled:$d}')"
	must 200 204
	echo "  entity $ENTITY_ID disabled=$1"
}

case "$ACTION" in
disable)
	echo "disabling $USERNAME"
	set_entity_disabled true
	STEP="set a random password"
	api POST "auth/$USERPASS_PATH/users/$USERNAME/password" "$(jq -n --arg p "$(openssl rand -hex 32)" '{password:$p}')"
	must 204 200
	echo "  password replaced with a random one"
	STEP="remove policies"
	api POST "auth/$USERPASS_PATH/users/$USERNAME/policies" '{"token_policies":""}'
	must 204 200
	echo "  policies removed"
	STEP="revoke tokens"
	api PUT "sys/revoke-prefix/auth/$USERPASS_PATH/login/$USERNAME"
	must 204 200
	echo "  tokens from auth/$USERPASS_PATH/login/$USERNAME revoked"
	STEP="check the user"
	api GET "auth/$USERPASS_PATH/users/$USERNAME"
	must 200
	left="$(printf '%s' "$BODY" | jq -c '(.data.token_policies // []) + (.data.policies // [])')"
	[ "$left" = "[]" ] || { echo "error: $USERNAME still has policies $left" >&2; exit 1; }
	echo "$USERNAME is disabled; wallets and accounts under $USERNAME are kept"
	;;
restore)
	echo "restoring $USERNAME"
	password="${NEW_PASSWORD:-}"
	generated=""
	if [ -z "$password" ]; then password="$(openssl rand -base64 24)"; generated=1; fi
	STEP="set the new password"
	api POST "auth/$USERPASS_PATH/users/$USERNAME/password" "$(jq -n --arg p "$password" '{password:$p}')"
	must 204 200
	STEP="give back $USER_POLICY"
	api POST "auth/$USERPASS_PATH/users/$USERNAME/policies" "$(jq -n --arg p "$USER_POLICY" '{token_policies:$p}')"
	must 204 200
	echo "  policies: $USER_POLICY"
	set_entity_disabled false
	echo "$USERNAME is restored"
	if [ -n "$generated" ]; then echo "new password (shown once): $password"; fi
	;;
*) usage ;;
esac
