#!/usr/bin/env bash
# End-to-end checks of the policies in configs/ against a live Vault with the plugin mounted at blockchain/.
#
# Covers: the master token registering users with the u- prefix and only the user policy; users reaching
# only their own wallets and accounts; the master token failing to take over a user's keys by giving a
# login another policy, renaming or moving entities and aliases, changing a password or policy, importing
# a mnemonic, registering a service name such as treasury, or creating wallets; users registered without
# the prefix still working; the commented deny rules in configs/blockchain_user.hcl; and an unsubstituted
# <userpass_accessor> granting nothing.
#
# Needs: curl, jq, openssl, and a Vault whose root token is in VAULT_TOKEN.
# It writes the policies blockchain_user and blockchain_master (the master policy names the user policy,
# so the names are fixed), two more policies, a userpass auth mount, users, wallets and accounts. Run it
# against a throwaway dev server, not a Vault you care about. Names carry a random suffix, so it can run
# again on the same server.
#
#   vault server -dev -dev-root-token-id=root -dev-plugin-dir=./plugins   # after make build-local
#   VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root bash scripts/e2e_policies.sh
set -u

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
: "${VAULT_TOKEN:?set VAULT_TOKEN to the root token}"
MOUNT="${MOUNT:-blockchain}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
RUN="$(openssl rand -hex 3)"

PASS=0
FAIL=0
STATUS=""
BODY=""

api() { # api METHOD PATH TOKEN [JSON]  -> sets STATUS and BODY
	local method="$1" path="$2" token="$3" data="${4:-}"
	local args=(-sS -o "$WORK/body" -w '%{http_code}' -X "$method" -H "X-Vault-Token: $token")
	[ -n "$data" ] && args+=(-d "$data")
	STATUS="$(curl "${args[@]}" "$VAULT_ADDR/v1/$path")"
	BODY="$(cat "$WORK/body")"
}
root() { api "$1" "$2" "$VAULT_TOKEN" "${3:-}"; }

ok() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; }
info() { printf '  INFO  %s\n' "$1"; }
expect_status() { # expect_status NAME WANT
	if [ "$STATUS" = "$2" ]; then ok "$1 (HTTP $STATUS)"; else bad "$1: want HTTP $2, got $STATUS" "$(printf '%s' "$BODY" | head -c 300)"; fi
}
expect_missing_user() { # expect_missing_user NAME USERNAME
	root GET "auth/userpass/users/$2"
	expect_status "$1" 404
}
section() { printf '\n== %s\n' "$1"; }
put_policy() { # put_policy NAME HCL
	root PUT "sys/policies/acl/$1" "$(printf '%s' "$2" | jq -Rs '{policy:.}')"
	expect_status "write policy $1" 204
}

PASSWORD="$(openssl rand -hex 16)"
make_user() { # make_user TOKEN USER POLICY  -> sets STATUS
	api POST "auth/userpass/users/$2" "$1" "$(jq -n --arg p "$PASSWORD" --arg pol "$3" '{password:$p,token_policies:$pol}')"
}
login() { # login USER -> prints token
	api POST "auth/userpass/login/$1" "" "$(jq -n --arg p "$PASSWORD" '{password:$p}')"
	printf '%s' "$BODY" | jq -r .auth.client_token
}

HASH="0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8" # keccak256("hello")
DATA="0x68656c6c6f"
MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
IMPORT="$(jq -n --arg m "$MNEMONIC" '{mnemonic:$m}')"

section "setup ($VAULT_ADDR, mount $MOUNT/, run $RUN)"
root GET "sys/mounts"
if ! printf '%s' "$BODY" | jq -e --arg m "$MOUNT/" '.data[$m]' >/dev/null 2>&1; then
	root POST "sys/mounts/$MOUNT" '{"type":"vault-blockchain"}'
	expect_status "mount plugin at $MOUNT/" 204
else
	ok "plugin already mounted at $MOUNT/"
fi
root POST "sys/auth/userpass" '{"type":"userpass"}' # 400 when it already exists; harmless
root GET "sys/auth"
ACCESSOR="$(printf '%s' "$BODY" | jq -r '.data["userpass/"].accessor')"
[ -n "$ACCESSOR" ] && [ "$ACCESSOR" != null ] && ok "userpass auth mount present ($ACCESSOR)" || bad "userpass auth mount missing"

USER_HCL="$(sed "s/<userpass_accessor>/$ACCESSOR/g" "$ROOT_DIR/configs/blockchain_user.hcl")"
put_policy blockchain_user "$USER_HCL"
put_policy blockchain_master "$(cat "$ROOT_DIR/configs/blockchain_master.hcl")"
# The same user policy with its commented deny rules for sign and sign-hash turned on.
put_policy "e2e-user-deny-$RUN" "$(printf '%s\n' "$USER_HCL" | sed -E 's/^# (path |    capabilities|\})/\1/')"
# The user policy as shipped, with <userpass_accessor> left in.
put_policy "e2e-user-raw-$RUN" "$(cat "$ROOT_DIR/configs/blockchain_user.hcl")"
root POST "auth/token/create" '{"policies":["blockchain_master"]}'
MASTER="$(printf '%s' "$BODY" | jq -r .auth.client_token)"
[ -n "$MASTER" ] && [ "$MASTER" != null ] && ok "master token created" || bad "master token not created"

ALICE="u-alice$RUN"
ALICE2="u-alice$RUN-2" # shares ALICE's name as a prefix
BOB="u-bob$RUN"
TREASURY="treasury$RUN" # a service wallet no user owns
HOT="hot$RUN"           # a service account no user owns
LEGACY="legacy$RUN"     # a user registered before the u- prefix

section "registration and own keys"
make_user "$MASTER" "$ALICE" blockchain_user
expect_status "master registers $ALICE with blockchain_user" 204
api POST "auth/userpass/users/$BOB" "$MASTER" "$(jq -n --arg p "$PASSWORD" '{password:$p,token_policies:["blockchain_user"]}')"
expect_status "master registers $BOB with the policy as a list" 204
ALICE_TOKEN="$(login "$ALICE")"
BOB_TOKEN="$(login "$BOB")"
for t in "$ALICE_TOKEN" "$BOB_TOKEN"; do [ -n "$t" ] && [ "$t" != null ] || bad "login failed"; done
ok "$ALICE and $BOB can log in"
api POST "$MOUNT/wallets/$ALICE/create" "$ALICE_TOKEN"
expect_status "user creates their own wallet" 200
api POST "$MOUNT/wallets/$ALICE/create" "$ALICE_TOKEN"
expect_status "creating the same wallet again is refused" 409
api POST "$MOUNT/wallets/$ALICE/accounts" "$ALICE_TOKEN"
expect_status "user derives an account in their wallet" 200
api POST "$MOUNT/wallets/$ALICE/accounts/0/sign-hash" "$ALICE_TOKEN" "$(jq -n --arg h "$HASH" '{hash:$h}')"
expect_status "user signs a hash with their wallet account" 200
api POST "$MOUNT/accounts/$ALICE/address" "$ALICE_TOKEN"
expect_status "user creates their own single-key account" 200
api POST "$MOUNT/accounts/$ALICE/sign" "$ALICE_TOKEN" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "user signs with their account" 200
api POST "$MOUNT/wallets/$BOB/create" "$BOB_TOKEN"
expect_status "another user creates their wallet" 200
api POST "$MOUNT/wallets/$BOB/accounts" "$BOB_TOKEN"
api POST "$MOUNT/accounts/$BOB/address" "$BOB_TOKEN"
api LIST "$MOUNT/wallets/" "$MASTER"
expect_status "master lists wallets" 200

section "users stay out of each other's keys"
api POST "$MOUNT/wallets/$BOB/accounts/0/sign-hash" "$ALICE_TOKEN" "$(jq -n --arg h "$HASH" '{hash:$h}')"
expect_status "user cannot sign with another user's wallet" 403
api GET "$MOUNT/wallets/$BOB/accounts/0" "$ALICE_TOKEN"
expect_status "user cannot read another user's wallet account" 403
api POST "$MOUNT/wallets/$BOB/accounts" "$ALICE_TOKEN"
expect_status "user cannot derive in another user's wallet" 403
api POST "$MOUNT/accounts/$BOB/sign" "$ALICE_TOKEN" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "user cannot sign with another user's account" 403
make_user "$MASTER" "$ALICE2" blockchain_user
expect_status "master registers $ALICE2" 204
ALICE2_TOKEN="$(login "$ALICE2")"
api POST "$MOUNT/wallets/$ALICE2/create" "$ALICE2_TOKEN"
expect_status "$ALICE2 creates their wallet" 200
api POST "$MOUNT/wallets/$ALICE/accounts" "$ALICE2_TOKEN"
expect_status "a name that extends another user's name does not reach that user's wallet" 403
api POST "$MOUNT/accounts/$ALICE/sign" "$ALICE2_TOKEN" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "a name that extends another user's name does not reach that user's account" 403
api POST "$MOUNT/wallets/$ALICE2/accounts" "$ALICE_TOKEN"
expect_status "a user does not reach a wallet whose name extends theirs" 403

section "prefix: the master token cannot reach names without u-"
root POST "$MOUNT/wallets/$TREASURY/create"
expect_status "root creates service wallet $TREASURY" 200
root POST "$MOUNT/accounts/$HOT/address"
expect_status "root creates service account $HOT" 200
UPPER_TREASURY="$(printf '%s' "$TREASURY" | tr a-z A-Z)"
for u in "$TREASURY" "$UPPER_TREASURY" "$HOT" "alice$RUN" "uu-carol$RUN" "xu-carol$RUN" "uU-carol$RUN"; do
	make_user "$MASTER" "$u" blockchain_user
	expect_status "master cannot register $u" 403
done
expect_missing_user "$TREASURY has no userpass user" "$TREASURY"
STATUS="$(curl -sS --path-as-is -o /dev/null -w '%{http_code}' -X POST -H "X-Vault-Token: $MASTER" \
	-d "$(jq -n --arg p "$PASSWORD" '{password:$p,token_policies:"blockchain_user"}')" \
	"$VAULT_ADDR/v1/auth/userpass/users/u-x$RUN/../$TREASURY")"
[ "$STATUS" != 204 ] && [ "$STATUS" != 200 ] && ok "master cannot reach $TREASURY through u-x/../ (HTTP $STATUS)" || bad "u-x/../$TREASURY answered HTTP $STATUS"
expect_missing_user "$TREASURY still has no userpass user" "$TREASURY"
make_user "$MASTER" "U-carol$RUN" blockchain_user
info "master registers U-carol$RUN: HTTP $STATUS"
root LIST "auth/userpass/users"
if printf '%s' "$BODY" | jq -e --arg n "u-carol$RUN" --arg u "U-carol$RUN" '.data.keys | index($n) != null and index($u) == null' >/dev/null; then
	ok "userpass stores U-carol$RUN as u-carol$RUN, still under the prefix"
else
	bad "U-carol$RUN was not stored as u-carol$RUN" "$BODY"
fi
for w in "$TREASURY" "u-carol$RUN" "alice$RUN"; do
	api POST "$MOUNT/wallets/$w/create" "$MASTER"
	expect_status "master cannot create wallet $w" 403
	api POST "$MOUNT/wallets/$w/import" "$MASTER" "$IMPORT"
	expect_status "master cannot import a mnemonic as wallet $w" 403
done
api POST "$MOUNT/wallets/$TREASURY/accounts" "$MASTER"
expect_status "master cannot derive in $TREASURY" 403
api POST "$MOUNT/accounts/$HOT/sign" "$MASTER" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "master cannot sign with $HOT" 403
api POST "$MOUNT/wallets/$TREASURY/accounts" "$ALICE_TOKEN"
expect_status "user cannot derive in $TREASURY" 403
api POST "$MOUNT/accounts/$HOT/sign" "$ALICE_TOKEN" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "user cannot sign with $HOT" 403

section "the master token cannot give another policy"
for body in \
	'{"token_policies":"blockchain_byok"}' \
	'{"token_policies":"blockchain_user,blockchain_byok"}' \
	'{"token_policies":["blockchain_user","blockchain_byok"]}' \
	'{"policies":"blockchain_byok"}' \
	'{"policies":["blockchain_user","blockchain_master"]}' \
	'{"token_policies":"root"}' \
	'{"Token_Policies":"blockchain_byok"}' \
	'{"token_policies":" blockchain_byok"}'; do
	api POST "auth/userpass/users/u-eve$RUN" "$MASTER" "$(printf '%s' "$body" | jq -c --arg p "$PASSWORD" '. + {password:$p}')"
	expect_status "master cannot register a user with $body" 403
done
expect_missing_user "u-eve$RUN was never created" "u-eve$RUN"

section "the master token cannot change identities"
root POST "identity/lookup/entity" "$(jq -n --arg n "$ALICE" --arg a "$ACCESSOR" '{alias_name:$n,alias_mount_accessor:$a}')"
ENTITY_ID="$(printf '%s' "$BODY" | jq -r .data.id)"
ENTITY_NAME="$(printf '%s' "$BODY" | jq -r .data.name)"
ALIAS_ID="$(printf '%s' "$BODY" | jq -r '.data.aliases[0].id')"
[ -n "$ENTITY_ID" ] && [ "$ENTITY_ID" != null ] && [ -n "$ALIAS_ID" ] && [ "$ALIAS_ID" != null ] &&
	ok "Vault created $ALICE's entity and alias on login" || bad "no entity or alias for $ALICE" "$BODY"
api POST "identity/entity" "$MASTER" "$(jq -n --arg id "$ENTITY_ID" '{id:$id,name:"renamed"}')"
expect_status "master cannot rename an entity" 403
api POST "identity/entity" "$MASTER" "$(jq -n --arg id "$ENTITY_ID" '{id:$id,disabled:true}')"
expect_status "master cannot disable an entity" 403
api POST "identity/entity" "$MASTER" "$(jq -n --arg n "$ALICE" '{name:$n}')"
expect_status "master cannot create an entity" 403
api POST "identity/entity/id/$ENTITY_ID" "$MASTER" '{"name":"renamed"}'
expect_status "master cannot update an entity by id" 403
api POST "identity/entity/name/$ENTITY_NAME" "$MASTER" '{"policies":"blockchain_byok"}'
expect_status "master cannot put policies on an entity" 403
api POST "identity/entity-alias" "$MASTER" "$(jq -n --arg id "$ALIAS_ID" '{id:$id,name:"renamed"}')"
expect_status "master cannot rename an alias" 403
api POST "identity/entity-alias" "$MASTER" "$(jq -n --arg n "$ALICE" --arg id "$ENTITY_ID" --arg a "$ACCESSOR" '{name:$n,canonical_id:$id,mount_accessor:$a}')"
expect_status "master cannot move an alias by writing it without id" 403
api POST "identity/entity-alias/id/$ALIAS_ID" "$MASTER" '{"name":"renamed"}'
expect_status "master cannot update an alias by id" 403
api POST "identity/group" "$MASTER" '{"name":"g","policies":"blockchain_byok"}'
expect_status "master cannot create a group" 403
api POST "identity/lookup/entity" "$MASTER" "$(jq -n --arg n "$ALICE" '{name:$n}')"
expect_status "master cannot look up entities" 403

section "the master token cannot change existing users or reach keys"
api POST "auth/userpass/users/$ALICE/password" "$MASTER" '{"password":"changed"}'
expect_status "master cannot change a user's password" 403
make_user "$MASTER" "$ALICE" blockchain_user
expect_status "master cannot overwrite an existing user" 403
api POST "auth/userpass/users/$ALICE/policies" "$MASTER" '{"token_policies":"blockchain_user"}'
expect_status "master cannot change a user's policies" 403
api DELETE "auth/userpass/users/$ALICE" "$MASTER"
expect_status "master cannot delete a user" 403
api GET "auth/userpass/users/$ALICE" "$MASTER"
expect_status "master cannot read a user" 403
api LIST "auth/userpass/users" "$MASTER"
expect_status "master cannot list users" 403
api POST "$MOUNT/wallets/$ALICE/accounts/0/sign-hash" "$MASTER" "$(jq -n --arg h "$HASH" '{hash:$h}')"
expect_status "master cannot sign with a user's wallet" 403
api POST "$MOUNT/accounts/u-new$RUN/address" "$MASTER"
expect_status "master cannot create single-key accounts" 403
api POST "$MOUNT/byok/export/wallet/$ALICE" "$MASTER" '{}'
expect_status "master cannot export" 403
api POST "auth/token/create" "$MASTER" '{"policies":["blockchain_byok"]}'
expect_status "master cannot create tokens" 403
api PUT "sys/policies/acl/blockchain_user" "$MASTER" '{"policy":"path \"*\" { capabilities = [\"sudo\"] }"}'
expect_status "master cannot rewrite policies" 403
api POST "$MOUNT/accounts/$ALICE/sign" "$(login "$ALICE")" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "the user still signs after all of the above" 200

section "users registered without the prefix"
make_user "$VAULT_TOKEN" "$LEGACY" blockchain_user
expect_status "root registers $LEGACY, as the master token could before" 204
LEGACY_TOKEN="$(login "$LEGACY")"
api POST "$MOUNT/wallets/$LEGACY/create" "$LEGACY_TOKEN"
expect_status "$LEGACY creates their wallet" 200
api POST "$MOUNT/wallets/$LEGACY/accounts" "$LEGACY_TOKEN"
expect_status "$LEGACY derives an account" 200
api POST "$MOUNT/wallets/$LEGACY/accounts/0/sign-hash" "$LEGACY_TOKEN" "$(jq -n --arg h "$HASH" '{hash:$h}')"
expect_status "$LEGACY signs" 200
make_user "$MASTER" "$LEGACY" blockchain_user
expect_status "master cannot overwrite $LEGACY" 403
api POST "auth/userpass/users/$LEGACY/password" "$MASTER" '{"password":"changed"}'
expect_status "master cannot change $LEGACY's password" 403
api POST "$MOUNT/wallets/$LEGACY/accounts" "$ALICE_TOKEN"
expect_status "another user cannot reach $LEGACY's wallet" 403

section "deny rules in configs/blockchain_user.hcl"
make_user "$VAULT_TOKEN" "u-dan$RUN" "e2e-user-deny-$RUN"
DAN_TOKEN="$(login "u-dan$RUN")"
api POST "$MOUNT/accounts/u-dan$RUN/address" "$DAN_TOKEN"
expect_status "user with the deny rules creates their account" 200
api POST "$MOUNT/accounts/u-dan$RUN/sign" "$DAN_TOKEN" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "deny rule blocks sign" 403
api POST "$MOUNT/accounts/u-dan$RUN/sign-hash" "$DAN_TOKEN" "$(jq -n --arg h "$HASH" '{hash:$h}')"
expect_status "deny rule blocks sign-hash" 403
api POST "$MOUNT/accounts/u-dan$RUN/sign-tx/legacy" "$DAN_TOKEN" \
	'{"to":"0x0000000000000000000000000000000000000001","value":"0","nonce":"0","gas_limit":"21000","gas_price":"1","chain_id":"1"}'
expect_status "sign-tx is still allowed" 200
api POST "$MOUNT/wallets/u-dan$RUN/create" "$DAN_TOKEN"
api POST "$MOUNT/wallets/u-dan$RUN/accounts" "$DAN_TOKEN"
api POST "$MOUNT/wallets/u-dan$RUN/accounts/0/sign" "$DAN_TOKEN" "$(jq -n --arg d "$DATA" '{data:$d}')"
expect_status "deny rule blocks sign on a wallet account" 403

section "unsubstituted <userpass_accessor>"
make_user "$VAULT_TOKEN" "u-raw$RUN" "e2e-user-raw-$RUN"
api POST "$MOUNT/accounts/u-raw$RUN/address" "$(login "u-raw$RUN")"
expect_status "the user policy with <userpass_accessor> left in grants nothing" 403

section "known limit: a u- name that no userpass user has"
# README: do not give u- names to keys no user owns, and do not delete a u- user while keys remain.
root POST "$MOUNT/wallets/u-orphan$RUN/create"
make_user "$MASTER" "u-orphan$RUN" blockchain_user
info "master registers u-orphan$RUN, whose wallet root created: HTTP $STATUS"
api POST "$MOUNT/wallets/u-orphan$RUN/accounts" "$(login "u-orphan$RUN")"
info "u-orphan$RUN derives in that wallet: HTTP $STATUS"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
