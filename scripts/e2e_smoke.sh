#!/usr/bin/env bash
# End-to-end checks against a live Vault with blockchain/ mounted.
# Covers: wallet import, auto-derive first account, batch derive (accounts/batch), read derived,
# list wallets/accounts, range-read derived accounts (GET accounts?start=N&end=M), sign, sign-hash, sign-tx/legacy + sign-tx/eip1559, sign-eip712, ECIES encrypt/decrypt
# roundtrip.
# Uses a fixed BIP-39 test vector so the derived address is deterministic.
#
# There is no standalone read/write on blockchain/wallets/:wallet_id (touch was removed); use LIST
# wallets/ or derived account paths instead.
#
# New derived accounts are created with vault write -force on .../wallets/:id/accounts (server picks
# the next index), or vault write .../wallets/:id/accounts/batch count=N (up to 10000 per request).
# Per-index paths .../accounts/:index/{sign,sign-tx,...} still register Create and
# Update with the same handler so Vault can route HTTP writes after ExistenceCheck (usually Update).
#
# If vault read returns 405 unsupported operation after you rebuild the plugin, the mount may
# still be running an old process — run make setup-plugin-local (catalog + plugin reload).
#
# Env:
#   VAULT_ADDR   — default http://127.0.0.1:8200
#   VAULT_TOKEN  — optional if you already `vault login` (token helper); otherwise set it (e.g. root from dev server)
#   E2E_WALLET   — default e2e-<unix_ts> (unique each run); set fixed id to reuse one wallet
#   E2E_ACCOUNT  — default e2e-acct-<unix_ts> (unique each run); set fixed name to reuse one single-key account

set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
E2E_WALLET="${E2E_WALLET:-e2e-$(date +%s)}"
E2E_ACCOUNT="${E2E_ACCOUNT:-e2e-acct-$(date +%s)}"
export VAULT_ADDR

for cmd in vault jq; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "error: required command not found: ${cmd}" >&2
    exit 1
  fi
done

if [[ -z "${VAULT_TOKEN:-}" ]]; then
  # Allow vault CLI token helper (e.g. after `vault login`) without forcing VAULT_TOKEN env var.
  if ! vault token lookup >/dev/null 2>&1; then
    echo "error: no Vault token found. Either run `vault login` or set VAULT_TOKEN (e.g. export VAULT_TOKEN=root)" >&2
    exit 1
  fi
fi

# Standard test mnemonic — do not use on mainnet.
MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
# m/44'/60'/0'/0/0 for the above mnemonic (go-ethereum checksummed hex)
EXPECT_ADDR="0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
# Hex for ASCII "hello" — sign / ECIES roundtrip.
PLAINTEXT_HEX="0x68656c6c6f"
# keccak256("hello") — sign-hash of this must equal sign of PLAINTEXT_HEX (RFC 6979 signatures are deterministic).
PLAINTEXT_KECCAK="0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8"

# Minimal EIP-712 payload.
# - payload: new API (single JSON object; matches eth_signTypedData_v4 style).
# - split fields: legacy API (domain/types/primary_type/message).
EIP712_TYPES='{"EIP712Domain":[{"name":"name","type":"string"}],"Person":[{"name":"name","type":"string"}]}'
EIP712_DOMAIN='{"name":"Test Domain"}'
EIP712_MESSAGE='{"name":"Cow"}'
EIP712_PRIMARY_TYPE="Person"
EIP712_PAYLOAD='{"types":{"EIP712Domain":[{"name":"name","type":"string"}],"Person":[{"name":"name","type":"string"}]},"primaryType":"Person","domain":{"name":"Test Domain"},"message":{"name":"Cow"}}'

wallet_accounts_root="blockchain/wallets/${E2E_WALLET}/accounts/"
wallet_accounts_batch="blockchain/wallets/${E2E_WALLET}/accounts/batch"
wallet_accounts_read_root="blockchain/wallets/${E2E_WALLET}/accounts"
acct_base="blockchain/wallets/${E2E_WALLET}/accounts/0"
single_base="blockchain/accounts/${E2E_ACCOUNT}"

hex_lc() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

require_jq() {
  local json="$1" expr="$2" err_msg="$3"
  local v
  v="$(echo "${json}" | jq -r "${expr}")"
  if [[ -z "${v}" || "${v}" == "null" ]]; then
    echo "error: ${err_msg}" >&2
    echo "${json}" >&2
    exit 1
  fi
  printf '%s' "${v}"
}

vault_write_json() {
  # Usage: vault_write_json <path> [k=v ...]
  # Retries are intentionally not added here; failures should be visible to the caller.
  local p="$1"
  shift
  vault write -format=json "${p}" "$@"
}

vault_write_force_json() {
  # Usage: vault_write_force_json <path>
  local p="$1"
  shift
  vault write -force -format=json "${p}" "$@"
}

echo "== import wallet ${E2E_WALLET} (deterministic mnemonic) =="
vault write "blockchain/wallets/${E2E_WALLET}/import" mnemonic="${MNEMONIC}"

echo "== auto-derive first account (assigned index 0) =="
# Create is on .../accounts (no index in path; the CLI drops the trailing slash of wallet_accounts_root);
# Vault CLI needs -force when there are no k=v fields.
DERIVE_JSON="$(vault_write_force_json "${wallet_accounts_root}")"
IDX="$(require_jq "${DERIVE_JSON}" '.data.account_index // empty' 'expected .data.account_index from derive')"
if [[ "${IDX}" != "0" ]]; then
  echo "error: expected first account_index 0, got ${IDX}" >&2
  echo "${DERIVE_JSON}" >&2
  exit 1
fi

echo "== read derived account =="
OUT="$(vault read -format=json "${acct_base}")"
ADDR="$(require_jq "${OUT}" '.data.address // empty' 'expected .data.address in read response')"
ADDR_LC="$(hex_lc "${ADDR}")"
EXPECT_LC="$(hex_lc "${EXPECT_ADDR}")"
if [[ "${ADDR_LC}" != "${EXPECT_LC}" ]]; then
  echo "error: address mismatch" >&2
  echo "  got:      ${ADDR}" >&2
  echo "  expected: ${EXPECT_ADDR}" >&2
  exit 1
fi
echo "  address: ${ADDR}"

echo "== list wallets =="
vault list blockchain/wallets/

echo "== list accounts for wallet =="
vault list "blockchain/wallets/${E2E_WALLET}/accounts/" || echo "(no list entries; if you just rebuilt the plugin, run make setup-plugin-local to reload)"

echo "== batch derive 3 accounts (indices 1,2,3 after index 0) =="
BATCH_JSON="$(vault_write_json "${wallet_accounts_batch}" count=3)"
BATCH_WID="$(require_jq "${BATCH_JSON}" '.data.wallet_id // empty' 'expected .data.wallet_id from batch derive')"
if [[ "${BATCH_WID}" != "${E2E_WALLET}" ]]; then
  echo "error: batch wallet_id mismatch: got ${BATCH_WID} want ${E2E_WALLET}" >&2
  exit 1
fi
BATCH_LEN="$(echo "${BATCH_JSON}" | jq '.data.accounts | length')"
if [[ "${BATCH_LEN}" != "3" ]]; then
  echo "error: expected 3 accounts in batch response, got ${BATCH_LEN}" >&2
  echo "${BATCH_JSON}" | jq . >&2
  exit 1
fi
if ! echo "${BATCH_JSON}" | jq -e '
  (.data.accounts | length == 3)
  and (.data.accounts[0].account_index == "1")
  and (.data.accounts[1].account_index == "2")
  and (.data.accounts[2].account_index == "3")
  and (.data.accounts[0].address != null)
  and (.data.accounts[0].derivation_path != null)
' >/dev/null; then
  echo "error: batch accounts shape or indices mismatch" >&2
  echo "${BATCH_JSON}" | jq . >&2
  exit 1
fi
echo "  batch: 3 accounts (index 1..3)"

echo "== list accounts after batch (expect keys 0..3) =="
LIST_ACCTS_JSON="$(vault list -format=json "blockchain/wallets/${E2E_WALLET}/accounts/")"
if ! echo "${LIST_ACCTS_JSON}" | jq -e '
  (if type == "array" then . elif (has("data") and (.data | type == "object") and (.data | has("keys"))) then .data.keys else [] end)
  | (sort == ["0","1","2","3"])
' >/dev/null; then
  echo "error: expected list keys [0,1,2,3] after batch" >&2
  echo "${LIST_ACCTS_JSON}" | jq . >&2
  exit 1
fi
echo "  list keys OK"

echo "== range-read derived accounts (GET accounts start=2 end=3) =="
META_JSON="$(vault read -format=json "${wallet_accounts_read_root}" start=2 end=3)"
META_WID="$(require_jq "${META_JSON}" '.data.wallet_id // empty' 'expected .data.wallet_id from range read')"
if [[ "${META_WID}" != "${E2E_WALLET}" ]]; then
  echo "error: range-read wallet_id mismatch: got ${META_WID} want ${E2E_WALLET}" >&2
  exit 1
fi
if ! echo "${META_JSON}" | jq -e '
  (.data.accounts | length == 2)
  and (.data.accounts[0].account_index == "2")
  and (.data.accounts[1].account_index == "3")
  and (.data.accounts[0].address != null)
  and (.data.accounts[1].address != null)
  and (.data.accounts[0].derivation_path != null)
  and (.data.accounts[1].derivation_path != null)
' >/dev/null; then
  echo "error: range-read start=2 end=3 response mismatch" >&2
  echo "${META_JSON}" | jq . >&2
  exit 1
fi
echo "  range-read: 2 accounts (index 2..3)"
echo "  index 2 address: $(echo "${META_JSON}" | jq -r '.data.accounts[0].address // empty')"
echo "  index 3 address: $(echo "${META_JSON}" | jq -r '.data.accounts[1].address // empty')"

echo "== batch derive reject count > 10000 (expect vault write failure) =="
set +e
BAD_OUT="$(vault write -format=json "${wallet_accounts_batch}" count=10001 2>&1)"
BAD_RC=$?
set -e
if [[ "${BAD_RC}" -eq 0 ]]; then
  echo "error: expected vault write to fail for count=10001" >&2
  echo "${BAD_OUT}" >&2
  exit 1
fi
if ! echo "${BAD_OUT}" | tr '[:upper:]' '[:lower:]' | grep -Fq '10000'; then
  echo "error: expected error output to mention 10000 limit" >&2
  echo "${BAD_OUT}" >&2
  exit 1
fi
echo "  rejected as expected"

echo "== sign (keccak + ecdsa) =="
SIGN_JSON="$(vault_write_json "${acct_base}/sign" data="${PLAINTEXT_HEX}")"
SIG="$(require_jq "${SIGN_JSON}" '.data.signature // empty' 'expected .data.signature from sign')"
SIGN_ADDR="$(require_jq "${SIGN_JSON}" '.data.address // empty' 'expected .data.address from sign')"
if [[ "$(hex_lc "${SIGN_ADDR}")" != "${EXPECT_LC}" ]]; then
  echo "error: sign response address mismatch" >&2
  exit 1
fi
if [[ "${SIG}" != 0x* ]] || [[ "${#SIG}" -lt 10 ]]; then
  echo "error: unexpected signature format: ${SIG}" >&2
  exit 1
fi
echo "  address:   ${SIGN_ADDR}"
echo "  signature: ${SIG}"

echo "== sign-hash (no keccak, no EIP-191 prefix) =="
SIGN_HASH_JSON="$(vault_write_json "${acct_base}/sign-hash" hash="${PLAINTEXT_KECCAK}")"
HASH_SIG="$(require_jq "${SIGN_HASH_JSON}" '.data.signature // empty' 'expected .data.signature from sign-hash')"
HASH_ADDR="$(require_jq "${SIGN_HASH_JSON}" '.data.address // empty' 'expected .data.address from sign-hash')"
if [[ "$(hex_lc "${HASH_ADDR}")" != "${EXPECT_LC}" ]]; then
  echo "error: sign-hash response address mismatch" >&2
  exit 1
fi
if [[ "${HASH_SIG}" != "${SIG}" ]]; then
  echo "error: sign-hash of keccak256(data) must equal sign of data" >&2
  echo "  sign:      ${SIG}" >&2
  echo "  sign-hash: ${HASH_SIG}" >&2
  exit 1
fi
echo "  signature: ${HASH_SIG} (matches sign)"
if BAD_OUT="$(vault write -format=json "${acct_base}/sign-hash" hash="${PLAINTEXT_HEX}" 2>&1)"; then
  echo "error: sign-hash accepted a 5-byte hash" >&2
  exit 1
fi
if ! echo "${BAD_OUT}" | grep -Fq '32 bytes'; then
  echo "error: expected sign-hash error to mention 32 bytes" >&2
  echo "${BAD_OUT}" >&2
  exit 1
fi
echo "  5-byte hash rejected as expected"
if BAD_OUT="$(vault write -format=json "${acct_base}/sign-hash" hash="${PLAINTEXT_KECCAK#0x}" 2>&1)"; then
  echo "error: sign-hash accepted a hash without 0x prefix" >&2
  exit 1
fi
if ! echo "${BAD_OUT}" | grep -Fq 'without 0x prefix'; then
  echo "error: expected sign-hash error to mention the missing 0x prefix" >&2
  echo "${BAD_OUT}" >&2
  exit 1
fi
echo "  hash without 0x rejected as expected"

echo "== sign-tx (legacy eip155) =="
LEG_JSON="$(vault_write_json "${acct_base}/sign-tx/legacy" \
  chain_id=1 \
  nonce=0 \
  gas_limit=21000 \
  gas_price=1 \
  to=0x0000000000000000000000000000000000000001 \
  value=0)"
require_jq "${LEG_JSON}" '.data.signed_transaction // empty' 'expected .data.signed_transaction from legacy sign-tx' >/dev/null
require_jq "${LEG_JSON}" '.data.transaction_hash // empty' 'expected .data.transaction_hash from legacy sign-tx' >/dev/null
LEG_TYPE="$(echo "${LEG_JSON}" | jq -r '.data.type // empty')"
if [[ "${LEG_TYPE}" != "legacy" ]]; then
  echo "error: expected legacy tx type, got ${LEG_TYPE}" >&2
  exit 1
fi
LEG_HASH="$(echo "${LEG_JSON}" | jq -r '.data.transaction_hash // empty')"
LEG_RAW="$(echo "${LEG_JSON}" | jq -r '.data.signed_transaction // empty')"
echo "  type:             ${LEG_TYPE}"
echo "  transaction_hash: ${LEG_HASH}"
echo "  signed_tx:        ${LEG_RAW:0:42}... (${#LEG_RAW} hex chars)"

echo "== sign-tx (eip1559) =="
EIP1559_JSON="$(vault_write_json "${acct_base}/sign-tx/eip1559" \
  chain_id=1 \
  nonce=1 \
  gas_limit=21000 \
  max_fee_per_gas=2000000000 \
  max_priority_fee_per_gas=1000000000 \
  to=0x0000000000000000000000000000000000000001 \
  value=0)"
require_jq "${EIP1559_JSON}" '.data.signed_transaction // empty' 'expected .data.signed_transaction from eip1559 sign-tx' >/dev/null
EIP1559_TYPE="$(echo "${EIP1559_JSON}" | jq -r '.data.type // empty')"
if [[ "${EIP1559_TYPE}" != "eip1559" ]]; then
  echo "error: expected eip1559 tx type, got ${EIP1559_TYPE}" >&2
  exit 1
fi
EIP1559_HASH="$(echo "${EIP1559_JSON}" | jq -r '.data.transaction_hash // empty')"
EIP1559_RAW="$(echo "${EIP1559_JSON}" | jq -r '.data.signed_transaction // empty')"
echo "  type:             ${EIP1559_TYPE}"
echo "  transaction_hash: ${EIP1559_HASH}"
echo "  signed_tx:        ${EIP1559_RAW:0:42}... (${#EIP1559_RAW} hex chars)"

echo "== sign-eip712 =="
set +e
EIP_JSON="$(vault_write_json "${acct_base}/sign-eip712" payload="${EIP712_PAYLOAD}" 2>&1)"
EIP_RC=$?
set -e
if [[ "${EIP_RC}" -ne 0 ]]; then
  # If Vault is still running an older plugin build, sign-eip712 may require split fields.
  if echo "${EIP_JSON}" | tr '[:upper:]' '[:lower:]' | grep -Fq "primary_type is required"; then
    echo "  note: sign-eip712 payload rejected; retrying legacy fields (plugin likely not reloaded)"
    EIP_JSON="$(vault_write_json "${acct_base}/sign-eip712" \
      types="${EIP712_TYPES}" \
      domain="${EIP712_DOMAIN}" \
      primary_type="${EIP712_PRIMARY_TYPE}" \
      message="${EIP712_MESSAGE}")"
  else
    echo "${EIP_JSON}" >&2
    exit "${EIP_RC}"
  fi
fi
EIP_SIG="$(require_jq "${EIP_JSON}" '.data.signature // empty' 'expected .data.signature from sign-eip712')"
if [[ "${EIP_SIG}" != 0x* ]] || [[ "${#EIP_SIG}" -lt 10 ]]; then
  echo "error: unexpected eip712 signature: ${EIP_SIG}" >&2
  exit 1
fi
echo "  signature: ${EIP_SIG}"

echo "== encrypt (ECIES) =="
ENC_JSON="$(vault_write_json "${acct_base}/encrypt" data="${PLAINTEXT_HEX}")"
CIPHER="$(require_jq "${ENC_JSON}" '.data.ciphertext // empty' 'expected .data.ciphertext from encrypt')"
if [[ "${CIPHER}" != 0x* ]]; then
  echo "error: unexpected ciphertext format: ${CIPHER}" >&2
  exit 1
fi
echo "  ciphertext: ${CIPHER:0:42}... (${#CIPHER} hex chars)"

echo "== decrypt (ECIES roundtrip) =="
DEC_JSON="$(vault_write_json "${acct_base}/decrypt" data="${CIPHER}")"
PLAIN="$(require_jq "${DEC_JSON}" '.data.plaintext // empty' 'expected .data.plaintext from decrypt')"
PLAIN_LC="$(hex_lc "${PLAIN}")"
PT_EXPECT_LC="$(hex_lc "${PLAINTEXT_HEX}")"
if [[ "${PLAIN_LC}" != "${PT_EXPECT_LC}" ]]; then
  echo "error: decrypt plaintext mismatch" >&2
  echo "  got:      ${PLAIN}" >&2
  echo "  expected: ${PLAINTEXT_HEX}" >&2
  exit 1
fi
echo "  plaintext: ${PLAIN}"

echo "== create single-key account ${E2E_ACCOUNT} =="
SK_CREATE_JSON="$(vault_write_force_json "${single_base}/address")"
SK_ADDR="$(require_jq "${SK_CREATE_JSON}" '.data.address // empty' 'expected .data.address from single-key create')"
if [[ "$(hex_lc "${SK_ADDR}")" == "" ]]; then
  echo "error: expected non-empty single-key address" >&2
  exit 1
fi
echo "  address: ${SK_ADDR}"

echo "== read single-key account =="
SK_READ_JSON="$(vault read -format=json "${single_base}/address")"
require_jq "${SK_READ_JSON}" '.data.address // empty' 'expected .data.address from single-key read' >/dev/null

echo "== list single-key accounts (must include ${E2E_ACCOUNT}) =="
SK_LIST_JSON="$(vault list -format=json blockchain/accounts/)"
echo "${SK_LIST_JSON}" | jq .
if ! echo "${SK_LIST_JSON}" | jq -e --arg n "${E2E_ACCOUNT}" '
  if type == "array" then
    index($n) != null
  elif (has("data") and (.data | type == "object") and (.data | has("keys"))) then
    (.data.keys | index($n)) != null
  else
    false
  end
' >/dev/null; then
  echo "error: expected account name in list: ${E2E_ACCOUNT}" >&2
  echo "${SK_LIST_JSON}" >&2
  exit 1
fi

echo "== single-key sign (keccak + ecdsa) =="
SK_SIGN_JSON="$(vault_write_json "${single_base}/sign" data="${PLAINTEXT_HEX}")"
SK_SIG="$(require_jq "${SK_SIGN_JSON}" '.data.signature // empty' 'expected .data.signature from single-key sign')"
SK_SIGN_ADDR="$(require_jq "${SK_SIGN_JSON}" '.data.address // empty' 'expected .data.address from single-key sign')"
if [[ "$(hex_lc "${SK_SIGN_ADDR}")" != "$(hex_lc "${SK_ADDR}")" ]]; then
  echo "error: single-key sign response address mismatch" >&2
  echo "  got:      ${SK_SIGN_ADDR}" >&2
  echo "  expected: ${SK_ADDR}" >&2
  exit 1
fi
if [[ "${SK_SIG}" != 0x* ]] || [[ "${#SK_SIG}" -lt 10 ]]; then
  echo "error: unexpected single-key signature format: ${SK_SIG}" >&2
  exit 1
fi
echo "  address:   ${SK_SIGN_ADDR}"
echo "  signature: ${SK_SIG}"

echo "== single-key sign-hash (no keccak, no EIP-191 prefix) =="
SK_SIGN_HASH_JSON="$(vault_write_json "${single_base}/sign-hash" hash="${PLAINTEXT_KECCAK}")"
SK_HASH_SIG="$(require_jq "${SK_SIGN_HASH_JSON}" '.data.signature // empty' 'expected .data.signature from single-key sign-hash')"
SK_HASH_ADDR="$(require_jq "${SK_SIGN_HASH_JSON}" '.data.address // empty' 'expected .data.address from single-key sign-hash')"
if [[ "$(hex_lc "${SK_HASH_ADDR}")" != "$(hex_lc "${SK_ADDR}")" ]]; then
  echo "error: single-key sign-hash response address mismatch" >&2
  echo "  got:      ${SK_HASH_ADDR}" >&2
  echo "  expected: ${SK_ADDR}" >&2
  exit 1
fi
if [[ "${SK_HASH_SIG}" != "${SK_SIG}" ]]; then
  echo "error: single-key sign-hash of keccak256(data) must equal single-key sign of data" >&2
  echo "  sign:      ${SK_SIG}" >&2
  echo "  sign-hash: ${SK_HASH_SIG}" >&2
  exit 1
fi
echo "  signature: ${SK_HASH_SIG} (matches sign)"

echo "== single-key sign-tx (legacy eip155) =="
SK_LEG_JSON="$(vault_write_json "${single_base}/sign-tx/legacy" \
  chain_id=1 \
  nonce=0 \
  gas_limit=21000 \
  gas_price=1 \
  to=0x0000000000000000000000000000000000000001 \
  value=0)" || {
    echo "error: single-key sign-tx legacy failed (if you just rebuilt the plugin, run make setup-plugin-local to reload)" >&2
    exit 1
  }
require_jq "${SK_LEG_JSON}" '.data.signed_transaction // empty' 'expected .data.signed_transaction from single-key legacy sign-tx' >/dev/null
SK_LEG_TYPE="$(echo "${SK_LEG_JSON}" | jq -r '.data.type // empty')"
SK_LEG_HASH="$(echo "${SK_LEG_JSON}" | jq -r '.data.transaction_hash // empty')"
SK_LEG_RAW="$(echo "${SK_LEG_JSON}" | jq -r '.data.signed_transaction // empty')"
echo "  type:             ${SK_LEG_TYPE}"
echo "  transaction_hash: ${SK_LEG_HASH}"
echo "  signed_tx:        ${SK_LEG_RAW:0:42}... (${#SK_LEG_RAW} hex chars)"

echo "== single-key sign-tx (eip1559) =="
SK_EIP1559_JSON="$(vault_write_json "${single_base}/sign-tx/eip1559" \
  chain_id=1 \
  nonce=1 \
  gas_limit=21000 \
  max_fee_per_gas=2000000000 \
  max_priority_fee_per_gas=1000000000 \
  to=0x0000000000000000000000000000000000000001 \
  value=0)" || {
    echo "error: single-key sign-tx eip1559 failed (if you just rebuilt the plugin, run make setup-plugin-local to reload)" >&2
    exit 1
  }
require_jq "${SK_EIP1559_JSON}" '.data.signed_transaction // empty' 'expected .data.signed_transaction from single-key eip1559 sign-tx' >/dev/null
SK_EIP1559_TYPE="$(echo "${SK_EIP1559_JSON}" | jq -r '.data.type // empty')"
SK_EIP1559_HASH="$(echo "${SK_EIP1559_JSON}" | jq -r '.data.transaction_hash // empty')"
SK_EIP1559_RAW="$(echo "${SK_EIP1559_JSON}" | jq -r '.data.signed_transaction // empty')"
echo "  type:             ${SK_EIP1559_TYPE}"
echo "  transaction_hash: ${SK_EIP1559_HASH}"
echo "  signed_tx:        ${SK_EIP1559_RAW:0:42}... (${#SK_EIP1559_RAW} hex chars)"

echo "== single-key sign-eip712 =="
set +e
SK_EIP_JSON="$(vault_write_json "${single_base}/sign-eip712" payload="${EIP712_PAYLOAD}" 2>&1)"
SK_EIP_RC=$?
set -e
if [[ "${SK_EIP_RC}" -ne 0 ]]; then
  if echo "${SK_EIP_JSON}" | tr '[:upper:]' '[:lower:]' | grep -Fq "primary_type is required"; then
    echo "  note: single-key sign-eip712 payload rejected; retrying legacy fields (plugin likely not reloaded)"
    SK_EIP_JSON="$(vault_write_json "${single_base}/sign-eip712" \
      types="${EIP712_TYPES}" \
      domain="${EIP712_DOMAIN}" \
      primary_type="${EIP712_PRIMARY_TYPE}" \
      message="${EIP712_MESSAGE}")"
  else
    echo "${SK_EIP_JSON}" >&2
    exit "${SK_EIP_RC}"
  fi
fi
SK_EIP_SIG="$(require_jq "${SK_EIP_JSON}" '.data.signature // empty' 'expected .data.signature from single-key sign-eip712')"
echo "  signature: ${SK_EIP_SIG}"

echo "== single-key encrypt (ECIES) =="
SK_ENC_JSON="$(vault_write_json "${single_base}/encrypt" data="${PLAINTEXT_HEX}")"
SK_CIPHER="$(require_jq "${SK_ENC_JSON}" '.data.ciphertext // empty' 'expected .data.ciphertext from single-key encrypt')"
echo "  ciphertext: ${SK_CIPHER:0:42}... (${#SK_CIPHER} hex chars)"

echo "== single-key decrypt (ECIES roundtrip) =="
SK_DEC_JSON="$(vault_write_json "${single_base}/decrypt" data="${SK_CIPHER}")"
SK_PLAIN="$(require_jq "${SK_DEC_JSON}" '.data.plaintext // empty' 'expected .data.plaintext from single-key decrypt')"
if [[ "$(hex_lc "${SK_PLAIN}")" != "${PT_EXPECT_LC}" ]]; then
  echo "error: single-key decrypt plaintext mismatch" >&2
  echo "  got:      ${SK_PLAIN}" >&2
  echo "  expected: ${PLAINTEXT_HEX}" >&2
  exit 1
fi
echo "  plaintext: ${SK_PLAIN}"

echo "e2e_smoke: OK (wallet=${ADDR} single_key=${SK_ADDR})"
