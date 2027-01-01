# vault-blockchain

vault-blockchain is a Vault plugin to generate and store Ethereum private keys. It supports signing and encryption operations in Vault without revealing private keys. Private keys leave Vault only through the BYOK export API, wrapped for a receiving HSM or KMS (see [BYOK](#api--byok-bring-your-own-key)).

It supports two modes:

- **Wallet mode (HD)**: `wallets/:wallet_id/...` — BIP-39 mnemonic seed; derived Ethereum accounts at `m/44'/60'/0'/0/<index>` using a per-wallet counter. Create one account per write on `.../accounts`, up to **10000** per write on `.../accounts/batch`, **`LIST`** on `.../accounts/` lists stored indices, and **`GET .../accounts?start=N&end=M`** returns address metadata for an inclusive **`start`..`end`** range (max **10000** indices per call).
- **Single-key account mode**: `accounts/:name/...` — one independently generated (or imported) key per logical name.

## Quick Start

```bash
# Build the plugin binary
make build-local
```

## Workflow

![1. Register](/images/workflow_01.png)
![2. Login](/images/workflow_02.png)
![3. Sign Transaction](/images/workflow_03.png)

## HCL Policies

There are two types of Vault token used with this plugin: a **master token** and a **user token**. BYOK export needs a third, operator-only policy, `configs/blockchain_byok.hcl` (see [BYOK](#api--byok-bring-your-own-key)).
Each user token is bound to its userpass username, so it can only operate keys under that name.

The master token belongs to the registration service. It creates userpass users and can give them only the user policy. It has no access to identity: Vault creates each user's entity and entity alias on their first login. It can create a wallet for a user at registration; users can also create their own wallets and accounts after they log in, under their own username.

```hcl
# master token policy (see configs/blockchain_master.hcl)
path "auth/userpass/users/*" {
    capabilities = [ "create" ]
    allowed_parameters = {
        "*"              = []
        "token_policies" = [ "blockchain_user" ]
        "policies"       = [ "blockchain_user" ]
    }
}

path "blockchain/wallets/" {
    capabilities = [ "list" ]
}

path "blockchain/accounts/" {
    capabilities = [ "list" ]
}

path "blockchain/wallets/+/create" {
    capabilities = [ "create", "update" ]
}
```

```hcl
# user token policy (see configs/blockchain_user.hcl)
path "identity/lookup/entity" {
    capabilities = [ "create", "read", "update" ]
}

path "blockchain/wallets/{{identity.entity.aliases.<userpass_accessor>.name}}/*" {
    capabilities = [ "create", "read", "update", "list" ]
}

# Optional: single-key account mode scoped to the userpass username.
path "blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/*" {
    capabilities = [ "create", "read", "update", "list" ]
}
```

Replace `<userpass_accessor>` with your userpass mount accessor from `vault auth list` (for example `auth_userpass_1a2b3c4d`) before writing the user policy. If you leave it in, the policy grants nothing.

The policies in `configs/` are examples; adjust them to your deployment. If your user policy has another name, change `blockchain_user` in the master policy to match. `scripts/e2e_policies.sh` checks them against a throwaway dev server: `VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root bash scripts/e2e_policies.sh`.

Why the policies are written this way:

* The user policy uses the userpass username (`identity.entity.aliases.<userpass_accessor>.name`), not the entity name (`identity.entity.name`). Only the holder of the password can log in as a userpass username, and none of these policies can rename an alias.
* The master policy has no `identity/*` paths. A token that can write `identity/entity` or `identity/entity-alias` can rename another user's entity or alias, or move their alias, and then use a login it created to sign with that user's keys. Vault policies cannot limit those writes to new records only, so `allowed_parameters` or `denied_parameters` on them do not prevent it.
* `allowed_parameters` limits `token_policies` and `policies` to `blockchain_user`. Without it, the master token can create a user with `blockchain_byok` or any other policy and log in as that user.
* `create` alone does not cover existing users, so the master token cannot change a user's password or policies, or delete or read them.
* The master token can create a wallet, but not import one. Vault generates a created wallet's mnemonic and never returns it, creating refuses a name that already has a wallet, and the master policy grants nothing else under `wallets/`, so the master token cannot sign with, derive in, or read the wallet it creates. If it could import, it would know the seed of a wallet it imports under a name that a user registers later. Users import their own mnemonics under their own name.

Keys are stored under the userpass username, so whoever registers a name gets the keys already stored under it. The master token can register any name that no userpass user has, so keep keys that no user owns (for example a service wallet) under names the registration service never registers, and read [Deleting and disabling users](#deleting-and-disabling-users) before you remove a user.

#### Deleting and disabling users

Read this before you remove a user. Whichever way you choose, you accept the risk that comes with it.

Two facts decide what removing a user means:

* A user's keys are stored under their userpass username, and the plugin has no endpoint to delete a wallet or an account. Removing the user does not remove the keys.
* The master token can register any name that no userpass user has. Whoever registers the name of a removed user gets the keys stored under it. The entity alias also survives, so the new login joins the old entity.

There are two ways to remove a user.

**Disable (recommended by default).** `scripts/disable_user.sh disable <username>`, run with an admin token (the policy it needs is in the script's header; do not give it to the registration service). It:

1. sets `disabled=true` on the user's entity, which stops every token of that entity at once and refuses logins;
2. replaces the password with a random one that nobody learns;
3. removes the user's policies;
4. revokes every token issued by the user's logins (`sys/revoke-prefix/auth/userpass/login/<username>`). This step matters: a token keeps the policies it was issued with, so new password and policies alone leave it working until it expires, and enabling the entity again would bring it back.

The userpass user stays, so the master token cannot register the name (`create` does not cover existing users) and cannot reach the keys. `scripts/disable_user.sh restore <username>` sets a new password (from `NEW_PASSWORD`, or a random one it prints once), gives back `blockchain_user` and enables the entity; the user logs in again and finds the same wallets and accounts. Tokens revoked by disable stay revoked.

What you accept: the account and the keys remain in Vault for as long as you keep them. Any admin who can update userpass users and entities can restore the user, operators with `blockchain_byok` can still export the keys, and funds at the user's addresses stay there.

**Delete.** For deployments that must remove the account completely:

```bash
vault token revoke -mode=path auth/userpass/login/<username>   # deleting the user does not revoke their tokens
vault delete auth/userpass/users/<username>
# optional: remove the entity and its aliases
vault delete identity/entity/id/<entity id>
```

What you accept: the name is free again. The master token, or anyone who can create userpass users, can register it and sign with, or spend from, the keys left under it. Deleting the entity does not change this: the keys are found by name.

**Recommended practice.**

* Disable by default.
* Delete only when a rule requires it. Before you delete, deal with the user's keys, because the plugin cannot destroy them: move the funds at every address of the user's wallets and accounts to addresses the user no longer controls, or export the keys to where they must go (see [BYOK](#api--byok-bring-your-own-key)), and confirm that nothing of value is left. Then revoke the tokens and delete the user.
* If the name must stay unusable after deletion, register it again yourself as an admin and disable it with the script.

#### Migrating an existing deployment

Earlier versions of these policies let the master token write `identity/entity` and `identity/entity-alias`, register any name with any policy, and import mnemonics, and the user policy bound keys to the entity name. A master token that was misused or leaked could have taken over users' keys in those ways. Do the steps below as root or an admin, in order: the new user policy takes effect on each user's next request, so check the names before you write it. Set `ACC` to your userpass mount accessor (`vault auth list`).

1. **Take stock.** List the userpass users and the names that hold keys:

   ```bash
   vault list auth/userpass/users
   vault list blockchain/wallets/
   vault list blockchain/accounts/
   ```

   Every name that holds keys should belong to a userpass user or to the service.

2. **Check that each user's keys are under their username.** The old user policy used the entity name, the new one uses the userpass alias name, which is the username. The registration flow named both the same, so for most users nothing changes. This lists users whose entity has another name that holds keys:

   ```bash
   KEYS="$( { vault list -format=json blockchain/wallets/; vault list -format=json blockchain/accounts/; } 2>/dev/null | jq -s 'add // []')"
   for u in $(vault list -format=json auth/userpass/users | jq -r '.[]'); do
     e="$(vault write -format=json identity/lookup/entity alias_name="$u" alias_mount_accessor="$ACC" | jq -r '.data.name // empty')"
     if [ -n "$e" ] && [ "$e" != "$u" ] && printf '%s' "$KEYS" | jq -e --arg e "$e" 'index($e) != null' >/dev/null; then
       echo "$u: keys under entity name $e"
     fi
   done
   ```

   For each user listed, first find out why the names differ (step 3): a renamed entity can mean a takeover. If the keys do belong to that user, the new policy no longer reaches them, and the plugin cannot rename wallets or accounts. Give that user a policy for the old name:

   ```bash
   vault policy write legacy-<username> - <<'HCL'
   path "blockchain/wallets/<entity name>/*" {
       capabilities = [ "create", "read", "update", "list" ]
   }
   path "blockchain/accounts/<entity name>/*" {
       capabilities = [ "create", "read", "update", "list" ]
   }
   HCL
   vault write auth/userpass/users/<username>/policies token_policies=blockchain_user,legacy-<username>
   ```

3. **Audit what the master token may have done.**

   * Users with a policy other than the user policy. Any that an admin did not give on purpose (for example `blockchain_byok` to an operator) were not created by the registration flow:

     ```bash
     for u in $(vault list -format=json auth/userpass/users | jq -r '.[]'); do
       vault read -format=json "auth/userpass/users/$u" |
         jq -c --arg u "$u" '{user: $u, policies: ((.data.token_policies // []) + (.data.policies // []) | unique)} | select(.policies != ["blockchain_user"])'
     done
     ```

   * Entities and groups that carry policies, disabled entities, entities with no userpass login, and entities or aliases changed after they were created. A policy on an entity or group applies to every token of its members. A change time later than the creation time is only a hint: the old registration flow wrote the entity and then its alias.

     ```bash
     for id in $(vault list -format=json identity/entity/id | jq -r '.[]'); do
       vault read -format=json "identity/entity/id/$id" | jq -c --arg acc "$ACC" '.data
         | {id, name, policies, disabled, created: .creation_time, updated: .last_update_time,
            userpass: [.aliases[] | select(.mount_accessor == $acc) | {name, created: .creation_time, updated: .last_update_time}]}
         | select((.policies | length) > 0 or .disabled or (.userpass | length) == 0
                  or .updated != .created or any(.userpass[]; .updated != .created))'
     done
     for id in $(vault list -format=json identity/group/id 2>/dev/null | jq -r '.[]'); do
       vault read -format=json "identity/group/id/$id" | jq -c '.data | {name, policies, member_entity_ids, member_group_ids} | select((.policies | length) > 0)'
     done
     ```

   * If an audit device was enabled, its log is the only record of what the master token wrote, including wallets it imported: the plugin does not record whether a wallet was created or imported. Policy names and paths are not HMAC'd, so with a file audit device:

     ```bash
     # Identity writes, user registrations and imports by the master token
     jq -c 'select(.type == "response" and (.auth.policies // [] | index("blockchain_master"))
                   and (.request.path | test("^identity/|^auth/userpass/users/|/import$")))
            | {time, path: .request.path, op: .request.operation, error}' audit.log
     # Every BYOK export, by login
     jq -c 'select(.type == "response" and (.request.path | startswith("blockchain/byok/export/")))
            | {time, path: .request.path, who: .auth.display_name, error}' audit.log
     ```

   Remove what you find: reset a user's policies with `vault write auth/userpass/users/<username>/policies token_policies=blockchain_user`, or disable or delete the user as in [Deleting and disabling users](#deleting-and-disabling-users), clear policies with `vault write identity/entity/id/<id> policies=""` (`identity/group/id/<id>` for groups), and revoke the tokens a login already has with `vault token revoke -mode=path auth/userpass/login/<username>`. Treat a wallet the master token imported as known to whoever held the token: create a new wallet and move its funds on chain.

4. **Write the new policies and update the registration service together.** With the new master policy, writes to `identity/*`, policies other than `blockchain_user`, and wallet import return `403`.

   ```bash
   sed "s/<userpass_accessor>/$ACC/g" configs/blockchain_user.hcl | vault policy write blockchain_user -
   vault policy write blockchain_master configs/blockchain_master.hcl
   ```

   Existing master and user tokens follow the new policies on their next request.

5. **Replace the master token if it may have leaked** or step 3 found anything. Create a new one for the registration service (`vault token create -policy=blockchain_master`, or through the auth method the service uses), switch the service to it, then revoke the old one with `vault token revoke -accessor <accessor>`.

Grant `blockchain_byok` as a token policy of the operator's login, not on an entity or group.

---

## API — Wallet Mode (HD)

Accounts are derived from a BIP-39 mnemonic at `m/44'/60'/0'/0/<index>`. The mnemonic is stored in Vault and never returned. Indices are allocated in order by a **counter** (with per-wallet locking on each Vault active node). `LIST .../accounts/` returns **all** stored index keys (sorted only; no range filter). For a bounded inclusive range of **`start`..`end`** with **address** and **derivation_path** for each index, use **`GET .../accounts?start=N&end=M`** (see below). `LIST` is not a preview of unused counter slots.

### Wallets

| Method | Path |
| ------ | ---- |
| `LIST` | `blockchain/wallets/` |
| `POST` | `blockchain/wallets/:wallet_id/create` — generate a random 24-word mnemonic. |
| `POST` | `blockchain/wallets/:wallet_id/import` — import an existing mnemonic. |

#### Parameters

##### `LIST blockchain/wallets/`

No parameters.

**Response:** Vault list payload with `keys` — sorted `wallet_id` strings that appear under the `wallets/` storage prefix (in normal operation these correspond to wallets created via `create` or `import`).

##### `POST blockchain/wallets/:wallet_id/create`

* `wallet_id` `(string: <required>)` - Logical wallet identifier in the path.

**Response:** `{ "wallet_id": "alice" }`. If `wallet_id` already has a wallet, the request is refused with `409` `wallet_id already exists`.

##### `POST blockchain/wallets/:wallet_id/import`

* `wallet_id` `(string: <required>)` - Logical wallet identifier in the path.
* `mnemonic` `(string: <required>)` - BIP-39 mnemonic phrase (English wordlist). It is NFKD-normalized (as BIP-39 requires), lowercased, and its words are joined with single spaces before it is validated and stored, so a phrase pasted with a trailing newline, extra spaces, capitals, ligatures, or full-width letters gives the same addresses as MetaMask or ethers.js.

**Response:** `{ "wallet_id": "alice" }`. If `wallet_id` already has a wallet, the request is refused with `409` `wallet_id already exists`.

### Derived Accounts

New accounts are assigned the next free **address index** from a per-wallet counter (serialized with a mutex on each Vault active node). Storage holds public metadata per index; the mnemonic is never returned.

| Method | Path |
| ------ | ---- |
| `LIST` | `blockchain/wallets/:wallet_id/accounts/` |
| `POST` | `blockchain/wallets/:wallet_id/accounts` — create **one** derived account at the next counter index (`Create` and `Update` are both wired for Vault HTTP routing). |
| `POST` | `blockchain/wallets/:wallet_id/accounts/batch` — create **many** accounts in one request (see below). |
| `GET`  | `blockchain/wallets/:wallet_id/accounts` — read metadata for every index in an inclusive **`start`..`end`** range (query params; see below). |
| `GET`  | `blockchain/wallets/:wallet_id/accounts/:index` — read stored address and derivation path for a **decimal** non-negative index (`0..2147483647`). |

#### Parameters

##### `LIST blockchain/wallets/:wallet_id/accounts/`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.

**Response:** Vault list payload with `keys` — sorted decimal index strings for which a derived account record exists (not the counter “next index” itself). There is **no** `start`/`end` filtering on `LIST`; use **`GET .../accounts?start=N&end=M`** for a bounded index range with full metadata.

##### `GET blockchain/wallets/:wallet_id/accounts`

Range read — returns full metadata for every index in an inclusive `start`..`end` window. Use `vault read` or HTTP `GET` with query parameters.

```bash
vault read blockchain/wallets/alice/accounts start=2 end=5
# curl equivalent:
# curl -H "X-Vault-Token: $VAULT_TOKEN" \
#   "$VAULT_ADDR/v1/blockchain/wallets/alice/accounts?start=2&end=5"
```

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `start` `(string: <required>)` - Inclusive lower index (decimal non-negative; max `2147483647`).
* `end` `(string: <required>)` - Inclusive upper index (same bounds). Must satisfy `start <= end`.
* Span limit: **`end - start + 1` ≤ `10000`**. Every index in the range must already exist in storage; otherwise the plugin returns an error (no partial payload).

**Response:** `{ "wallet_id": "...", "accounts": [ { "account_index": "...", "address": "0x...", "derivation_path": "..." }, ... ] }` — one element per index from `start` through `end`, in order.

##### `POST blockchain/wallets/:wallet_id/accounts`

Vault refuses a write to a path ending in `/` (`cannot write to a path ending in '/'`), so call the HTTP API without the trailing slash. The `vault` CLI removes it on its own: `vault write -force blockchain/wallets/:wallet_id/accounts/` also works.

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.

**Response:** `{ "address": "0x...", "account_index": "0", "derivation_path": "m/44'/60'/0'/0/0" }`

##### `POST blockchain/wallets/:wallet_id/accounts/batch`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `count` `(string: <required>)` - Number of accounts to create in one call. Must be a positive integer **`1`..`10000`**. The plugin rejects the **entire** request up front if any index in the batch would exceed the BIP-44 address index maximum (`2147483647`), so you do not get a half-applied batch for that case.

**Response:** `{ "wallet_id": "...", "accounts": [ { "account_index": "...", "address": "0x...", "derivation_path": "..." }, ... ] }`

If the batch is rejected because it would exceed the BIP-44 index bound, **no** new accounts are written for that request. If a **storage** error occurs partway through an otherwise valid batch, accounts already persisted in that call remain (there is no multi-key transaction).

##### `GET blockchain/wallets/:wallet_id/accounts/:index`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path (decimal `0..2147483647`).

**Response:** `{ "address": "0x...", "account_index": "0", "derivation_path": "m/44'/60'/0'/0/0" }`

### Wallet Sign Transaction

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/sign-tx/legacy` (EIP-155 type-0) |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/sign-tx/eip1559` (London type-2) |

**Response (both):**
```json
{
  "type": "legacy",
  "transaction_hash": "0x...",
  "signed_transaction": "0x...",
  "address_from": "0x...",
  "address_to": "0x...",
  "value": "0",
  "gas_limit": 21000,
  "gas_price": "0"
}
```

#### Parameters

##### `POST blockchain/wallets/:wallet_id/accounts/:index/sign-tx/legacy`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `chain_id` `(string: <required>)` - Chain ID (decimal or 0x-prefixed hex), greater than 0. Alias: `chainID`.
* `nonce` `(string: <optional>)` - Transaction nonce (decimal or 0x-prefixed hex). Default `0`.
* `to` `(string: <optional>)` - Recipient address: 40 hex characters, optional `0x` prefix. A mixed-case address must carry a valid EIP-55 checksum. Alias: `address_to`. Omit for contract creation, which then requires `data`. An empty string is refused, not read as contract creation.
* `value` `(string: <optional>)` - Value in wei (decimal or 0x-prefixed hex). Alias: `amount`. Default `0`.
* `gas_limit` `(string: <optional>)` - Gas limit (decimal or 0x-prefixed hex). Default `21000`.
* `gas_price` `(string: <optional>)` - Gas price in wei (decimal or 0x-prefixed hex). Default `0`.
* `data` `(string: <optional>)` - Transaction calldata as 0x-prefixed hex, or the contract bytecode when `to` is omitted. Default empty; required for contract creation.

##### `POST blockchain/wallets/:wallet_id/accounts/:index/sign-tx/eip1559`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `chain_id` `(string: <required>)` - Chain ID (decimal or 0x-prefixed hex), greater than 0. Alias: `chainID`.
* `nonce` `(string: <optional>)` - Transaction nonce (decimal or 0x-prefixed hex). Default `0`.
* `to` `(string: <optional>)` - Recipient address: 40 hex characters, optional `0x` prefix. A mixed-case address must carry a valid EIP-55 checksum. Alias: `address_to`. Omit for contract creation, which then requires `data`. An empty string is refused, not read as contract creation.
* `value` `(string: <optional>)` - Value in wei (decimal or 0x-prefixed hex). Alias: `amount`. Default `0`.
* `gas_limit` `(string: <optional>)` - Gas limit (decimal or 0x-prefixed hex). Default `21000`.
* `max_fee_per_gas` `(string: <required>)` - Max fee per gas in wei (decimal or 0x-prefixed hex). Alias: `maxFeePerGas`.
* `max_priority_fee_per_gas` `(string: <required>)` - Max priority fee per gas in wei (decimal or 0x-prefixed hex). Alias: `maxPriorityFeePerGas`.
* `access_list` `(string: <optional>)` - EIP-2930 access list as JSON array.
* `data` `(string: <optional>)` - Transaction calldata as 0x-prefixed hex, or the contract bytecode when `to` is omitted. Default empty; required for contract creation.

Every number is a non-negative integer, in decimal or as 0x-prefixed hex, and must fit the field: 256 bits for amounts and fees, 64 bits for `nonce` and `gas_limit`. A field that is present but malformed, such as `1.5`, `1e18`, `-1`, or `21000abc`, or a `to` that is not a valid address, is refused with HTTP 400 and nothing is signed. It is never replaced by a default or by the zero address. A field and its alias, such as `value` and `amount` or `to` and `address_to`, may both be sent only if both are valid and they agree; otherwise the request is refused. Each field must be a string or a JSON number, and a JSON number must be an integer below 2^53 (`9007199254740992`); send larger values, which most wei amounts are, as a string, since a JSON number that large may already have been rounded. `null` or `true`/`false` is refused rather than read as omitted, `1`, or `0`, so leave a field out to get its default (and leave `to` out for contract creation). `"to": ""` is refused for the same reason, and so is a transaction with neither `to` nor `data`: it would deploy a contract with no code, and any `value` sent with it could never be moved again.

### Wallet Sign Data

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/sign` |

#### Parameters

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `data` `(string: <required>)` - 0x-prefixed hex payload to Keccak-256 hash and sign. A missing `0x` prefix, odd length, or non-hex character is rejected with `400` (for example `decode data hex: hex string without 0x prefix`).

**Response:** `{ "signature": "0x...", "address": "0x..." }`

### Wallet Sign Hash

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/sign-hash` |

Signs a 32-byte hash the caller has already computed. See [Sign Hash](#sign-hash) for the format and the policy warning.

#### Parameters

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `hash` `(string: <required>)` - 0x-prefixed hex of the 32-byte hash to sign (`0x` plus 64 hex characters).

**Response:** `{ "signature": "0x...", "address": "0x..." }`

### Wallet Sign EIP-712

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/sign-eip712` |

#### Parameters

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `payload` `(string: <required>)` - The complete EIP-712 JSON payload (contains `domain`, `types`, `primaryType`, `message`).

**Response:** `{ "signature": "0x...", "address": "0x..." }`

### Wallet Encrypt / Decrypt Data

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/encrypt` |
| `POST` | `blockchain/wallets/:wallet_id/accounts/:index/decrypt` |

#### Parameters

##### `POST blockchain/wallets/:wallet_id/accounts/:index/encrypt`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `data` `(string: <required>)` - 0x-prefixed hex plaintext to encrypt (ECIES). A missing or empty value, missing `0x` prefix, odd length, or non-hex character is rejected with `400`.

**Response:** `{ "ciphertext": "0x..." }`

##### `POST blockchain/wallets/:wallet_id/accounts/:index/decrypt`

* `wallet_id` `(string: <required>)` - Wallet identifier in the path.
* `index` `(string: <required>)` - BIP-44 address index in the path.
* `data` `(string: <required>)` - 0x-prefixed hex ciphertext to decrypt (ECIES). Bad hex, or a ciphertext that was modified, truncated, or encrypted to a different key, is rejected with `400`.

**Response:** `{ "plaintext": "0x..." }`

---

## API — Single-Key Account Mode

Each account holds one independently generated or imported ECDSA key pair.

### Accounts

| Method | Path |
| ------ | ---- |
| `LIST` | `blockchain/accounts/` |
| `POST` | `blockchain/accounts/:name/address` — generate a new key pair. |
| `GET`  | `blockchain/accounts/:name/address` — read account metadata. |
| `POST` | `blockchain/accounts/:name/import` — import an existing private key. |

#### Parameters

##### `LIST blockchain/accounts/`

No parameters.

##### `POST blockchain/accounts/:name/address`

* `name` `(string: <required>)` - Logical account name (or UUID) in the path.

**Response:** `{ "address": "0x..." }`

##### `GET blockchain/accounts/:name/address`

* `name` `(string: <required>)` - Logical account name in the path.

**Response:** `{ "address": "0x...", "public_key": "..." }`

##### `POST blockchain/accounts/:name/import`

* `name` `(string: <required>)` - Logical account name in the path.
* `private_key` `(string: <required>)` - ECDSA private key as a hex string (optional `0x` prefix).

**Response:** `{ "address": "0x..." }`

### Sign Transaction

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/accounts/:name/sign-tx/legacy` |
| `POST` | `blockchain/accounts/:name/sign-tx/eip1559` |

**Response (both):**
```json
{
  "type": "legacy",
  "transaction_hash": "0x...",
  "signed_transaction": "0x...",
  "address_from": "0x...",
  "address_to": "0x...",
  "value": "0",
  "gas_limit": 21000,
  "gas_price": "0"
}
```

#### Parameters

##### `POST blockchain/accounts/:name/sign-tx/legacy`

* `name` `(string: <required>)` - Logical account name in the path.
* `chain_id` `(string: <required>)` - Chain ID (decimal or 0x-prefixed hex), greater than 0. Alias: `chainID`.
* `nonce` `(string: <optional>)` - Transaction nonce (decimal or 0x-prefixed hex). Default `0`.
* `to` `(string: <optional>)` - Recipient address: 40 hex characters, optional `0x` prefix. A mixed-case address must carry a valid EIP-55 checksum. Alias: `address_to`. Omit for contract creation, which then requires `data`. An empty string is refused, not read as contract creation.
* `value` `(string: <optional>)` - Value in wei (decimal or 0x-prefixed hex). Alias: `amount`. Default `0`.
* `gas_limit` `(string: <optional>)` - Gas limit (decimal or 0x-prefixed hex). Default `21000`.
* `gas_price` `(string: <optional>)` - Gas price in wei (decimal or 0x-prefixed hex). Default `0`.
* `data` `(string: <optional>)` - Transaction calldata as 0x-prefixed hex, or the contract bytecode when `to` is omitted. Default empty; required for contract creation.

##### `POST blockchain/accounts/:name/sign-tx/eip1559`

* `name` `(string: <required>)` - Logical account name in the path.
* `chain_id` `(string: <required>)` - Chain ID (decimal or 0x-prefixed hex), greater than 0. Alias: `chainID`.
* `nonce` `(string: <optional>)` - Transaction nonce (decimal or 0x-prefixed hex). Default `0`.
* `to` `(string: <optional>)` - Recipient address: 40 hex characters, optional `0x` prefix. A mixed-case address must carry a valid EIP-55 checksum. Alias: `address_to`. Omit for contract creation, which then requires `data`. An empty string is refused, not read as contract creation.
* `value` `(string: <optional>)` - Value in wei (decimal or 0x-prefixed hex). Alias: `amount`. Default `0`.
* `gas_limit` `(string: <optional>)` - Gas limit (decimal or 0x-prefixed hex). Default `21000`.
* `max_fee_per_gas` `(string: <required>)` - Max fee per gas in wei (decimal or 0x-prefixed hex). Alias: `maxFeePerGas`.
* `max_priority_fee_per_gas` `(string: <required>)` - Max priority fee per gas in wei (decimal or 0x-prefixed hex). Alias: `maxPriorityFeePerGas`.
* `access_list` `(string: <optional>)` - EIP-2930 access list as JSON array.
* `data` `(string: <optional>)` - Transaction calldata as 0x-prefixed hex, or the contract bytecode when `to` is omitted. Default empty; required for contract creation.

Numbers and `to` are validated as for [wallet sign-tx](#wallet-sign-transaction): malformed input is refused with HTTP 400 and nothing is signed.

### Sign Data

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/accounts/:name/sign` |

#### Parameters

* `name` `(string: <required>)` - Logical account name in the path.
* `data` `(string: <required>)` - 0x-prefixed hex payload to Keccak-256 hash and sign. A missing `0x` prefix, odd length, or non-hex character is rejected with `400` (for example `decode data hex: hex string without 0x prefix`).

**Response:** `{ "signature": "0x...", "address": "0x..." }`

### Sign Hash

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/accounts/:name/sign-hash` |

Signs a 32-byte hash the caller has already computed, for callers that do not send the content to Vault (the same way a Key Manager or HSM is called). Vault sees only the hash and cannot recover the content from it.

The hash is signed as is: Vault does not apply Keccak-256 and does not add the EIP-191 (`personal_sign`) prefix. The caller computes the digest, for example `keccak256("\x19Ethereum Signed Message:\n" + len + message)` for `personal_sign`, the EIP-712 digest, or a transaction signing hash. The signature uses the same format as `sign` and `sign-eip712`: 65 bytes `r || s || v` with `v` = `0` or `1` (add 27 for `ecrecover` in Solidity or `personal_sign` style checks; for EIP-155 legacy transactions use `chain_id * 2 + 35 + v`).

Every key this plugin signs with lives in Vault storage: generated or imported single-key accounts and HD-derived accounts. `sign-hash` works the same for all of them. vault-blockchain does not sign through an external HSM or KMS; BYOK only exports a wrapped copy and the key stays in Vault, so `sign-hash` keeps working for exported keys. The copy in the HSM or KMS is signed through that HSM or KMS, not through this plugin.

#### Parameters

* `name` `(string: <required>)` - Logical account name in the path.
* `hash` `(string: <required>)` - 0x-prefixed hex of the 32-byte hash to sign (`0x` plus 64 hex characters), the same encoding `sign` takes for `data`. A missing `0x` prefix, odd length, non-hex character, or any length other than 32 bytes is rejected with `400` (for example `decode hash hex: hex string without 0x prefix`).

**Response:** `{ "signature": "0x...", "address": "0x..." }`

#### Policy

`sign-hash` signs any 32 bytes, including transaction hashes and EIP-712 digests. A token that can call it can sign anything the account can sign, and Vault cannot check what the hash stands for. The other sign paths at least see the content, so a policy or audit log can tell what was signed; with `sign-hash`, the audit log shows only the hash (HMAC'd by default).

`sign-hash` is not the only path that can do this. `sign` signs the Keccak-256 of `data` with no prefix, and a transaction hash is the Keccak-256 of the transaction's RLP encoding and an EIP-712 digest is the Keccak-256 of `0x1901 || domainSeparator || hashStruct(message)`. A caller who passes that encoding as `data` gets the same signature `sign-hash` returns for the hash, and Vault does not check what `data` is. Denying `sign-hash` alone therefore does not stop a token from signing arbitrary transactions or digests: to withhold that, deny `sign` and `sign-hash` together.

Both are separate paths, so a policy can grant or deny them on their own. The policy in `configs/blockchain_user.hcl` grants every path under the user's own wallets and accounts, `sign` and `sign-hash` included. To withhold them, add these `deny` rules, either to that policy (they are in it, commented out) or to another policy attached to the same token:

```hcl
path "blockchain/wallets/{{identity.entity.aliases.<userpass_accessor>.name}}/accounts/+/sign" {
    capabilities = [ "deny" ]
}

path "blockchain/wallets/{{identity.entity.aliases.<userpass_accessor>.name}}/accounts/+/sign-hash" {
    capabilities = [ "deny" ]
}

path "blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/sign" {
    capabilities = [ "deny" ]
}

path "blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/sign-hash" {
    capabilities = [ "deny" ]
}
```

Keep the templated name. Vault merges every policy attached to a token and uses the most specific matching rule, and a rule whose first wildcard comes earlier is less specific. `blockchain/accounts/+/sign-hash` loses to `blockchain/accounts/{{identity.entity.aliases.<userpass_accessor>.name}}/*`, so a `deny` written with `+` in place of the name does not take effect.

### Sign EIP-712

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/accounts/:name/sign-eip712` |

#### Parameters

* `name` `(string: <required>)` - Logical account name in the path.
* `payload` `(string: <required>)` - The complete EIP-712 JSON payload (contains `domain`, `types`, `primaryType`, `message`).

**Response:** `{ "signature": "0x...", "address": "0x..." }`

### Encrypt / Decrypt Data

| Method | Path |
| ------ | ---- |
| `POST` | `blockchain/accounts/:name/encrypt` |
| `POST` | `blockchain/accounts/:name/decrypt` |

#### Parameters

##### `POST blockchain/accounts/:name/encrypt`

* `name` `(string: <required>)` - Logical account name in the path.
* `data` `(string: <required>)` - 0x-prefixed hex plaintext to encrypt (ECIES). A missing or empty value, missing `0x` prefix, odd length, or non-hex character is rejected with `400`.

**Response:** `{ "ciphertext": "0x..." }`

##### `POST blockchain/accounts/:name/decrypt`

* `name` `(string: <required>)` - Logical account name in the path.
* `data` `(string: <required>)` - 0x-prefixed hex ciphertext to decrypt (ECIES). Bad hex, or a ciphertext that was modified, truncated, or encrypted to a different key, is rejected with `400`.

**Response:** `{ "plaintext": "0x..." }`


## API — BYOK (Bring Your Own Key)

BYOK moves a secp256k1 private key, either a single-key account's or one derived account of an HD wallet, or the BIP-39 seed of an HD wallet, from vault-blockchain to another key store, such as an HSM, without the key ever being in the clear in transit. The receiving side creates a key exchange key (KEK), an RSA key pair whose private half never leaves it. vault-blockchain wraps the key with the KEK public key and returns a `.byok` blob. Only the receiving side can unwrap it.

| What moves | Path | Receiving side |
| ---------- | ---- | -------------- |
| secp256k1 private key | `byok/export/account/:name` | the other store |
| secp256k1 private key of one HD wallet account | `byok/export/wallet/:wallet_id/accounts/:index` | the other store; no BIP-32 needed |
| HD wallet BIP-39 seed | `byok/export/wallet/:wallet_id` | the other store; needs BIP-32 to derive accounts |

Cloud KMSs (AWS KMS, Google Cloud KMS, Azure Key Vault) have no BIP-32, so they can take a single-key account or one derived account of a wallet, but not a wallet seed.

Keys only move out of vault-blockchain through BYOK. To bring an existing key into vault-blockchain, use `accounts/:name/import` (private key) or `wallets/:wallet_id/import` (mnemonic).

The format follows the [Azure Key Vault BYOK specification](https://learn.microsoft.com/azure/key-vault/keys/byok-specification).

### Supported HSMs

These HSMs were tested as the receiving side with KEKs of 2048, 3072, and 4096 bits. The guides list the PKCS#11 call sequence, the templates, and what is specific to each HSM.

| HSM | Guide |
| --- | ----- |
| Thales Luna HSM 7 | [docs/integrations/LunaHSM-integration.md](docs/integrations/LunaHSM-integration.md) |
| SoftHSM2 | [docs/integrations/SoftHSM-integration.md](docs/integrations/SoftHSM-integration.md) |

Other PKCS#11 HSMs follow the same steps; see [docs/integrations](docs/integrations/README.md). Wallet seed export uses the same unwrap steps; deriving accounts from the seed needs BIP-32 in the HSM, which SoftHSM2 does not have (see [HD Wallet Seed](docs/integrations/README.md#hd-wallet-seed)).

### Supported Cloud KMSs

| Cloud KMS | Guide |
| --------- | ----- |
| AWS KMS | [docs/integrations/AWS-KMS-integration.md](docs/integrations/AWS-KMS-integration.md) |
| Google Cloud KMS | [docs/integrations/GCP-Cloud-KMS-integration.md](docs/integrations/GCP-Cloud-KMS-integration.md) |
| Azure Key Vault | [docs/integrations/Azure-Key-Vault-integration.md](docs/integrations/Azure-Key-Vault-integration.md) |

### Transfer Format

A `.byok` file is JSON:

```json
{
  "schema_version": "1.0.0",
  "header": { "kid": "<kek id>", "alg": "dir", "enc": "CKM_RSA_AES_KEY_WRAP" },
  "ciphertext": "<base64url, no padding>",
  "generator": "<tool name and version>",
  "key_type": "bip39-seed"
}
```

* `kid` is the receiving KEK's identifier, chosen by the receiving side and passed to the export call.
* `ciphertext` is `RSA-OAEP(KEK public key, AES key)` followed by `AES-KWP(AES key, private key)`. The RSA part is exactly as long as the KEK modulus (256 bytes for a 2048-bit KEK), which is how the two parts are split.
* RSA-OAEP uses SHA-1 for both the hash and MGF1, with an empty label. This is fixed by the Azure format and is what HSMs expect.
* AES-KWP is AES Key Wrap with Padding (RFC 5649). vault-blockchain always uses a 256-bit AES key.
* The wrapped private key is a PKCS#8 `PrivateKeyInfo` (DER) holding an RFC 5915 `ECPrivateKey` on secp256k1 (OID `1.3.132.0.10`).
* `key_type` is optional and not part of the Azure format. It is absent for a private key, including one derived from a wallet. `byok/export/wallet/:wallet_id` sets it to `bip39-seed`; the wrapped value is then the raw 64-byte BIP-39 seed instead of PKCS#8 (see [Wallet Export](#wallet-export)).
* The export response returns the whole `.byok` file Base64 encoded (standard alphabet) as `byok_blob`, except with `format=ciphertext` (see [Output Formats](#output-formats)).

### Output Formats

Every export call takes an optional `format`:

| `format` | Response field | Value | For |
| -------- | -------------- | ----- | --- |
| `byok` (default) | `byok_blob` | The whole `.byok` file, Base64 encoded (standard alphabet) | Azure Key Vault, which imports the `.byok` file as it is |
| `ciphertext` | `wrapped_key` | The bytes of the `.byok` `ciphertext` (`RSA-OAEP part \|\| AES-KWP part`), Base64 encoded (standard alphabet), without the JSON envelope | AWS KMS and Google Cloud KMS, which take these bytes as the encrypted key material, and PKCS#11 unwrap |

Both formats wrap the key the same way; `ciphertext` only leaves out the envelope. `kid` is still required with `ciphertext`, although it is not in the output. The other response fields, including `kek_public_key_sha256`, are the same in both formats. A wallet seed export keeps `key_type` in the response, since there is no envelope to carry it. An empty or `null` `format` means `byok`; any other value is refused with a 400.

### Export

#### Account Export

##### `POST blockchain/byok/export/account/:name`

* `name` `(string: <required>)` - Name of the account to export, in the path.
* `kid` `(string: <required>)` - Identifier of the receiving KEK, written to the blob header (up to 1024 bytes). Required with `format=ciphertext` too, although it is then not in the output.
* `kek_public_key_pem` `(string: <required>)` - Receiving KEK public key as PEM, `PUBLIC KEY` or `RSA PUBLIC KEY` (RSA, 2048, 3072, or 4096 bits).
* `format` `(string: "byok")` - `byok` returns the whole `.byok` file as `byok_blob`. `ciphertext` returns only the wrapped key as `wrapped_key` instead (see [Output Formats](#output-formats)). An empty or `null` value means `byok`.

**Response:** `{ "byok_blob": "<base64>", "address": "0x...", "kek_public_key_sha256": "<hex>" }`. With `format=ciphertext`, `wrapped_key` replaces `byok_blob`.

Export copies the key: the account is unchanged. Compare `kek_public_key_sha256` with the fingerprint shown by the receiving side to confirm the public key was not replaced before it reached you.

Export returns the account's private key wrapped for whatever public key the caller supplies, so it must only be granted to trusted operators. It is deliberately under `byok/export/` and not under `accounts/`: the `accounts/<username>/*` wildcard in `configs/blockchain_user.hcl` therefore does not cover it, and no deny rule is needed. `configs/blockchain_byok.hcl` is a policy for the operators who may use it. If you wrote your own policies, make sure none of them grants `blockchain/byok/*`.

| HTTP | Error | Cause |
| ---- | ----- | ----- |
| 400 | `invalid_kek_public_key` | The PEM cannot be parsed, is not RSA, is not 2048, 3072, or 4096 bits, or has an invalid public exponent. |
| 404 | `account_not_found` | No such account. |

#### Wallet Export

##### `POST blockchain/byok/export/wallet/:wallet_id`

* `wallet_id` `(string: <required>)` - Wallet to export, in the path.
* `kid` `(string: <required>)` - Identifier of the receiving KEK, written to the blob header (up to 1024 bytes). Required with `format=ciphertext` too, although it is then not in the output.
* `kek_public_key_pem` `(string: <required>)` - Receiving KEK public key as PEM, `PUBLIC KEY` or `RSA PUBLIC KEY` (RSA, 2048, 3072, or 4096 bits).
* `format` `(string: "byok")` - `byok` returns the whole `.byok` file as `byok_blob`. `ciphertext` returns only the wrapped key as `wrapped_key` instead (see [Output Formats](#output-formats)). An empty or `null` value means `byok`.

**Response:**

```json
{
  "byok_blob": "<base64>",
  "wallet_id": "alice",
  "key_type": "bip39-seed",
  "kek_public_key_sha256": "<hex>"
}
```

With `format=ciphertext`, `wrapped_key` replaces `byok_blob`.

What is exported is the wallet's BIP-39 **seed**, not its mnemonic. The seed is `PBKDF2-HMAC-SHA512(password = mnemonic, salt = "mnemonic", 2048 iterations, 64 bytes)`, the BIP-39 seed with an empty passphrase, which is what vault-blockchain derives its accounts from. The mnemonic itself never leaves vault-blockchain, and the seed cannot be turned back into it. The blob is the same `.byok` envelope as an account export; the plaintext is the raw 64-byte seed instead of PKCS#8, and the blob carries `"key_type": "bip39-seed"`.

The receiving side unwraps the seed as a 64-byte generic secret. That alone does not give it any accounts: to use the wallet, it needs BIP-32 to derive the master key from the seed and then the account keys at `m/44'/60'/0'/0/<index>`, the same path vault-blockchain uses. Not every HSM offers BIP-32; see [docs/integrations](docs/integrations/README.md#hd-wallet-seed). Compare the derived addresses with `GET wallets/:wallet_id/accounts/:index` to confirm the transfer.

Export copies the seed: the wallet and its accounts in vault-blockchain are unchanged. Compare `kek_public_key_sha256` with the fingerprint shown by the receiving side, as for an account export.

The seed gives every account of the wallet, those already created and any created later, so this endpoint is even more sensitive than account export and must only be granted to trusted operators. Like account export it is under `byok/export/`, not under `wallets/`, so the `wallets/<username>/*` wildcard in `configs/blockchain_user.hcl` does not cover it: users cannot export their own wallets. `configs/blockchain_byok.hcl` grants it to operators. If you wrote your own policies, make sure none of them grants `blockchain/byok/*`.

| HTTP | Error | Cause |
| ---- | ----- | ----- |
| 400 | `invalid_kek_public_key` | The PEM cannot be parsed, is not RSA, is not 2048, 3072, or 4096 bits, or has an invalid public exponent. |
| 404 | `wallet_not_found` | No such wallet. |

#### Derived Account Export

##### `POST blockchain/byok/export/wallet/:wallet_id/accounts/:index`

* `wallet_id` `(string: <required>)` - Wallet the account belongs to, in the path.
* `index` `(string: <required>)` - BIP-44 address index of an existing derived account (0 to 2147483647, no leading zeros), in the path.
* `kid` `(string: <required>)` - Identifier of the receiving KEK, written to the blob header (up to 1024 bytes). Required with `format=ciphertext` too, although it is then not in the output.
* `kek_public_key_pem` `(string: <required>)` - Receiving KEK public key as PEM, `PUBLIC KEY` or `RSA PUBLIC KEY` (RSA, 2048, 3072, or 4096 bits).
* `format` `(string: "byok")` - `byok` returns the whole `.byok` file as `byok_blob`. `ciphertext` returns only the wrapped key as `wrapped_key` instead (see [Output Formats](#output-formats)). An empty or `null` value means `byok`.

**Response:**

```json
{
  "byok_blob": "<base64>",
  "wallet_id": "alice",
  "account_index": "1",
  "address": "0x...",
  "derivation_path": "m/44'/60'/0'/0/1",
  "kek_public_key_sha256": "<hex>"
}
```

With `format=ciphertext`, `wrapped_key` replaces `byok_blob`.

vault-blockchain derives the private key at `m/44'/60'/0'/0/<index>`, checks that it gives the account's stored address, and wraps it exactly like an account export: PKCS#8, no `key_type`. The receiving side imports it the same way as a single-key account and does not need BIP-32, so this is the way to move a wallet account into a cloud KMS. What it receives is one plain secp256k1 key, not a wallet: each further account needs its own export.

The account must already exist (created with `POST wallets/:wallet_id/accounts` or `accounts/batch`); export never creates one. Export copies the key: the wallet and its accounts in vault-blockchain are unchanged. Only that one key leaves vault-blockchain; the seed and the other accounts do not.

Like the other exports it is under `byok/export/`, not under `wallets/`, so users cannot export their own accounts. `configs/blockchain_byok.hcl` grants it to operators. Its policy path, `blockchain/byok/export/wallet/+/accounts/+`, is separate from the seed export's `blockchain/byok/export/wallet/+`: an operator can be allowed to move single accounts without being able to take the whole wallet.

| HTTP | Error | Cause |
| ---- | ----- | ----- |
| 400 | `invalid_index` | `index` is greater than 2147483647 or has leading zeros. |
| 400 | `invalid_kek_public_key` | The PEM cannot be parsed, is not RSA, is not 2048, 3072, or 4096 bits, or has an invalid public exponent. |
| 404 | `wallet_not_found` | No such wallet. |
| 404 | `account_not_found` | The wallet exists but has no account at that index. |

### End-to-End Check

`scripts/e2e_byok.sh` exercises all of the above against a live Vault over HTTP, including the policies in `configs/`: users are refused `byok/export/`, operators are not. It unwraps the exported blobs with OpenSSL using a local RSA key in place of an HSM KEK, and checks the account key against the original, the wallet seed against a known mnemonic and the wallet's derived addresses, and a derived account's key against its address. It creates an auth mount, policies, and users, so run it against a throwaway dev server:

```bash
VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=<root token> bash scripts/e2e_byok.sh
```

### Example: Unwrapping an Export With OpenSSL

To check the wrapping format of an export without an HSM, let a local RSA key play the receiving KEK. This handles the key in the clear, so use it only with a test wallet or account. The commands need OpenSSL 3 (macOS ships LibreSSL, which lacks `kdf` and `-wrap-pad`; use `brew install openssl@3`), `jq`, and `xxd`.

```bash
# 1. A local KEK, in place of the HSM's.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out kek.pem
openssl pkey -in kek.pem -pubout -out kek_pub.pem

# 2. Export the wallet for it.
curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" \
  --data "$(jq -n --rawfile pem kek_pub.pem '{kid: "local-test", kek_public_key_pem: $pem}')" \
  "$VAULT_ADDR/v1/blockchain/byok/export/wallet/test-wallet" | jq -r .data.byok_blob | base64 -d > wallet.byok
jq -r .key_type wallet.byok   # bip39-seed

# 3. Split the ciphertext at the KEK modulus length (384 bytes for 3072 bits) and unwrap both parts.
#    b64url_decode is in docs/integrations/README.md (Shell Helpers).
jq -r .ciphertext wallet.byok | b64url_decode > ct.bin
head -c 384 ct.bin | openssl pkeyutl -decrypt -inkey kek.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1 -pkeyopt rsa_mgf1_md:sha1 -out aes.bin
tail -c +385 ct.bin > kwp.bin   # openssl enc cannot read a key wrap from a pipe
openssl enc -d -id-aes256-wrap-pad -K "$(xxd -p -c 64 aes.bin)" -iv A65959A6 -in kwp.bin -out seed.bin

# 4. The 64-byte seed equals the BIP-39 seed of the wallet's mnemonic (empty passphrase).
xxd -p -c 64 seed.bin
openssl kdf -keylen 64 -kdfopt digest:SHA512 -kdfopt pass:"$MNEMONIC" -kdfopt salt:mnemonic \
  -kdfopt iter:2048 PBKDF2 | tr -d ':' | tr 'A-F' 'a-f'
```

An account export (`byok/export/account/:name`) or a derived account export (`byok/export/wallet/:wallet_id/accounts/:index`) unwraps the same way. The plaintext is then the PKCS#8 DER private key, which `openssl pkey -inform DER -in key.der -noout -text` prints.
