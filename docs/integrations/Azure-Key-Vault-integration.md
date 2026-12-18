# Azure Key Vault Integration

This guide shows how Azure Key Vault receives a secp256k1 key exported from vault-blockchain through the BYOK API. The API itself is documented in the [BYOK section of the main README](../../README.md#api--byok-bring-your-own-key); the wrapping format and the shell helpers are in [README.md](README.md).

The `.byok` file follows the [Azure Key Vault BYOK specification](https://learn.microsoft.com/azure/key-vault/keys/byok-specification), so Azure imports it unchanged. vault-blockchain needs no Azure-specific code.

Azure Key Vault has no BIP-32. It can receive a single-key account (`byok/export/account/:name`) or one account of an HD wallet (`byok/export/wallet/:wallet_id/accounts/:index`), but not a wallet seed.

Tested on a Premium key vault in `japaneast` with Azure CLI 2.94 and KEKs of 2048, 3072, and 4096 bits, for a single-key account and an HD wallet account. Managed HSM was not tested.

> **Signing algorithm:** a secp256k1 key imported this way can only sign with the algorithm `ECDSA256`, not `ES256K`, and `ECDSA256` is only available through the REST API. See [Signatures](#signatures).

## Permissions

The key vault must be a Premium vault (or a Managed HSM): BYOK keys are HSM-protected. The tests used Azure RBAC with the **Key Vault Crypto Officer** role on the vault, which covers every step below:

| Operation | Used for |
| --------- | -------- |
| Create key | Create the KEK |
| Read key | Download the KEK public key and the imported public key |
| Import key | Import the key |
| Sign | Check that the imported key is the account's key |
| Delete key, purge | Clean up |

## vault-blockchain → Azure Key Vault

1. Create the KEK. Its key operations must be `import` only:

   ```bash
   KEK_KID=$(az keyvault key create --vault-name "$KV" -n byok-kek --kty RSA-HSM --size 3072 --ops import \
     --query key.kid -o tsv)
   az keyvault key download --vault-name "$KV" -n byok-kek -e PEM -f kek_pub.pem
   ```

   `--size` can be 2048, 3072, or 4096. `KEK_KID` includes the key version. The KEK does not expire and can be used for any number of imports.

2. Export from vault-blockchain with the KEK's `kid`. Azure uses the `kid` in the blob to find the KEK:

   ```bash
   curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" \
     --data "$(jq -n --arg kid "$KEK_KID" --rawfile pem kek_pub.pem '{kid: $kid, kek_public_key_pem: $pem}')" \
     "$VAULT_ADDR/v1/blockchain/byok/export/account/alice" > export.json
   jq -r .data.kek_public_key_sha256 export.json   # equals the fingerprint of kek_pub.pem
   jq -r .data.byok_blob export.json | openssl base64 -d -A > alice.byok
   ```

3. Import:

   ```bash
   az keyvault key import --vault-name "$KV" -n alice --kty EC --curve P-256K --protection hsm \
     --byok-file alice.byok --ops sign verify
   ```

   Azure CLI 2.94 does not accept `--kty EC-HSM`; use `--kty EC --protection hsm`. Through the REST API, send the whole `.byok` file, base64 encoded, as `key.key_hsm`.

4. Check the public key:

   ```bash
   az keyvault key download --vault-name "$KV" -n alice -e PEM -f kv_pub.pem
   openssl pkey -pubin -in kv_pub.pem -outform DER | tail -c 64 | xxd -p -c 200   # equals public_key from GET accounts/alice/address
   openssl pkey -pubin -in kv_pub.pem -outform DER | tail -c 64 | openssl dgst -keccak-256 -binary | tail -c 20 | xxd -p   # the account's address, without 0x
   ```

   `GET accounts/alice/address` returns the address with a `0x` prefix in EIP-55 mixed case; compare it without the prefix and without regard to case. For an HD wallet account, compare it the same way with `address` in the export response. Use the PEM or the JWK from the REST API: the JWK printed by `az keyvault key show` has `x` and `y` in standard base64, not base64url.

5. Sign a 32-byte digest in Azure Key Vault and verify it with the public key checked in step 4:

   ```bash
   printf 'byok test' | openssl dgst -keccak-256 -binary > digest.bin
   TOKEN=$(az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv)
   curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     --data "$(jq -n --arg v "$(b64url_encode < digest.bin)" '{alg: "ECDSA256", value: $v}')" \
     "https://$KV.vault.azure.net/keys/alice/sign?api-version=7.6" | jq -r .value | b64url_decode > sig.bin

   # sig.bin is r || s; openssl needs DER
   r=$(head -c 32 sig.bin | xxd -p -c 64); s=$(tail -c 32 sig.bin | xxd -p -c 64)
   printf 'asn1=SEQUENCE:sig\n[sig]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' "$r" "$s" > sig.cnf
   openssl asn1parse -genconf sig.cnf -out sig.der -noout
   openssl pkeyutl -verify -pubin -inkey kv_pub.pem -in digest.bin -sigfile sig.der
   ```

   Azure signs the 32 bytes as given and does not hash them again.

Export copies the key: the account in vault-blockchain is unchanged.

## Signatures

Azure stores a secp256k1 key imported with BYOK with the curve name `SECP256K1`, although the import request says `P-256K`. A secp256k1 key created inside Azure has the curve name `P-256K`. The signing algorithm has to match the curve name:

| Key | Curve name | `ES256K` | `ECDSA256` |
| --- | ---------- | -------- | ---------- |
| Imported with BYOK | `SECP256K1` | Rejected: `Key and signing algorithm are incompatible` | Works |
| Created in Azure | `P-256K` | Works | Rejected |

Both algorithms do the same thing: ECDSA over secp256k1 on a 32-byte digest, returning a 64-byte `r || s`. Only the name check differs. The tested behaviour:

* It does not depend on vault-blockchain: a standard PKCS#8 secp256k1 key wrapped with OpenSSL is stored as `SECP256K1` too.
* It is the same with API versions 7.4, 7.5, 7.6, and 2025-07-01.
* Importing with the curve name `SECP256K1` is rejected.
* `az keyvault key sign` does not accept `ECDSA256`. Call the REST API, or pass the string to an SDK that accepts other algorithm names.

`ECDSA256` is not in the Azure documentation, so Azure may change this behaviour. Check signing again after upgrading the API version or the SDK.

The signature has no recovery id, and Azure does not say whether `s` is normalised. For Ethereum, replace `s` with `n - s` when `s > n/2` and find the recovery id `v` by recovering the public key with 0 and 1 ([Signatures](README.md#signatures)).

## Key Lifecycle

- Importing into an existing key name always succeeds, even with a different account's key: it creates a new version. A `kid` without a version then signs with the new key. Use one key name per account, or a versioned `kid`.
- Deleted keys and key vaults stay soft-deleted for the retention period (7 to 90 days) and keep their names until they are purged. With purge protection on, they cannot be purged early.
- HSM-protected keys, including the KEK, are billed per key per month until they are deleted.

## Troubleshooting

| Error | Likely cause |
| ----- | ------------ |
| `BadParameter: Unable to import BYOK blob with this KEK.` | The blob was wrapped with a different public key than the KEK that the `kid` names, it was modified, or `--curve` is not `P-256K`. Check the `kid`, the PEM, and `--curve`, then export again. |
| `Forbidden: Operation import is not permitted on this key.` (`KeyOperationForbidden`) | The KEK was created without the `import` key operation. Create a new KEK with `--ops import`. |
| `KeyNotFound` | The `kid` names a key that does not exist in this vault. |
| `BadParameter: Key and signing algorithm are incompatible` | `ES256K` on an imported key. Use `ECDSA256` (see [Signatures](#signatures)). |
| `invalid_kek_public_key` | On export: the PEM is not an RSA public key of 2048, 3072, or 4096 bits. |
