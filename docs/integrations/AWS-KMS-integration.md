# AWS KMS Integration

This guide shows how AWS KMS receives a secp256k1 key exported from vault-blockchain through the BYOK API. The API itself is documented in the [BYOK section of the main README](../../README.md#api--byok-bring-your-own-key); the wrapping format and the shell helpers are in [README.md](README.md).

AWS KMS imports key material with `ImportKeyMaterial` and the wrapping algorithm `RSA_AES_KEY_WRAP_SHA_1`. That algorithm expects exactly the bytes of the `.byok` ciphertext (RSA-OAEP with SHA-1, then AES-KWP), which the export API returns without the JSON envelope when called with `format=ciphertext`. vault-blockchain needs no AWS-specific code.

AWS KMS has no BIP-32. It can receive a single-key account (`byok/export/account/:name`) or one account of an HD wallet (`byok/export/wallet/:wallet_id/accounts/:index`), but not a wallet seed.

Tested in `ap-northeast-1` with wrapping keys of 2048, 3072, and 4096 bits.

## Permissions

The AWS identity that does the import needs these KMS actions:

| Action | Used for |
| ------ | -------- |
| `kms:CreateKey`, `kms:DescribeKey` | Create the key and check its state |
| `kms:GetParametersForImport` | Get the wrapping public key and the import token |
| `kms:ImportKeyMaterial` | Import the key |
| `kms:GetPublicKey`, `kms:Sign` | Check that the imported key is the account's key |
| `kms:DeleteImportedKeyMaterial`, `kms:ScheduleKeyDeletion` | Clean up |

`kms:CreateAlias` and `kms:ListKeys` are useful but not required.

## vault-blockchain → AWS KMS

1. Create a KMS key without key material:

   ```bash
   read -r KEY_ID KEY_ARN < <(aws kms create-key --key-spec ECC_SECG_P256K1 --key-usage SIGN_VERIFY \
     --origin EXTERNAL --description "alice from vault-blockchain" \
     --query 'KeyMetadata.[KeyId,Arn]' --output text)
   ```

   The key is in the `PendingImport` state until step 4. `GetParametersForImport`, `ImportKeyMaterial`, and `DeleteImportedKeyMaterial` need the key ID or key ARN; they reject aliases (`InvalidArnException`).

2. Get the wrapping public key and the import token:

   ```bash
   aws kms get-parameters-for-import --key-id "$KEY_ID" \
     --wrapping-algorithm RSA_AES_KEY_WRAP_SHA_1 --wrapping-key-spec RSA_3072 > params.json
   jq -r .PublicKey params.json | openssl base64 -d -A | openssl pkey -pubin -inform DER -out kek_pub.pem
   jq -r .ImportToken params.json | openssl base64 -d -A > import_token.bin
   ```

   `--wrapping-key-spec` can be `RSA_2048`, `RSA_3072`, or `RSA_4096`. The token expires after 24 hours (`ParametersValidTo`). Every call returns a new wrapping key and token, and a blob only imports with the token from the same call.

3. Export from vault-blockchain. AWS does not read the `kid`, so use the key ARN to keep the blob traceable:

   ```bash
   curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" \
     --data "$(jq -n --arg kid "$KEY_ARN" --rawfile pem kek_pub.pem \
       '{kid: $kid, kek_public_key_pem: $pem, format: "ciphertext"}')" \
     "$VAULT_ADDR/v1/blockchain/byok/export/account/alice" > export.json
   jq -r .data.kek_public_key_sha256 export.json   # equals the fingerprint of kek_pub.pem
   jq -r .data.wrapped_key export.json | openssl base64 -d -A > encrypted_key_material.bin
   ```

   Without `format=ciphertext` the response has the whole `.byok` file instead; take its `ciphertext` and decode it with `b64url_decode` to get the same bytes.

   `encrypted_key_material.bin` is the KEK modulus length plus 144 bytes: 400, 528, or 656 bytes.

4. Import:

   ```bash
   aws kms import-key-material --key-id "$KEY_ID" \
     --encrypted-key-material fileb://encrypted_key_material.bin \
     --import-token fileb://import_token.bin \
     --expiration-model KEY_MATERIAL_DOES_NOT_EXPIRE
   ```

   The key becomes `Enabled`.

5. Check the public key. `GetPublicKey` returns a DER `SubjectPublicKeyInfo` whose last 65 bytes are `04 || X || Y`:

   ```bash
   aws kms get-public-key --key-id "$KEY_ID" --query PublicKey --output text | openssl base64 -d -A > kms_pub.der
   tail -c 64 kms_pub.der | xxd -p -c 200          # equals public_key from GET accounts/alice/address
   tail -c 64 kms_pub.der | openssl dgst -keccak-256 -binary | tail -c 20 | xxd -p   # the account's address, without 0x
   ```

   `GET accounts/alice/address` returns the address with a `0x` prefix in EIP-55 mixed case; compare it without the prefix and without regard to case. For an HD wallet account, compare it the same way with `address` in the export response.

6. Sign a 32-byte digest in AWS KMS and verify it with the public key checked in step 5:

   ```bash
   printf 'byok test' | openssl dgst -keccak-256 -binary > digest.bin
   aws kms sign --key-id "$KEY_ID" --message fileb://digest.bin --message-type DIGEST \
     --signing-algorithm ECDSA_SHA_256 --query Signature --output text | openssl base64 -d -A > sig.der
   openssl pkey -pubin -inform DER -in kms_pub.der -out kms_pub.pem
   openssl pkeyutl -verify -pubin -inkey kms_pub.pem -in digest.bin -sigfile sig.der
   ```

   With `--message-type DIGEST`, AWS KMS signs the 32 bytes as given and does not hash them again.

Export copies the key: the account in vault-blockchain is unchanged.

## Signatures

`Sign` returns a DER `ECDSA-Sig-Value`, not `r || s`, and does not normalise `s`: high-`s` signatures were seen in testing. For Ethereum, decode `r` and `s`, replace `s` with `n - s` when `s > n/2`, and find the recovery id `v` by recovering the public key with 0 and 1 ([Signatures](README.md#signatures)).

## Key Lifecycle

- A KMS key can only ever hold the key material that was first imported into it. Importing the same material again (for example with a new wrapping key or after `DeleteImportedKeyMaterial`) succeeds; any other material is rejected with `IncorrectKeyMaterialException`. A different account needs a new KMS key.
- `DeleteImportedKeyMaterial` puts the key back into `PendingImport`, and `Sign` fails with `KMSInvalidStateException`. Repeat steps 2 to 4 to import it again.
- `ScheduleKeyDeletion` takes at least 7 days. The key is billed until it is deleted.

## Troubleshooting

| Error | Likely cause |
| ----- | ------------ |
| `InvalidCiphertextException` | The blob was wrapped for a different wrapping key than the token's, it was modified or truncated, or the token was requested with a wrapping algorithm other than `RSA_AES_KEY_WRAP_SHA_1`. Request new parameters and export again. |
| `IncorrectKeyMaterialException` | The key already has (or had) different key material. Create a new KMS key. |
| `ExpiredImportTokenException` | The token is older than 24 hours. Request new parameters and export again. |
| `InvalidArnException: Key Aliases are not supported` | The import calls need the key ID or ARN, not an alias. |
| `invalid_kek_public_key` | On export: the PEM is not an RSA public key of 2048, 3072, or 4096 bits. |
