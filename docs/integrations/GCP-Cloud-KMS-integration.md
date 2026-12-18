# Google Cloud KMS Integration

This guide shows how Google Cloud KMS receives a secp256k1 key exported from vault-blockchain through the BYOK API. The API itself is documented in the [BYOK section of the main README](../../README.md#api--byok-bring-your-own-key); the wrapping format and the shell helpers are in [README.md](README.md).

Cloud KMS imports key material through an import job. The import methods `RSA_OAEP_3072_SHA1_AES_256` and `RSA_OAEP_4096_SHA1_AES_256` expect exactly the bytes of the `.byok` ciphertext (RSA-OAEP with SHA-1, then AES-KWP), which the export API returns without the JSON envelope when called with `format=ciphertext`. vault-blockchain needs no Google-specific code.

Cloud KMS has no BIP-32. It can receive a single-key account (`byok/export/account/:name`) or one account of an HD wallet (`byok/export/wallet/:wallet_id/accounts/:index`), but not a wallet seed.

Tested in `asia-east1` with the `HSM` protection level and KEKs of 3072 and 4096 bits, for a single-key account and an HD wallet account. Cloud KMS has no 2048-bit import method of this kind.

## Permissions

The identity that does the import needs these Cloud KMS permissions on the key ring:

| Permission | Used for |
| ---------- | -------- |
| `cloudkms.cryptoKeys.create`, `cloudkms.cryptoKeys.get` | Create the key |
| `cloudkms.importJobs.create`, `cloudkms.importJobs.get` | Create the import job and get its wrapping public key |
| `cloudkms.importJobs.useToImport`, `cloudkms.cryptoKeyVersions.create` | Import the key |
| `cloudkms.cryptoKeyVersions.get` | Check the import state |
| `cloudkms.cryptoKeyVersions.viewPublicKey`, `cloudkms.cryptoKeyVersions.useToSign` | Check that the imported key is the account's key |
| `cloudkms.cryptoKeyVersions.destroy` | Clean up |

Creating the key ring needs `cloudkms.keyRings.create`.

## vault-blockchain → Google Cloud KMS

The examples use these variables:

```bash
PROJECT=<project ID>
LOCATION=asia-east1
KEYRING=byok
```

1. Create a key ring, an import job, and a key without a version:

   ```bash
   gcloud kms keyrings create "$KEYRING" --project "$PROJECT" --location "$LOCATION"
   gcloud kms import-jobs create byok-job --project "$PROJECT" --location "$LOCATION" --keyring "$KEYRING" \
     --import-method rsa-oaep-3072-sha1-aes-256 --protection-level hsm
   gcloud kms keys create alice --project "$PROJECT" --location "$LOCATION" --keyring "$KEYRING" \
     --purpose asymmetric-signing --default-algorithm ec-sign-secp256k1-sha256 --protection-level hsm \
     --skip-initial-version-creation --import-only
   ```

   `--import-method` can be `rsa-oaep-3072-sha1-aes-256` or `rsa-oaep-4096-sha1-aes-256`. Do not use the `sha256` methods: vault-blockchain always uses RSA-OAEP with SHA-1. The protection level of the import job and the key must be the same.

2. Wait until the import job is `ACTIVE`, then get its wrapping public key and its full name:

   ```bash
   gcloud kms import-jobs describe byok-job --project "$PROJECT" --location "$LOCATION" --keyring "$KEYRING" \
     --format='value(state)'                         # PENDING_GENERATION, then ACTIVE
   gcloud kms import-jobs describe byok-job --project "$PROJECT" --location "$LOCATION" --keyring "$KEYRING" \
     --format='value(publicKey.pem)' > kek_pub.pem
   JOB_NAME=$(gcloud kms import-jobs describe byok-job --project "$PROJECT" --location "$LOCATION" \
     --keyring "$KEYRING" --format='value(name)')
   ```

   An import job expires after 3 days and can be used for any number of imports until then.

3. Export from vault-blockchain. Cloud KMS does not read the `kid`, so use the import job's name to keep the blob traceable:

   ```bash
   curl -s -X POST -H "X-Vault-Token: $VAULT_TOKEN" \
     --data "$(jq -n --arg kid "$JOB_NAME" --rawfile pem kek_pub.pem \
       '{kid: $kid, kek_public_key_pem: $pem, format: "ciphertext"}')" \
     "$VAULT_ADDR/v1/blockchain/byok/export/account/alice" > export.json
   jq -r .data.kek_public_key_sha256 export.json   # equals the fingerprint of kek_pub.pem
   jq -r .data.wrapped_key export.json | openssl base64 -d -A > wrapped_key.bin
   ```

   Without `format=ciphertext` the response has the whole `.byok` file instead; take its `ciphertext` and decode it with `b64url_decode` to get the same bytes.

   `wrapped_key.bin` is the KEK modulus length plus 144 bytes: 528 or 656 bytes.

4. Import, and wait until the new version is `ENABLED`:

   ```bash
   VERSION=$(gcloud kms keys versions import --project "$PROJECT" --location "$LOCATION" --keyring "$KEYRING" \
     --key alice --import-job byok-job --algorithm ec-sign-secp256k1-sha256 \
     --wrapped-key-file wrapped_key.bin --format='value(name.basename())')
   gcloud kms keys versions describe "$VERSION" --project "$PROJECT" --location "$LOCATION" --keyring "$KEYRING" \
     --key alice --format='value(state)'          # PENDING_IMPORT, then ENABLED after a few seconds
   ```

   The import call succeeds even when the key cannot be unwrapped; the version then becomes `IMPORT_FAILED` (see [Troubleshooting](#troubleshooting)).

5. Check the public key:

   ```bash
   gcloud kms keys versions get-public-key "$VERSION" --project "$PROJECT" --location "$LOCATION" \
     --keyring "$KEYRING" --key alice --output-file kms_pub.pem
   openssl pkey -pubin -in kms_pub.pem -outform DER | tail -c 64 | xxd -p -c 200   # equals public_key from GET accounts/alice/address
   openssl pkey -pubin -in kms_pub.pem -outform DER | tail -c 64 | openssl dgst -keccak-256 -binary | tail -c 20 | xxd -p   # the account's address, without 0x
   ```

   `GET accounts/alice/address` returns the address with a `0x` prefix in EIP-55 mixed case; compare it without the prefix and without regard to case. For an HD wallet account, compare it the same way with `address` in the export response.

6. Sign a 32-byte digest in Cloud KMS and verify it with the public key checked in step 5:

   ```bash
   printf 'byok test' | openssl dgst -keccak-256 -binary > digest.bin
   curl -s -X POST -H "Authorization: Bearer $(gcloud auth print-access-token)" -H "Content-Type: application/json" \
     --data "$(jq -n --arg d "$(openssl base64 -A < digest.bin)" '{digest: {sha256: $d}}')" \
     "https://cloudkms.googleapis.com/v1/${JOB_NAME%/importJobs/*}/cryptoKeys/alice/cryptoKeyVersions/${VERSION}:asymmetricSign" \
     | jq -r .signature | openssl base64 -d -A > sig.der
   openssl pkeyutl -verify -pubin -inkey kms_pub.pem -in digest.bin -sigfile sig.der
   ```

   Cloud KMS signs the 32 bytes in `digest.sha256` as given and does not hash them again, although the field is named `sha256`. Do not use `gcloud kms asymmetric-sign` for this: it hashes `--input-file` with SHA-256 before sending it, so it signs `SHA-256(digest)` and the signature recovers to a different address. Client libraries work like the REST call: put the Keccak-256 digest in `Digest.Sha256`.

Export copies the key: the account in vault-blockchain is unchanged.

## Signatures

`AsymmetricSign` returns a DER `ECDSA-Sig-Value`, not `r || s`, and does not normalise `s`. For Ethereum, decode `r` and `s`, replace `s` with `n - s` when `s > n/2`, and find the recovery id `v` by recovering the public key with 0 and 1 ([Signatures](README.md#signatures)).

## Key Lifecycle

- Each import adds a new key version. The key's other versions are unchanged, and a version can hold a different account's key than the others. Name the version in every call; a secp256k1 signing key has no primary version to fall back on.
- Key rings and keys cannot be deleted, and their names cannot be reused. Only key versions can be destroyed.
- `gcloud kms keys versions destroy` schedules the version for destruction. It stays `DESTROY_SCHEDULED`, and can be restored, for the key's destroy scheduled duration (30 days unless set otherwise when the key was created).
- HSM key versions are billed per version per month until they are destroyed.

## Troubleshooting

| Error | Likely cause |
| ----- | ------------ |
| Version `IMPORT_FAILED`: `The key material in the import request couldn't be unwrapped or wasn't formatted correctly.` | The import job uses a `sha256` import method, the blob was wrapped for a different import job's public key, or it was modified. Use a `sha1` import job and export again. The message does not say which. |
| `invalid_kek_public_key` | On export: the PEM is not an RSA public key of 2048, 3072, or 4096 bits. |
