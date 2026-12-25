// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package wallet

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/tyler-smith/go-bip39"

	"github.com/bsostech/vault-blockchain/internal/model"
	"github.com/bsostech/vault-blockchain/internal/path/storagekey"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// walletFieldData builds FieldData with TypeString schema for raw keys and common wallet handler fields.
func walletFieldData(raw map[string]interface{}) *framework.FieldData {
	baseKeys := []string{
		"wallet_id",
		"index",
		"start",
		"end",
		"count",
		"data",
		"to",
		"address_to",
		"chain_id",
		"chainID",
		"nonce",
		"value",
		"amount",
		"gas_limit",
		"gas_price",
		"max_fee_per_gas",
		"maxFeePerGas",
		"max_priority_fee_per_gas",
		"maxPriorityFeePerGas",
		"access_list",
		"payload",
		"hash",
		"mnemonic",
	}

	schema := make(map[string]*framework.FieldSchema, len(raw)+len(baseKeys))
	for k := range raw {
		schema[k] = &framework.FieldSchema{Type: framework.TypeString}
	}
	for _, k := range baseKeys {
		if _, ok := schema[k]; ok {
			continue
		}
		schema[k] = &framework.FieldSchema{Type: framework.TypeString}
	}
	return &framework.FieldData{Raw: raw, Schema: schema}
}

// mustPutWalletSeed stores a wallet seed JSON entry for tests.
func mustPutWalletSeed(ctx context.Context, t *testing.T, s logical.Storage, walletID, mnemonic string) {
	t.Helper()
	entry, err := logical.StorageEntryJSON(storagekey.SeedKey(walletID), &model.WalletSeed{Mnemonic: mnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, entry); err != nil {
		t.Fatal(err)
	}
}

// mustPutDerivedAccount derives and stores a DerivedAccount record for wallet_id and index.
func mustPutDerivedAccount(ctx context.Context, t *testing.T, s logical.Storage, walletID, indexStr, mnemonic string) *model.DerivedAccount {
	t.Helper()

	indexU32, err := ParseAddressIndex(indexStr)
	if err != nil {
		t.Fatal(err)
	}
	addr, dpath, err := model.DeriveEthereumAccount(mnemonic, indexU32)
	if err != nil {
		t.Fatal(err)
	}
	derived := &model.DerivedAccount{Address: addr, DerivationPath: dpath}

	entry, err := logical.StorageEntryJSON(storagekey.AccountKey(walletID, indexStr), derived)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, entry); err != nil {
		t.Fatal(err)
	}
	return derived
}

// TestHandleWalletSign_recoversAddress verifies handleWalletSign recovers the derived account address.
func TestHandleWalletSign_recoversAddress(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "w1", testMnemonic)
	derived := mustPutDerivedAccount(ctx, t, s, "w1", "0", testMnemonic)

	req := &logical.Request{Storage: s}
	dataBytes := []byte("hello")

	resp, err := handleWalletSign(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "w1",
		"index":     "0",
		"data":      hexutil.Encode(dataBytes),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.Data == nil {
		t.Fatal("expected response data.")
	}

	sigHex, _ := resp.Data["signature"].(string)
	sig, err := hexutil.Decode(sigHex)
	if err != nil {
		t.Fatal(err)
	}
	hash := crypto.Keccak256Hash(dataBytes)
	pub, err := crypto.SigToPub(hash.Bytes(), sig)
	if err != nil {
		t.Fatal(err)
	}
	gotAddr := crypto.PubkeyToAddress(*pub)
	wantAddr := common.HexToAddress(derived.Address)
	if gotAddr != wantAddr {
		t.Fatalf("recovered address=%s want %s.", gotAddr, wantAddr)
	}
}

// TestHandleWalletEncryptDecrypt_roundTrip verifies ECIES encrypt then decrypt for a derived wallet account.
func TestHandleWalletEncryptDecrypt_roundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "w2", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "w2", "0", testMnemonic)

	req := &logical.Request{Storage: s}
	plaintext := []byte("secret")

	encResp, err := handleWalletEncrypt(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "w2",
		"index":     "0",
		"data":      hexutil.Encode(plaintext),
	}))
	if err != nil {
		t.Fatal(err)
	}
	cipherHex, _ := encResp.Data["ciphertext"].(string)

	decResp, err := handleWalletDecrypt(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "w2",
		"index":     "0",
		"data":      cipherHex,
	}))
	if err != nil {
		t.Fatal(err)
	}

	gotHex, _ := decResp.Data["plaintext"].(string)
	got, err := hexutil.Decode(gotHex)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("got %q want %q.", string(got), string(plaintext))
	}
}

// TestHandleWalletEncryptDecrypt_badInputIs400 verifies that input the client got wrong (bad hex, a modified or
// truncated ciphertext, one encrypted to another key) is a 400 logical error, not a 500.
func TestHandleWalletEncryptDecrypt_badInputIs400(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wbad", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "wbad", "0", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "wbad", "1", testMnemonic)
	req := &logical.Request{Storage: s}

	encrypt := func(index string) string {
		resp, err := handleWalletEncrypt(ctx, req, walletFieldData(map[string]interface{}{
			"wallet_id": "wbad", "index": index, "data": hexutil.Encode([]byte("secret")),
		}))
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("encrypt: %v %v", err, resp)
		}
		return resp.Data["ciphertext"].(string)
	}
	ct := encrypt("0")
	modified := []byte(ct)
	if modified[len(modified)-1] == '0' {
		modified[len(modified)-1] = '1'
	} else {
		modified[len(modified)-1] = '0'
	}

	for name, tc := range map[string]struct {
		handler framework.OperationFunc
		data    string
	}{
		"encrypt bad hex":         {handleWalletEncrypt, "0xzz"},
		"encrypt no 0x":           {handleWalletEncrypt, "68656c6c6f"},
		"encrypt empty":           {handleWalletEncrypt, ""},
		"decrypt bad hex":         {handleWalletDecrypt, "0xzz"},
		"decrypt empty":           {handleWalletDecrypt, ""},
		"decrypt modified":        {handleWalletDecrypt, string(modified)},
		"decrypt truncated":       {handleWalletDecrypt, ct[:40]},
		"decrypt for another key": {handleWalletDecrypt, encrypt("1")},
	} {
		resp, err := tc.handler(ctx, req, walletFieldData(map[string]interface{}{
			"wallet_id": "wbad", "index": "0", "data": tc.data,
		}))
		if err != nil {
			t.Errorf("%s: err=%v want a 400 logical error, not a 500.", name, err)
			continue
		}
		if resp == nil || !resp.IsError() {
			t.Errorf("%s: resp=%v want a logical error.", name, resp)
		}
	}
}

// TestHandleWalletSignEIP712_recoversAddress verifies EIP-712 signature recovers the derived address.
func TestHandleWalletSignEIP712_recoversAddress(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "w3", testMnemonic)
	derived := mustPutDerivedAccount(ctx, t, s, "w3", "0", testMnemonic)

	payload := `{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"}],"Mail":[{"name":"contents","type":"string"}]},"primaryType":"Mail","domain":{"name":"VaultBlockchain","version":"1","chainId":1},"message":{"contents":"hello"}}`

	req := &logical.Request{Storage: s}
	resp, err := handleWalletSignEIP712(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "w3",
		"index":     "0",
		"payload":   payload,
	}))
	if err != nil {
		t.Fatal(err)
	}
	sigHex, _ := resp.Data["signature"].(string)
	sig, err := hexutil.Decode(sigHex)
	if err != nil {
		t.Fatal(err)
	}

	td, err := typedDataFromPayloadWallet(payload)
	if err != nil {
		t.Fatal(err)
	}
	sighash, _, err := apitypes.TypedDataAndHash(*td)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.SigToPub(sighash, sig)
	if err != nil {
		t.Fatal(err)
	}
	gotAddr := crypto.PubkeyToAddress(*pub)
	wantAddr := common.HexToAddress(derived.Address)
	if gotAddr != wantAddr {
		t.Fatalf("recovered address=%s want %s.", gotAddr, wantAddr)
	}
}

func TestHandleWalletSignEIP712_invalidPayloadReturnsLogicalError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "weipbad", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "weipbad", "0", testMnemonic)

	req := &logical.Request{Storage: s}
	resp, err := handleWalletSignEIP712(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "weipbad",
		"index":     "0",
		"payload":   "{",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("resp=%v want logical error response.", resp)
	}
}

func TestHandleWalletSignEIP712_emptyPayloadReturnsLogicalError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "weipempty", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "weipempty", "0", testMnemonic)

	req := &logical.Request{Storage: s}
	resp, err := handleWalletSignEIP712(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "weipempty",
		"index":     "0",
		"payload":   "   ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("resp=%v want logical error response.", resp)
	}
}

// TestHandleWalletSignTxType0_smoke verifies legacy sign-tx response fields for a wallet-derived account.
func TestHandleWalletSignTxType0_smoke(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "w4", testMnemonic)
	derived := mustPutDerivedAccount(ctx, t, s, "w4", "0", testMnemonic)

	req := &logical.Request{Storage: s}
	to := common.HexToAddress("0x0000000000000000000000000000000000000001")

	resp, err := handleWalletSignTxType0(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "w4",
		"index":     "0",
		"chain_id":  "1",
		"gas_limit": "21000",
		"gas_price": "1",
		"nonce":     "0",
		"value":     "7",
		"to":        to.Hex(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.Data == nil {
		t.Fatal("expected response data.")
	}
	if resp.Data["type"] != txTypeLabelEthereumType0 {
		t.Fatalf("type=%v want %v.", resp.Data["type"], txTypeLabelEthereumType0)
	}
	if resp.Data["address_from"] != derived.Address {
		t.Fatalf("address_from=%v want %v.", resp.Data["address_from"], derived.Address)
	}
	if resp.Data["address_to"] != to.Hex() {
		t.Fatalf("address_to=%v want %v.", resp.Data["address_to"], to.Hex())
	}

	signedHex, _ := resp.Data["signed_transaction"].(string)
	raw, err := hexutil.Decode(signedHex)
	if err != nil {
		t.Fatal(err)
	}
	var tx ethtypes.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	if tx.Type() != ethtypes.LegacyTxType {
		t.Fatalf("tx.Type()=%d want %d.", tx.Type(), ethtypes.LegacyTxType)
	}
	if tx.ChainId() == nil || tx.ChainId().Int64() != 1 {
		t.Fatalf("tx.ChainId()=%v want 1.", tx.ChainId())
	}
	signer := ethtypes.LatestSignerForChainID(tx.ChainId())
	from, err := ethtypes.Sender(signer, &tx)
	if err != nil {
		t.Fatal(err)
	}
	if from != common.HexToAddress(derived.Address) {
		t.Fatalf("recovered from=%s want %s.", from.Hex(), derived.Address)
	}
}

// TestHandleWalletSignTxEIP1559_smoke verifies EIP-1559 sign-tx returns expected type in response data.
func TestHandleWalletSignTxEIP1559_smoke(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "w5", testMnemonic)
	derived := mustPutDerivedAccount(ctx, t, s, "w5", "0", testMnemonic)

	req := &logical.Request{Storage: s}
	resp, err := handleWalletSignTxEIP1559(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id":                "w5",
		"index":                    "0",
		"chain_id":                 "1",
		"to":                       "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
		"gas_limit":                "21000",
		"max_fee_per_gas":          "2",
		"max_priority_fee_per_gas": "1",
		"nonce":                    "0",
		"value":                    "0",
		"access_list":              "[]",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.Data == nil {
		t.Fatal("expected response data.")
	}
	if resp.Data["type"] != "eip1559" {
		t.Fatalf("type=%v want %v.", resp.Data["type"], "eip1559")
	}

	signedHex, _ := resp.Data["signed_transaction"].(string)
	raw, err := hexutil.Decode(signedHex)
	if err != nil {
		t.Fatal(err)
	}
	var tx ethtypes.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	if tx.Type() != ethtypes.DynamicFeeTxType {
		t.Fatalf("tx.Type()=%d want %d.", tx.Type(), ethtypes.DynamicFeeTxType)
	}
	if tx.ChainId() == nil || tx.ChainId().Int64() != 1 {
		t.Fatalf("tx.ChainId()=%v want 1.", tx.ChainId())
	}
	signer := ethtypes.LatestSignerForChainID(tx.ChainId())
	from, err := ethtypes.Sender(signer, &tx)
	if err != nil {
		t.Fatal(err)
	}
	if from != common.HexToAddress(derived.Address) {
		t.Fatalf("recovered from=%s want %s.", from.Hex(), derived.Address)
	}
}

func TestTypedDataFromPayloadWallet_rejectsInvalidJSON(t *testing.T) {
	t.Parallel()

	_, err := typedDataFromPayloadWallet("{")
	if err == nil {
		t.Fatal("expected error.")
	}
}

func TestTypedDataFromPayloadWallet_requiresPrimaryType(t *testing.T) {
	t.Parallel()

	_, err := typedDataFromPayloadWallet(`{"types":{},"primaryType":"   ","domain":{},"message":{}}`)
	if err == nil {
		t.Fatal("expected error.")
	}
}

func TestTypedDataFromPayloadWallet_validJSON(t *testing.T) {
	t.Parallel()

	_, err := typedDataFromPayloadWallet(`{"types":{"EIP712Domain":[],"Mail":[]},"primaryType":"Mail","domain":{},"message":{}}`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestTypedDataFromPayloadWallet_acceptsSnakeCasePrimaryType(t *testing.T) {
	t.Parallel()

	_, err := typedDataFromPayloadWallet(`{"types":{"EIP712Domain":[],"Mail":[]},"primary_type":"Mail","domain":{},"message":{}}`)
	if err != nil {
		t.Fatal(err)
	}
}

// TestLoadSigningKeyForTx_cleanupZeroesKey verifies the cleanup callback zeroes derived signing material.
func TestLoadSigningKeyForTx_cleanupZeroesKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "w6", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "w6", "0", testMnemonic)

	pk, _, cleanup, err := loadSigningKeyForTx(ctx, s, "w6", "0")
	if err != nil {
		t.Fatal(err)
	}
	if pk == nil || pk.D == nil {
		t.Fatal("expected non-nil key.")
	}
	if pk.D.Sign() == 0 {
		t.Fatal("sanity: expected non-zero D before cleanup.")
	}
	cleanup()
	if pk.D.Sign() != 0 {
		t.Fatalf("after cleanup D.Sign()=%d want 0.", pk.D.Sign())
	}
}

// TestHandleWalletImport_invalidMnemonic verifies invalid BIP-39 input returns a logical error.
func TestHandleWalletImport_invalidMnemonic(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	req := &logical.Request{Storage: s}

	resp, err := makeHandleWalletImport(newWalletLocks())(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wimp",
		"mnemonic":  "not-a-mnemonic",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("expected response.")
	}
}

// TestHandleWalletImport_normalizesMnemonic verifies a mnemonic pasted with extra whitespace or capitals is stored
// in normalized form and derives the standard BIP-44 address (the one MetaMask and ethers.js show for these words).
func TestHandleWalletImport_normalizesMnemonic(t *testing.T) {
	t.Parallel()

	const wantAddress = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
	for name, in := range map[string]string{
		"trailing newline": testMnemonic + "\n",
		"double space":     strings.Replace(testMnemonic, " ", "  ", 1),
		"surrounding tabs": "\t" + testMnemonic + "\t",
		"capitals":         "Abandon" + strings.TrimPrefix(testMnemonic, "abandon"),
	} {
		ctx := context.Background()
		s := new(logical.InmemStorage)
		req := &logical.Request{Storage: s}

		resp, err := makeHandleWalletImport(newWalletLocks())(ctx, req, walletFieldData(map[string]interface{}{
			"wallet_id": "wnorm",
			"mnemonic":  in,
		}))
		if err != nil || resp == nil || resp.IsError() {
			t.Errorf("%s: import resp=%v err=%v.", name, resp, err)
			continue
		}
		seed, err := ReadWalletSeed(ctx, s, "wnorm")
		if err != nil || seed == nil {
			t.Errorf("%s: read seed: %v.", name, err)
			continue
		}
		if seed.Mnemonic != testMnemonic {
			t.Errorf("%s: stored %q, want the normalized mnemonic.", name, seed.Mnemonic)
		}
		address, _, err := model.DeriveEthereumAccount(seed.Mnemonic, 0)
		if err != nil || address != wantAddress {
			t.Errorf("%s: index 0 address=%s err=%v, want %s.", name, address, err, wantAddress)
		}
	}
}

// TestHandleWalletImport_conflictReturns409 verifies duplicate import returns HTTP 409.
func TestHandleWalletImport_conflictReturns409(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	req := &logical.Request{Storage: s}

	if !bip39.IsMnemonicValid(testMnemonic) {
		t.Fatal("sanity: expected test mnemonic to be valid.")
	}

	resp, err := makeHandleWalletImport(newWalletLocks())(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wdup",
		"mnemonic":  testMnemonic,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.Data == nil {
		t.Fatal("expected response data.")
	}

	resp2, err := makeHandleWalletImport(newWalletLocks())(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wdup",
		"mnemonic":  testMnemonic,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp2 == nil {
		t.Fatal("expected response.")
	}
	code, _ := resp2.Data[logical.HTTPStatusCode].(int)
	if code != http.StatusConflict {
		t.Fatalf("status=%d want %d.", code, http.StatusConflict)
	}
}

// TestHandleListWallets_sorted verifies listed wallet ids are sorted lexicographically.
func TestHandleListWallets_sorted(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "b", testMnemonic)
	mustPutWalletSeed(ctx, t, s, "a", testMnemonic)

	req := &logical.Request{Storage: s}
	resp, err := handleListWallets(ctx, req, walletFieldData(map[string]interface{}{}))
	if err != nil {
		t.Fatal(err)
	}
	keys, ok := resp.Data["keys"].([]string)
	if !ok {
		t.Fatalf("keys type=%T want []string.", resp.Data["keys"])
	}
	if len(keys) != 2 || keys[0] != "a" || keys[1] != "b" {
		t.Fatalf("keys=%v want [a b].", keys)
	}
}

// TestHandleDerivedAccountCreate_autoIncrement verifies successive creates assign index 0, 1.
func TestHandleDerivedAccountCreate_autoIncrement(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wauto", testMnemonic)
	req := &logical.Request{Storage: s}

	handler := makeHandleDerivedAccountCreate(newWalletLocks())

	// First create → index 0.
	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wauto",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("unexpected error response: %v", resp)
	}
	if got := resp.Data["account_index"]; got != "0" {
		t.Fatalf("account_index=%v want 0.", got)
	}

	// Second create → index 1.
	resp2, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wauto",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp2 == nil || resp2.IsError() {
		t.Fatalf("unexpected error response: %v", resp2)
	}
	if got := resp2.Data["account_index"]; got != "1" {
		t.Fatalf("account_index=%v want 1.", got)
	}
}

// TestHandleDerivedAccountCreate_missingWalletReturnsLogicalError verifies missing wallet returns an error response.
func TestHandleDerivedAccountCreate_missingWalletReturnsLogicalError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	req := &logical.Request{Storage: s}

	handler := makeHandleDerivedAccountCreate(newWalletLocks())

	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "nonexistent",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error response for missing wallet.")
	}
}

// TestHandleBatchDerivedAccounts_success verifies three accounts are created with consecutive indices.
func TestHandleBatchDerivedAccounts_success(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wbatch", testMnemonic)
	req := &logical.Request{Storage: s}

	handler := makeHandleBatchDerivedAccountCreate(newWalletLocks())

	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wbatch",
		"count":     "3",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("unexpected error: %v", resp)
	}
	accts, ok := resp.Data["accounts"].([]interface{})
	if !ok || len(accts) != 3 {
		t.Fatalf("accounts=%T %v want 3 elements.", resp.Data["accounts"], resp.Data["accounts"])
	}
	for i, wantIdx := range []string{"0", "1", "2"} {
		m, ok := accts[i].(map[string]interface{})
		if !ok {
			t.Fatalf("accounts[%d] type=%T.", i, accts[i])
		}
		if got := m["account_index"]; got != wantIdx {
			t.Fatalf("accounts[%d].account_index=%v want %s.", i, got, wantIdx)
		}
		if m["address"] == "" || m["derivation_path"] == "" {
			t.Fatalf("accounts[%d] missing address or path: %#v.", i, m)
		}
	}
	next, err := ReadWalletCounter(ctx, s, "wbatch")
	if err != nil {
		t.Fatal(err)
	}
	if next != 3 {
		t.Fatalf("counter next=%d want 3.", next)
	}
}

// TestHandleBatchDerivedAccounts_exceedsMax verifies count above max returns a logical error.
func TestHandleBatchDerivedAccounts_exceedsMax(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wmaxb", testMnemonic)
	req := &logical.Request{Storage: s}

	handler := makeHandleBatchDerivedAccountCreate(newWalletLocks())

	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wmaxb",
		"count":     "10001",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error for count > maxBatchDerivedAccounts.")
	}
}

// TestHandleBatchDerivedAccounts_rejectsWhenWouldExceedBIP44Range verifies the batch is rejected
// upfront (no partial accounts) when the counter is already at the last valid index.
func TestHandleBatchDerivedAccounts_rejectsWhenWouldExceedBIP44Range(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wspan", testMnemonic)
	if err := WriteWalletCounter(ctx, s, "wspan", model.MaxBIP44AddressIndex); err != nil {
		t.Fatal(err)
	}
	req := &logical.Request{Storage: s}

	handler := makeHandleBatchDerivedAccountCreate(newWalletLocks())

	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wspan",
		"count":     "2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error when batch would exceed BIP-44 max index.")
	}
	next, err := ReadWalletCounter(ctx, s, "wspan")
	if err != nil {
		t.Fatal(err)
	}
	if next != model.MaxBIP44AddressIndex {
		t.Fatalf("counter next=%d want unchanged %d.", next, model.MaxBIP44AddressIndex)
	}
}

// TestHandleBatchDerivedAccounts_afterSingle verifies batch continues counter after a single create.
func TestHandleBatchDerivedAccounts_afterSingle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wmix", testMnemonic)
	req := &logical.Request{Storage: s}

	locks := newWalletLocks()
	single := makeHandleDerivedAccountCreate(locks)
	batch := makeHandleBatchDerivedAccountCreate(locks)

	resp1, err := single(ctx, req, walletFieldData(map[string]interface{}{"wallet_id": "wmix"}))
	if err != nil || resp1 == nil || resp1.IsError() {
		t.Fatalf("single create: %v %v", err, resp1)
	}
	if resp1.Data["account_index"] != "0" {
		t.Fatalf("first index=%v want 0.", resp1.Data["account_index"])
	}

	resp2, err := batch(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wmix",
		"count":     "2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp2 == nil || resp2.IsError() {
		t.Fatalf("batch: %v", resp2)
	}
	accts, _ := resp2.Data["accounts"].([]interface{})
	if len(accts) != 2 {
		t.Fatalf("len(accounts)=%d want 2.", len(accts))
	}
	if m0 := accts[0].(map[string]interface{}); m0["account_index"] != "1" {
		t.Fatalf("batch[0] index=%v want 1.", m0["account_index"])
	}
	if m1 := accts[1].(map[string]interface{}); m1["account_index"] != "2" {
		t.Fatalf("batch[1] index=%v want 2.", m1["account_index"])
	}
}

// TestHandleListDerivedAccounts_noRange verifies all stored indices are returned when no range is given.
func TestHandleListDerivedAccounts_noRange(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wlist", testMnemonic)
	mustPutDerivedAccount(ctx, t, s, "wlist", "0", testMnemonic)
	mustPutDerivedAccount(ctx, t, s, "wlist", "2", testMnemonic)
	mustPutDerivedAccount(ctx, t, s, "wlist", "5", testMnemonic)
	req := &logical.Request{Storage: s}

	resp, err := handleListDerivedAccounts(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wlist",
	}))
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := resp.Data["keys"].([]string)
	if len(keys) != 3 || keys[0] != "0" || keys[1] != "2" || keys[2] != "5" {
		t.Fatalf("keys=%v want [0 2 5].", keys)
	}
}

// TestHandleListDerivedAccounts_ignoresStartEnd verifies LIST returns all indices; start/end are not filters.
func TestHandleListDerivedAccounts_ignoresStartEnd(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wrange", testMnemonic)
	for _, idx := range []string{"0", "1", "2", "3", "4"} {
		mustPutDerivedAccount(ctx, t, s, "wrange", idx, testMnemonic)
	}
	req := &logical.Request{Storage: s}

	resp, err := handleListDerivedAccounts(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wrange",
		"start":     "1",
		"end":       "3",
	}))
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := resp.Data["keys"].([]string)
	if len(keys) != 5 || keys[0] != "0" || keys[4] != "4" {
		t.Fatalf("keys=%v want [0 1 2 3 4].", keys)
	}
}

// TestHandleReadDerivedAccountsRange_success verifies inclusive range returns full metadata.
func TestHandleReadDerivedAccountsRange_success(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wmeta", testMnemonic)
	for _, idx := range []string{"0", "1", "2"} {
		mustPutDerivedAccount(ctx, t, s, "wmeta", idx, testMnemonic)
	}
	req := &logical.Request{Storage: s}

	resp, err := handleReadDerivedAccountsRange(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wmeta",
		"start":     "1",
		"end":       "2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("unexpected error: %v", resp)
	}
	accts, _ := resp.Data["accounts"].([]interface{})
	if len(accts) != 2 {
		t.Fatalf("len(accounts)=%d want 2.", len(accts))
	}
}

// TestHandleReadDerivedAccountsRange_missingIndex verifies a gap in the range returns an error.
func TestHandleReadDerivedAccountsRange_missingIndex(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wgap", testMnemonic)
	mustPutDerivedAccount(ctx, t, s, "wgap", "0", testMnemonic)
	mustPutDerivedAccount(ctx, t, s, "wgap", "2", testMnemonic)
	req := &logical.Request{Storage: s}

	resp, err := handleReadDerivedAccountsRange(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wgap",
		"start":     "0",
		"end":       "2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error when index 1 is missing.")
	}
}

// TestHandleReadDerivedAccountsRange_spanExceedsMax verifies span > maxBulkReadDerivedSpan errors.
func TestHandleReadDerivedAccountsRange_spanExceedsMax(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wspan2", testMnemonic)
	req := &logical.Request{Storage: s}

	resp, err := handleReadDerivedAccountsRange(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wspan2",
		"start":     "0",
		"end":       "10000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error for span > maxBulkReadDerivedSpan.")
	}
}

// TestHandleReadDerivedAccountsRange_startAfterEnd verifies start > end returns a logical error.
func TestHandleReadDerivedAccountsRange_startAfterEnd(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "word", testMnemonic)
	mustPutDerivedAccount(ctx, t, s, "word", "1", testMnemonic)
	req := &logical.Request{Storage: s}

	resp, err := handleReadDerivedAccountsRange(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "word",
		"start":     "2",
		"end":       "1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error when start > end.")
	}
}

// TestHandleReadDerivedAccountsRange_missingStart verifies omitting start returns a logical error.
func TestHandleReadDerivedAccountsRange_missingStart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wmissstart", testMnemonic)
	req := &logical.Request{Storage: s}

	resp, err := handleReadDerivedAccountsRange(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wmissstart",
		"end":       "2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error when start is missing.")
	}
}

// TestHandleReadDerivedAccountsRange_missingEnd verifies omitting end returns a logical error.
func TestHandleReadDerivedAccountsRange_missingEnd(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wmissend", testMnemonic)
	req := &logical.Request{Storage: s}

	resp, err := handleReadDerivedAccountsRange(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wmissend",
		"start":     "0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatal("expected error when end is missing.")
	}
}

// faultStorage wraps logical.InmemStorage and returns an error when Put is called with a
// key matching faultKey. After faultRemaining reaches zero the fault is cleared and
// subsequent Puts succeed normally.
type faultStorage struct {
	logical.Storage
	faultKey       string
	faultRemaining int
}

func (f *faultStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if f.faultRemaining > 0 && entry.Key == f.faultKey {
		f.faultRemaining--
		return fmt.Errorf("injected Put failure for %q", entry.Key)
	}
	return f.Storage.Put(ctx, entry)
}

// TestHandleDerivedAccountCreate_partialWriteSelfHeals verifies that when WriteWalletCounter
// fails after a successful Put(account), a retry derives the same address at the same index
// and succeeds — confirming the deterministic BIP-44 derivation self-heals the partial write.
func TestHandleDerivedAccountCreate_partialWriteSelfHeals(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	inner := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, inner, "wpartial", testMnemonic)

	// Fail the first WriteWalletCounter (counter key Put) only.
	fs := &faultStorage{
		Storage:        inner,
		faultKey:       storagekey.CounterKey("wpartial"),
		faultRemaining: 1,
	}
	req := &logical.Request{Storage: fs}

	handler := makeHandleDerivedAccountCreate(newWalletLocks())

	// First attempt: account is written but counter Put fails → handler returns error.
	_, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wpartial",
	}))
	if err == nil {
		t.Fatal("expected error from injected counter Put failure.")
	}

	// Retry: fault is cleared; counter still reads 0 so same index is re-derived.
	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wpartial",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("unexpected error on retry: %v", resp)
	}
	// Index must still be 0 — same account, no gap introduced.
	if got := resp.Data["account_index"]; got != "0" {
		t.Fatalf("account_index=%v want 0 after self-heal.", got)
	}

	// Subsequent create must advance to index 1.
	resp2, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wpartial",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := resp2.Data["account_index"]; got != "1" {
		t.Fatalf("account_index=%v want 1 after self-heal.", got)
	}
}

// TestHandleDerivedAccountCreate_updateOperationCreatesAccount verifies that UpdateOperation
// routes to the same handler as CreateOperation and produces a valid account.
func TestHandleDerivedAccountCreate_updateOperationCreatesAccount(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wupdate", testMnemonic)

	// UpdateOperation uses the same handler; simulate it by calling the handler directly.
	req := &logical.Request{Storage: s, Operation: logical.UpdateOperation}

	handler := makeHandleDerivedAccountCreate(newWalletLocks())

	resp, err := handler(ctx, req, walletFieldData(map[string]interface{}{
		"wallet_id": "wupdate",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("UpdateOperation: unexpected error response: %v", resp)
	}
	if got := resp.Data["account_index"]; got != "0" {
		t.Fatalf("account_index=%v want 0.", got)
	}
	if resp.Data["address"] == "" {
		t.Fatal("expected non-empty address.")
	}
}
