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
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestHandleWalletSignHash_recoversAddress verifies the hash is signed as is and ecrecover returns the derived address.
func TestHandleWalletSignHash_recoversAddress(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wh1", testMnemonic)
	derived := mustPutDerivedAccount(ctx, t, s, "wh1", "0", testMnemonic)

	hash := crypto.Keccak256([]byte("hello"))
	resp, err := handleWalletSignHash(ctx, &logical.Request{Storage: s}, walletFieldData(map[string]interface{}{
		"wallet_id": "wh1",
		"index":     "0",
		"hash":      hexutil.Encode(hash),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("resp=%v want success.", resp)
	}
	if got, _ := resp.Data["address"].(string); got != derived.Address {
		t.Fatalf("address=%q want %q.", got, derived.Address)
	}
	sig, err := hexutil.Decode(resp.Data["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.SigToPub(hash, sig)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := crypto.PubkeyToAddress(*pub), common.HexToAddress(derived.Address); got != want {
		t.Fatalf("recovered address=%s want %s.", got, want)
	}
}

// TestHandleWalletSignHash_signsTransactionHash verifies a signer hash from an EIP-1559 tx yields a valid signed tx.
// This is the SignGate flow: the caller builds the transaction and sends only its hash.
func TestHandleWalletSignHash_signsTransactionHash(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wh2", testMnemonic)
	derived := mustPutDerivedAccount(ctx, t, s, "wh2", "0", testMnemonic)

	to := common.HexToAddress("0x0000000000000000000000000000000000000001")
	tx := ethtypes.NewTx(&ethtypes.DynamicFeeTx{
		ChainID:   big.NewInt(11155111),
		Nonce:     3,
		GasTipCap: big.NewInt(1),
		GasFeeCap: big.NewInt(2),
		Gas:       21000,
		To:        &to,
		Value:     big.NewInt(1),
	})
	signer := ethtypes.LatestSignerForChainID(big.NewInt(11155111))
	txHash := signer.Hash(tx)

	resp, err := handleWalletSignHash(ctx, &logical.Request{Storage: s}, walletFieldData(map[string]interface{}{
		"wallet_id": "wh2",
		"index":     "0",
		"hash":      txHash.Hex(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := hexutil.Decode(resp.Data["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.WithSignature(signer, sig)
	if err != nil {
		t.Fatal(err)
	}
	from, err := ethtypes.Sender(signer, signed)
	if err != nil {
		t.Fatal(err)
	}
	if want := common.HexToAddress(derived.Address); from != want {
		t.Fatalf("tx sender=%s want %s.", from, want)
	}
}

// TestHandleWalletSignHash_rejectsBadHash verifies malformed hashes return a logical error.
func TestHandleWalletSignHash_rejectsBadHash(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wh3", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "wh3", "0", testMnemonic)

	for name, in := range map[string]string{
		"no 0x":    strings.Repeat("ab", 32),
		"31 bytes": "0x" + strings.Repeat("ab", 31),
		"33 bytes": "0x" + strings.Repeat("ab", 33),
		"non-hex":  "0x" + strings.Repeat("zz", 32),
	} {
		resp, err := handleWalletSignHash(ctx, &logical.Request{Storage: s}, walletFieldData(map[string]interface{}{
			"wallet_id": "wh3",
			"index":     "0",
			"hash":      in,
		}))
		if err != nil {
			t.Fatalf("%s: err=%v want logical error response.", name, err)
		}
		if resp == nil || !resp.IsError() {
			t.Fatalf("%s: resp=%v want logical error response.", name, resp)
		}
	}
}

// TestHandleWalletSignHash_missingAccount verifies an unknown wallet or index returns a logical error.
func TestHandleWalletSignHash_missingAccount(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "wh4", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "wh4", "0", testMnemonic)

	for _, tc := range []struct{ wallet, index string }{{"wh4", "7"}, {"nowallet", "0"}} {
		resp, err := handleWalletSignHash(ctx, &logical.Request{Storage: s}, walletFieldData(map[string]interface{}{
			"wallet_id": tc.wallet,
			"index":     tc.index,
			"hash":      "0x" + strings.Repeat("ab", 32),
		}))
		if err != nil {
			t.Fatalf("%s/%s: err=%v want logical error response.", tc.wallet, tc.index, err)
		}
		if resp == nil || !resp.IsError() {
			t.Fatalf("%s/%s: resp=%v want logical error response.", tc.wallet, tc.index, resp)
		}
	}
}
