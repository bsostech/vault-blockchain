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

package account

import (
	"context"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
	"github.com/hashicorp/vault/sdk/logical"
)

// TestHandleSingleKeySignHash_recoversAddress verifies the hash is signed as is and ecrecover returns the account address.
func TestHandleSingleKeySignHash_recoversAddress(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	acct, cleanup := mustPutSingleKeyAccount(ctx, t, s, "h1")
	t.Cleanup(cleanup)

	hash := crypto.Keccak256([]byte("hello"))
	for _, in := range []string{hexutil.Encode(hash), "0X" + hexutil.Encode(hash)[2:]} {
		resp, err := handleSingleKeySignHash(ctx, &logical.Request{Storage: s}, fieldData(map[string]interface{}{
			"name": "h1",
			"hash": in,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if resp == nil || resp.IsError() {
			t.Fatalf("hash=%q resp=%v want success.", in, resp)
		}
		if got, _ := resp.Data["address"].(string); got != acct.AddressStr {
			t.Fatalf("address=%q want %q.", got, acct.AddressStr)
		}
		sigHex, _ := resp.Data["signature"].(string)
		sig, err := hexutil.Decode(sigHex)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != 65 {
			t.Fatalf("len(sig)=%d want 65.", len(sig))
		}
		if sig[64] > 1 {
			t.Fatalf("v=%d want 0 or 1 like sign and sign-eip712.", sig[64])
		}
		pub, err := crypto.SigToPub(hash, sig)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := crypto.PubkeyToAddress(*pub), common.HexToAddress(acct.AddressStr); got != want {
			t.Fatalf("recovered address=%s want %s.", got, want)
		}
	}
}

// TestHandleSingleKeySignHash_matchesSignEIP712 verifies signing the EIP-712 digest gives the same signature as sign-eip712.
func TestHandleSingleKeySignHash_matchesSignEIP712(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	_, cleanup := mustPutSingleKeyAccount(ctx, t, s, "h2")
	t.Cleanup(cleanup)
	req := &logical.Request{Storage: s}

	payload := `{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"}],"Mail":[{"name":"contents","type":"string"}]},"primaryType":"Mail","domain":{"name":"VaultBlockchain","version":"1","chainId":1},"message":{"contents":"hello"}}`
	eipResp, err := handleSingleKeySignEIP712(ctx, req, fieldData(map[string]interface{}{
		"name":    "h2",
		"payload": payload,
	}))
	if err != nil {
		t.Fatal(err)
	}
	td, err := typedDataFromPayloadSingleKey(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest, _, err := apitypes.TypedDataAndHash(*td)
	if err != nil {
		t.Fatal(err)
	}

	hashResp, err := handleSingleKeySignHash(ctx, req, fieldData(map[string]interface{}{
		"name": "h2",
		"hash": hexutil.Encode(digest),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if hashResp.Data["signature"] != eipResp.Data["signature"] {
		t.Fatalf("sign-hash signature=%v want sign-eip712 signature=%v.", hashResp.Data["signature"], eipResp.Data["signature"])
	}
}

// TestHandleSingleKeySignHash_rejectsBadHash verifies malformed hashes return a logical error and are not signed.
func TestHandleSingleKeySignHash_rejectsBadHash(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	_, cleanup := mustPutSingleKeyAccount(ctx, t, s, "h3")
	t.Cleanup(cleanup)

	h64 := strings.Repeat("ab", 32)
	cases := map[string]string{
		"missing":   "",
		"no 0x":     h64,
		"31 bytes":  "0x" + strings.Repeat("ab", 31),
		"33 bytes":  "0x" + strings.Repeat("ab", 33),
		"odd":       "0x" + h64[:63],
		"non-hex":   "0x" + h64[:62] + "zz",
		"utf8 text": "hello",
	}
	for name, in := range cases {
		raw := map[string]interface{}{"name": "h3"}
		if in != "" {
			raw["hash"] = in
		}
		resp, err := handleSingleKeySignHash(ctx, &logical.Request{Storage: s}, fieldData(raw))
		if err != nil {
			t.Fatalf("%s: err=%v want logical error response.", name, err)
		}
		if resp == nil || !resp.IsError() {
			t.Fatalf("%s: resp=%v want logical error response.", name, resp)
		}
	}
}

// TestHandleSingleKeySignHash_requires0xPrefix verifies a hash without 0x is rejected with the same wording sign uses.
func TestHandleSingleKeySignHash_requires0xPrefix(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	_, cleanup := mustPutSingleKeyAccount(ctx, t, s, "h4")
	t.Cleanup(cleanup)

	resp, err := handleSingleKeySignHash(ctx, &logical.Request{Storage: s}, fieldData(map[string]interface{}{
		"name": "h4",
		"hash": hexutil.Encode(crypto.Keccak256([]byte("hello")))[2:],
	}))
	if err != nil {
		t.Fatal(err)
	}
	const want = "decode hash hex: hex string without 0x prefix"
	if resp == nil || !resp.IsError() || resp.Error().Error() != want {
		t.Fatalf("resp=%v want %q.", resp, want)
	}
}

// TestHandleSingleKeySignHash_missingAccount verifies a missing account returns "account not found".
func TestHandleSingleKeySignHash_missingAccount(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	resp, err := handleSingleKeySignHash(ctx, &logical.Request{Storage: s}, fieldData(map[string]interface{}{
		"name": "nobody",
		"hash": "0x" + strings.Repeat("ab", 32),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || !resp.IsError() || resp.Error().Error() != "account not found" {
		t.Fatalf("resp=%v want account not found.", resp)
	}
}
