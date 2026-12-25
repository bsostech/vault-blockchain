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
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestHandleWalletSign_rejectsBadData verifies malformed data is a 400 logical error, not a 500.
func TestHandleWalletSign_rejectsBadData(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	mustPutWalletSeed(ctx, t, s, "ws1", testMnemonic)
	_ = mustPutDerivedAccount(ctx, t, s, "ws1", "0", testMnemonic)

	for name, in := range map[string]string{
		"no 0x":   "68656c6c6f",
		"odd":     "0x123",
		"non-hex": "0xzz",
	} {
		resp, err := handleWalletSign(ctx, &logical.Request{Storage: s}, walletFieldData(map[string]interface{}{
			"wallet_id": "ws1",
			"index":     "0",
			"data":      in,
		}))
		if err != nil {
			t.Fatalf("%s: err=%v want logical error response.", name, err)
		}
		if resp == nil || !resp.IsError() || !strings.HasPrefix(resp.Error().Error(), "decode data hex: ") {
			t.Fatalf("%s: resp=%v want decode data hex error.", name, resp)
		}
	}
}
