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
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// badSignTxInputs are request fields a sign-tx call must refuse with a 400. Each used to panic the plugin
// process, be replaced by 0, or be signed as the zero or a truncated address.
var badSignTxInputs = map[string]map[string]interface{}{
	"chain_id junk":      {"chain_id": "1a"},
	"chain_id decimal":   {"chain_id": "1.5"},
	"chain_id zero":      {"chain_id": "0"},
	"chain_id too wide":  {"chain_id": "1" + "0000000000000000000000000000000000000000000000000000000000000000000000000000000"},
	"nonce junk":         {"nonce": "5x"},
	"nonce no digits":    {"nonce": "abc"},
	"gas_limit junk":     {"gas_limit": "21000abc"},
	"gas_limit overflow": {"gas_limit": "18446744073709551617"},
	"value decimal":      {"value": "1.5"},
	"value exponent":     {"value": "1e18"},
	"value negative":     {"value": "-1"},
	"value hex negative": {"value": "0x-1"},
	"chain_id hex sign":  {"chain_id": "0x-1"},
	"amount junk":        {"amount": "abc"},
	// The base request already sets chain_id, value, to and both fees, so these send both aliases of a field.
	"chainID conflicts":         {"chainID": "5"},
	"amount conflicts":          {"amount": "2"},
	"address_to conflicts":      {"address_to": "0x000000000000000000000000000000000000dEaD"},
	"maxFeePerGas conflicts":    {"maxFeePerGas": "3"},
	"maxPriorityFeePerGas junk": {"maxPriorityFeePerGas": "1x"},
	"gas_price exponent":        {"gas_price": "1e9"},
	"max_fee junk":              {"max_fee_per_gas": "2x"},
	"tip junk":                  {"max_priority_fee_per_gas": "1x"},
	"to junk":                   {"to": "0xZZZZ"},
	"to word":                   {"to": "hello"},
	"to short":                  {"to": "0x1234"},
	"to 21 bytes":               {"to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8ff"},
	"to bad checksum":           {"to": "0x70997970c51812dc3A010C7d01b50e0d17dc79C8"},
	"address_to junk":           {"address_to": "0xZZZZ"},
	"to empty":                  {"to": ""},
	"address_to empty, to set":  {"address_to": ""},
	"address_to empty alone":    {"to": omitted{}, "address_to": ""},
	"creation without data":     {"to": omitted{}},
	"creation with data 0x":     {"to": omitted{}, "data": "0x"},
	// Vault turns null into the field default and true/false into "1"/"0" before the handler sees them.
	"to null":                 {"to": nil},
	"address_to null":         {"address_to": nil},
	"nonce null":              {"nonce": nil},
	"nonce true":              {"nonce": true},
	"value null":              {"value": nil},
	"value true":              {"value": true},
	"chain_id true":           {"chain_id": true},
	"data null":               {"data": nil},
	"data false":              {"data": false},
	"gas_limit true":          {"gas_limit": true},
	"gas_price false":         {"gas_price": false},
	"max_fee true":            {"max_fee_per_gas": true},
	"tip null":                {"max_priority_fee_per_gas": nil},
	"access_list null":        {"access_list": nil},
	"access_list true":        {"access_list": true},
	"access_list string null": {"access_list": "null"},
	"access_list object":      {"access_list": "{}"},
}

// omitted, as a badSignTxInputs value, removes that field from the base request.
type omitted struct{}

// signTxFieldData builds FieldData with the path's own schema, so schema defaults such as gas_limit=21000 apply.
func signTxFieldData(p *framework.Path, raw map[string]interface{}) *framework.FieldData {
	return &framework.FieldData{Raw: raw, Schema: p.Fields}
}

// fieldsInSchema reports whether every key of raw is a field of p.
func fieldsInSchema(p *framework.Path, raw map[string]interface{}) bool {
	for k := range raw {
		if _, ok := p.Fields[k]; !ok {
			return false
		}
	}
	return true
}

// TestSignTx_rejectsBadInput verifies every malformed field is a 400 logical error, not a panic or a 500,
// on both the legacy and the EIP-1559 endpoint.
func TestSignTx_rejectsBadInput(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := new(logical.InmemStorage)
	_, cleanup := mustPutSingleKeyAccount(ctx, t, s, "tx1")
	t.Cleanup(cleanup)
	req := &logical.Request{Storage: s}

	for _, ep := range []struct {
		name    string
		path    *framework.Path
		handler framework.OperationFunc
	}{
		{"legacy", pathSingleKeySignTxLegacy(), handleSingleKeySignTxType0},
		{"eip1559", pathSingleKeySignTxEIP1559(), handleSingleKeySignTxEIP1559},
	} {
		for name, override := range badSignTxInputs {
			if !fieldsInSchema(ep.path, override) {
				continue // e.g. gas_price on eip1559: not a field of this endpoint, so ignored like any unknown key
			}
			raw := map[string]interface{}{
				"name":                     "tx1",
				"chain_id":                 "1",
				"nonce":                    "0",
				"to":                       "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
				"value":                    "1",
				"gas_price":                "1",
				"max_fee_per_gas":          "2",
				"max_priority_fee_per_gas": "1",
			}
			for k, v := range override {
				if _, ok := v.(omitted); ok {
					delete(raw, k)
					continue
				}
				raw[k] = v
			}
			resp, err := func() (resp *logical.Response, err error) {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s/%s: panic: %v", ep.name, name, r)
					}
				}()
				return ep.handler(ctx, req, signTxFieldData(ep.path, raw))
			}()
			if err != nil {
				t.Errorf("%s/%s: err=%v want a 400 logical error, not a 500.", ep.name, name, err)
				continue
			}
			if resp == nil || !resp.IsError() {
				t.Errorf("%s/%s: resp=%v want a logical error.", ep.name, name, resp)
			}
		}
	}
}
