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

package model

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// txFieldsForTest returns a wrapper over the sign-tx fields, with gas_limit defaulting to 21000 as in the paths.
func txFieldsForTest(t *testing.T, raw map[string]interface{}) *FieldDataWrapper {
	t.Helper()
	w := fieldDataForTest(t, raw, "chain_id", "chainID", "nonce", "gas_limit", "value", "amount", "data", "to", "address_to")
	w.Schema["gas_limit"].Default = "21000"
	return w
}

// TestTxCommonFields_valid verifies a well-formed request parses, and omitted optional fields take their defaults.
func TestTxCommonFields_valid(t *testing.T) {
	t.Parallel()

	tx, err := txFieldsForTest(t, map[string]interface{}{
		"chainID": "11155111",
		"nonce":   "7",
		"amount":  "1000000000000000000",
		"data":    "0xabcd",
		"to":      "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
	}).TxCommonFields()
	if err != nil {
		t.Fatal(err)
	}
	if tx.ChainID.Cmp(big.NewInt(11155111)) != 0 || tx.Nonce != 7 || tx.GasLimit != 21000 {
		t.Fatalf("chain_id=%v nonce=%d gas_limit=%d", tx.ChainID, tx.Nonce, tx.GasLimit)
	}
	if tx.Value.String() != "1000000000000000000" || len(tx.Data) != 2 {
		t.Fatalf("value=%v data=%x", tx.Value, tx.Data)
	}
	if tx.To == nil || *tx.To != common.HexToAddress("0x70997970C51812dc3A010C7d01b50e0d17dc79C8") {
		t.Fatalf("to=%v", tx.To)
	}

	// Omitting to with data is contract creation; omitted nonce and value default to 0.
	tx, err = txFieldsForTest(t, map[string]interface{}{"chain_id": "1", "data": "0x6080"}).TxCommonFields()
	if err != nil {
		t.Fatal(err)
	}
	if tx.Nonce != 0 || tx.Value.Sign() != 0 || len(tx.Data) != 2 || tx.To != nil {
		t.Fatalf("defaults: nonce=%d value=%v data=%x to=%v", tx.Nonce, tx.Value, tx.Data, tx.To)
	}

	// Numbers sent as JSON numbers (json.Number over the HTTP API) are accepted like strings.
	tx, err = txFieldsForTest(t, map[string]interface{}{
		"chain_id": json.Number("5"),
		"nonce":    json.Number("3"),
		"value":    json.Number("1000000000000000000"),
		"to":       "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
	}).TxCommonFields()
	if err != nil {
		t.Fatal(err)
	}
	if tx.ChainID.Int64() != 5 || tx.Nonce != 3 || tx.Value.String() != "1000000000000000000" {
		t.Fatalf("json numbers: chain_id=%v nonce=%d value=%v", tx.ChainID, tx.Nonce, tx.Value)
	}

	// Both aliases of a field may be sent when they agree, even if written differently.
	tx, err = txFieldsForTest(t, map[string]interface{}{
		"chain_id":   "1",
		"chainID":    "0x1",
		"value":      "16",
		"amount":     "0x10",
		"to":         "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
		"address_to": "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
	}).TxCommonFields()
	if err != nil {
		t.Fatal(err)
	}
	if tx.ChainID.Int64() != 1 || tx.Value.Int64() != 16 || tx.To == nil {
		t.Fatalf("agreeing aliases: chain_id=%v value=%v to=%v", tx.ChainID, tx.Value, tx.To)
	}
}

// TestTxCommonFields_rejects verifies every malformed field is an error naming that field, never a panic, a silent 0,
// or the zero address.
func TestTxCommonFields_rejects(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		raw     map[string]interface{}
		wantMsg string
	}{
		"chain_id missing":         {map[string]interface{}{}, "missing value"},
		"chain_id bool":            {map[string]interface{}{"chain_id": true}, "invalid chain_id: must be a string or a number"},
		"nonce null":               {map[string]interface{}{"chain_id": "1", "nonce": nil}, "invalid nonce: must not be null"},
		"to null":                  {map[string]interface{}{"chain_id": "1", "to": nil}, "invalid to: must not be null"},
		"value bool":               {map[string]interface{}{"chain_id": "1", "value": true}, "invalid value: must be a string or a number"},
		"chain_id junk":            {map[string]interface{}{"chain_id": "1a"}, "invalid chain_id"},
		"chain_id zero":            {map[string]interface{}{"chain_id": "0"}, "invalid chain_id"},
		"chain_id negative":        {map[string]interface{}{"chain_id": "-1"}, "invalid chain_id"},
		"nonce junk":               {map[string]interface{}{"chain_id": "1", "nonce": "5x"}, "invalid nonce"},
		"nonce no digits":          {map[string]interface{}{"chain_id": "1", "nonce": "abc"}, "invalid nonce"},
		"nonce overflow":           {map[string]interface{}{"chain_id": "1", "nonce": "18446744073709551616"}, "invalid nonce"},
		"gas_limit junk":           {map[string]interface{}{"chain_id": "1", "gas_limit": "21000abc"}, "invalid gas_limit"},
		"gas_limit overflow":       {map[string]interface{}{"chain_id": "1", "gas_limit": "18446744073709551617"}, "invalid gas_limit"},
		"value decimal point":      {map[string]interface{}{"chain_id": "1", "value": "1.5"}, "invalid value"},
		"value exponent":           {map[string]interface{}{"chain_id": "1", "value": "1e18"}, "invalid value"},
		"value no digits":          {map[string]interface{}{"chain_id": "1", "value": "abc"}, "invalid value"},
		"amount negative":          {map[string]interface{}{"chain_id": "1", "amount": "-5"}, "invalid amount"},
		"data bad hex":             {map[string]interface{}{"chain_id": "1", "data": "0xzz"}, "invalid data hex"},
		"to junk":                  {map[string]interface{}{"chain_id": "1", "to": "0xZZZZ"}, "invalid to"},
		"to short":                 {map[string]interface{}{"chain_id": "1", "to": "0x1234"}, "invalid to"},
		"to 21 bytes":              {map[string]interface{}{"chain_id": "1", "to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8ff"}, "invalid to"},
		"to whitespace":            {map[string]interface{}{"chain_id": "1", "to": "   "}, "invalid to"},
		"address_to checksum":      {map[string]interface{}{"chain_id": "1", "address_to": "0x70997970c51812dc3A010C7d01b50e0d17dc79C8"}, "invalid address_to"},
		"chainID conflicts":        {map[string]interface{}{"chain_id": "1", "chainID": "5"}, "conflicting values for chain_id and chainID"},
		"chainID junk":             {map[string]interface{}{"chain_id": "1", "chainID": "abc"}, "invalid chainID"},
		"amount junk":              {map[string]interface{}{"chain_id": "1", "value": "5", "amount": "1e18"}, "invalid amount"},
		"amount conflicts":         {map[string]interface{}{"chain_id": "1", "value": "5", "amount": "6"}, "conflicting values for value and amount"},
		"address_to junk":          {map[string]interface{}{"chain_id": "1", "to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "address_to": "0xZZ"}, "invalid address_to"},
		"to empty":                 {map[string]interface{}{"chain_id": "1", "to": "", "data": "0x6080"}, "invalid to: must not be empty"},
		"address_to empty":         {map[string]interface{}{"chain_id": "1", "address_to": "", "data": "0x6080"}, "invalid address_to: must not be empty"},
		"address_to empty, to set": {map[string]interface{}{"chain_id": "1", "to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "address_to": ""}, "invalid address_to: must not be empty"},
		"to empty, alias set":      {map[string]interface{}{"chain_id": "1", "to": "", "address_to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"}, "invalid to: must not be empty"},
		"creation no data":         {map[string]interface{}{"chain_id": "1", "value": "1"}, "contract creation without data"},
		"creation data 0x":         {map[string]interface{}{"chain_id": "1", "data": "0x"}, "contract creation without data"},
		"creation data blank":      {map[string]interface{}{"chain_id": "1", "data": "  "}, "contract creation without data"},
		"address_to conflicts":     {map[string]interface{}{"chain_id": "1", "to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "address_to": "0x000000000000000000000000000000000000dEaD"}, "conflicting values for to and address_to"},
	} {
		tx, err := txFieldsForTest(t, tc.raw).TxCommonFields()
		if err == nil || tx != nil {
			t.Errorf("%s: got %+v, %v; want an error.", name, tx, err)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantMsg) {
			t.Errorf("%s: error %q does not contain %q.", name, err, tc.wantMsg)
		}
	}
}

// TestTxCommonFields_pluginJSONNumbers verifies JSON numbers as they reach the plugin over gRPC, where the SDK
// decodes request data with plain json.Unmarshal into float64: small integers are accepted, and anything a
// float64 may have rounded is refused instead of signed as a different value.
func TestTxCommonFields_pluginJSONNumbers(t *testing.T) {
	t.Parallel()

	decode := func(body string) map[string]interface{} {
		raw := map[string]interface{}{}
		if err := json.Unmarshal([]byte(body), &raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	tx, err := txFieldsForTest(t, decode(`{"chain_id": 11155111, "nonce": 3, "gas_limit": 50000, "value": 9007199254740991, "to": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"}`)).TxCommonFields()
	if err != nil {
		t.Fatal(err)
	}
	if tx.ChainID.Int64() != 11155111 || tx.Nonce != 3 || tx.GasLimit != 50000 || tx.Value.Int64() != 9007199254740991 {
		t.Fatalf("chain_id=%v nonce=%d gas_limit=%d value=%v", tx.ChainID, tx.Nonce, tx.GasLimit, tx.Value)
	}

	for name, body := range map[string]string{
		"value rounded":  `{"chain_id": 1, "value": 1000000000000000001}`,
		"value at 2^53":  `{"chain_id": 1, "value": 9007199254740992}`,
		"nonce fraction": `{"chain_id": 1, "nonce": 1.5}`,
		"chain_id huge":  `{"chain_id": 1e30}`,
	} {
		if _, err := txFieldsForTest(t, decode(body)).TxCommonFields(); err == nil {
			t.Errorf("%s: %s was accepted; want an error.", name, body)
		}
	}
}
