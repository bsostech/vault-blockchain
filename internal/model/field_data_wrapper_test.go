// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at

//   http://www.apache.org/licenses/LICENSE-2.0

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
	"testing"

	"github.com/hashicorp/vault/sdk/framework"
)

// fieldDataForTest builds FieldData with TypeString schema for raw keys and every key in schemaKeys.
func fieldDataForTest(t *testing.T, raw map[string]interface{}, schemaKeys ...string) *FieldDataWrapper {
	t.Helper()
	keySet := make(map[string]struct{})
	for k := range raw {
		keySet[k] = struct{}{}
	}
	for _, k := range schemaKeys {
		keySet[k] = struct{}{}
	}
	schema := make(map[string]*framework.FieldSchema)
	for k := range keySet {
		schema[k] = &framework.FieldSchema{Type: framework.TypeString}
	}
	return NewFieldDataWrapper(&framework.FieldData{Raw: raw, Schema: schema})
}

// TestOptionalBigIntAny verifies OptionalBigIntAny accepts any non-empty alias, falls back to the default only
// when every alias is empty, and errors instead of falling back when a value is invalid or two aliases disagree.
func TestOptionalBigIntAny(t *testing.T) {
	t.Parallel()
	def := big.NewInt(99)
	for name, tc := range map[string]struct {
		raw  map[string]interface{}
		want *big.Int
	}{
		"amount alias":  {map[string]interface{}{"amount": "5"}, big.NewInt(5)},
		"aliases agree": {map[string]interface{}{"value": "16", "amount": "0x10"}, big.NewInt(16)},
		"empty skipped": {map[string]interface{}{"value": "", "amount": "5"}, big.NewInt(5)},
		"default":       {map[string]interface{}{}, def},
	} {
		w := fieldDataForTest(t, tc.raw, "value", "amount")
		got, err := w.OptionalBigIntAny(def, "value", "amount")
		if err != nil || got.Cmp(tc.want) != 0 {
			t.Errorf("%s: got %v, %v; want %v.", name, got, err, tc.want)
		}
	}
	for _, raw := range []map[string]interface{}{
		{"value": "abc"}, {"value": "1.5"}, {"value": "1e18"}, {"value": "-5"}, {"value": "12abc"},
		{"value": "7", "amount": "5"}, {"value": "7", "amount": "abc"},
	} {
		w := fieldDataForTest(t, raw, "value", "amount")
		if got, err := w.OptionalBigIntAny(def, "value", "amount"); err == nil || got != nil {
			t.Errorf("%v: got %v, %v; want an error and no default.", raw, got, err)
		}
	}
}

// TestMustGetBigIntAny verifies MustGetBigIntAny accepts either of two alias keys and errors when empty.
func TestMustGetBigIntAny(t *testing.T) {
	t.Parallel()
	w := fieldDataForTest(t, map[string]interface{}{
		"chain_id": "1",
	}, "chain_id", "chainID")
	bi, err := w.MustGetBigIntAny("chain_id", "chainID")
	if err != nil {
		t.Fatal(err)
	}
	if bi.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("got %v", bi)
	}
	w2 := fieldDataForTest(t, map[string]interface{}{
		"chainID": "42161",
	}, "chain_id", "chainID")
	bi2, err := w2.MustGetBigIntAny("chain_id", "chainID")
	if err != nil {
		t.Fatal(err)
	}
	if bi2.Cmp(big.NewInt(42161)) != 0 {
		t.Fatalf("alias: got %v", bi2)
	}
	w3 := fieldDataForTest(t, map[string]interface{}{}, "chain_id")
	if _, err := w3.MustGetBigIntAny("chain_id"); err == nil {
		t.Fatal("expected error for missing value")
	}
}

func TestMustGetBigInt_rejectsInvalidDecimal(t *testing.T) {
	t.Parallel()

	w := fieldDataForTest(t, map[string]interface{}{"n": "abc"}, "n")
	if bi, err := w.MustGetBigInt("n"); err == nil || bi != nil {
		t.Fatalf("expected error and nil big.Int, got bi=%v err=%v", bi, err)
	}
}

func TestMustGetUint64_rejectsInvalidDecimal(t *testing.T) {
	t.Parallel()

	w := fieldDataForTest(t, map[string]interface{}{"n": "abc"}, "n")
	if _, err := w.MustGetUint64("n"); err == nil {
		t.Fatal("expected error")
	}
}

func TestMustGetBigInt_malformedDoesNotPanic(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"1a", "1.5", "21000abc", new(big.Int).Lsh(big.NewInt(1), 300).String()} {
		w := fieldDataForTest(t, map[string]interface{}{"n": bad}, "n")
		if bi, err := w.MustGetBigInt("n"); err == nil || bi != nil {
			t.Errorf("n=%q: got %v, %v; want an error.", bad, bi, err)
		}
	}
}

func TestMustGetUint64_rejectsOverflow(t *testing.T) {
	t.Parallel()

	w := fieldDataForTest(t, map[string]interface{}{"n": "18446744073709551616"}, "n") // 2^64
	if _, err := w.MustGetUint64("n"); err == nil {
		t.Fatal("expected error for a value wider than 64 bits")
	}
	w = fieldDataForTest(t, map[string]interface{}{"n": "18446744073709551615"}, "n") // 2^64-1
	if got, err := w.MustGetUint64("n"); err != nil || got != ^uint64(0) {
		t.Fatalf("got %d, %v want max uint64", got, err)
	}
}

func TestOptionalUint64(t *testing.T) {
	t.Parallel()

	w := fieldDataForTest(t, map[string]interface{}{}, "n")
	if got, err := w.OptionalUint64("n", 3); err != nil || got != 3 {
		t.Fatalf("unset: got %d, %v want 3", got, err)
	}
	w = fieldDataForTest(t, map[string]interface{}{"n": ""}, "n")
	if got, err := w.OptionalUint64("n", 3); err != nil || got != 3 {
		t.Fatalf("empty: got %d, %v want 3", got, err)
	}
	w = fieldDataForTest(t, map[string]interface{}{"n": "5"}, "n")
	if got, err := w.OptionalUint64("n", 3); err != nil || got != 5 {
		t.Fatalf("set: got %d, %v want 5", got, err)
	}
	for _, bad := range []string{"abc", "5x", "-1"} {
		w = fieldDataForTest(t, map[string]interface{}{"n": bad}, "n")
		if _, err := w.OptionalUint64("n", 3); err == nil {
			t.Errorf("n=%q: want an error, not the default", bad)
		}
	}
}

// TestOptionalString verifies OptionalString returns "" for an unset key, the value for a string or a JSON number,
// and an error for null or a boolean instead of "" or "1"/"0".
func TestOptionalString(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  map[string]interface{}
		want string
	}{
		"unset":       {map[string]interface{}{}, ""},
		"string":      {map[string]interface{}{"k": "[]"}, "[]"},
		"empty":       {map[string]interface{}{"k": ""}, ""},
		"json number": {map[string]interface{}{"k": json.Number("5")}, "5"},
	} {
		got, err := fieldDataForTest(t, tc.raw, "k").OptionalString("k")
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q.", name, got, err, tc.want)
		}
	}
	for name, v := range map[string]interface{}{"null": nil, "true": true, "false": false} {
		if got, err := fieldDataForTest(t, map[string]interface{}{"k": v}, "k").OptionalString("k"); err == nil {
			t.Errorf("%s: got %q; want an error, not an empty or converted value.", name, got)
		}
	}
}
