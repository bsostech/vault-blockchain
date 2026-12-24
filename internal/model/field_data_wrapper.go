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
	"fmt"
	"math"
	"math/big"

	"github.com/hashicorp/vault/sdk/framework"

	"github.com/bsostech/vault-blockchain/pkg/utils"
)

// FieldDataWrapper adds typed getters on top of framework.FieldData.
type FieldDataWrapper struct {
	*framework.FieldData
}

// NewFieldDataWrapper wraps framework.FieldData for typed access.
func NewFieldDataWrapper(data *framework.FieldData) *FieldDataWrapper {
	return &FieldDataWrapper{
		FieldData: data,
	}
}

// OptionalBigIntAny parses every non-empty value among keys (aliases of one field) with utils.ParseUint256, or
// returns defaultVal when every key is empty. A value that is present but invalid is an error, never replaced
// by defaultVal, and so are two aliases whose values differ.
func (f *FieldDataWrapper) OptionalBigIntAny(defaultVal *big.Int, keys ...string) (*big.Int, error) {
	var got *big.Int
	var gotKey string
	for _, k := range keys {
		if err := f.checkScalar(k); err != nil {
			return nil, err
		}
		s := f.GetString(k, "")
		if s == "" {
			continue
		}
		bi, err := utils.ParseUint256(s)
		if err != nil {
			return nil, fmt.Errorf("invalid %s: %w", k, err)
		}
		if got != nil && got.Cmp(bi) != 0 {
			return nil, fmt.Errorf("conflicting values for %s and %s", gotKey, k)
		}
		if got == nil {
			got, gotKey = bi, k
		}
	}
	if got == nil {
		return defaultVal, nil
	}
	return got, nil
}

// MustGetBigIntAny is OptionalBigIntAny with no default: it also errors when every key is empty.
func (f *FieldDataWrapper) MustGetBigIntAny(keys ...string) (*big.Int, error) {
	bi, err := f.OptionalBigIntAny(nil, keys...)
	if err != nil {
		return nil, err
	}
	if bi == nil {
		return nil, fmt.Errorf("missing value: need one of %v", keys)
	}
	return bi, nil
}

// OptionalString reads a string field with the checkScalar rule: an unset key gives the schema default, or ""
// when there is none, while null or a boolean is an error instead of "" or "1"/"0".
func (f *FieldDataWrapper) OptionalString(key string) (string, error) {
	if err := f.checkScalar(key); err != nil {
		return "", err
	}
	return f.GetString(key, ""), nil
}

// GetString reads a string field, or defaultValue when unset or not a string.
func (f *FieldDataWrapper) GetString(key string, defaultValue string) string {
	valueInterface := f.Get(key)
	if valueInterface == nil {
		return defaultValue
	}
	value, ok := valueInterface.(string)
	if !ok {
		return defaultValue
	}
	return value
}

// MustGetString returns the string at key or an error when missing or not a string.
func (f *FieldDataWrapper) MustGetString(key string) (string, error) {
	valueInterface := f.Get(key)
	if valueInterface == nil {
		return "", f.errorResolve(key)
	}
	value, ok := valueInterface.(string)
	if !ok {
		return "", f.errorTypeMismatch(key)
	}
	return value, nil
}

// MustGetBigInt parses a required string field with utils.ParseUint256.
func (f *FieldDataWrapper) MustGetBigInt(key string) (*big.Int, error) {
	if err := f.checkScalar(key); err != nil {
		return nil, err
	}
	valueInterface := f.Get(key)
	if valueInterface == nil {
		return nil, f.errorResolve(key)
	}
	value, ok := valueInterface.(string)
	if !ok {
		return nil, f.errorTypeMismatch(key)
	}
	parsed, err := utils.ParseUint256(value)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", key, err)
	}
	return parsed, nil
}

// OptionalUint64 parses a string field into uint64, or returns defaultValue when it is unset or empty.
// A value that is present but invalid or wider than 64 bits is an error, never replaced by defaultValue.
func (f *FieldDataWrapper) OptionalUint64(key string, defaultValue uint64) (uint64, error) {
	if err := f.checkScalar(key); err != nil {
		return 0, err
	}
	if f.GetString(key, "") == "" {
		return defaultValue, nil
	}
	return f.MustGetUint64(key)
}

// MustGetUint64 parses a required string field into uint64 and errors when it is wider than 64 bits.
func (f *FieldDataWrapper) MustGetUint64(key string) (uint64, error) {
	bigInt, err := f.MustGetBigInt(key)
	if err != nil {
		return 0, err
	}
	if !bigInt.IsUint64() {
		return 0, fmt.Errorf("invalid %s: must fit in 64 bits", key)
	}
	return bigInt.Uint64(), nil
}

// maxExactJSONInteger bounds the JSON numbers checkScalar accepts: every integer below 2^53 survives a float64,
// and nothing at or above it is guaranteed to.
const maxExactJSONInteger = 1 << 53

// checkScalar errors when key was sent with a value that is neither a string nor a JSON number, such as null
// or a boolean. Vault would otherwise turn null into the field's default and true or false into "1" or "0",
// so a typo in a client would be signed as a real value. A key that was not sent passes.
//
// Over the plugin's gRPC transport the SDK decodes request data with plain json.Unmarshal, so a JSON number
// arrives as float64. It is accepted only as an integer below 2^53: a larger literal such as
// 1000000000000000001 has already been rounded to a different value, which must not be signed.
func (f *FieldDataWrapper) checkScalar(key string) error {
	v, ok := f.Raw[key]
	if !ok {
		return nil
	}
	switch n := v.(type) {
	case string, json.Number:
		return nil
	case float64:
		if n != math.Trunc(n) || math.Abs(n) >= maxExactJSONInteger {
			return fmt.Errorf("invalid %s: a JSON number must be an integer below 2^53; send larger values as a string", key)
		}
		return nil
	case nil:
		return fmt.Errorf("invalid %s: must not be null; omit the field instead", key)
	default:
		return fmt.Errorf("invalid %s: must be a string or a number, got %T", key, v)
	}
}

// errorResolve returns a missing-field error for MustGet* helpers.
func (f *FieldDataWrapper) errorResolve(key string) error {
	return fmt.Errorf("failed to resolve value with key %v", key)
}

// errorTypeMismatch returns a wrong-type error for MustGet* helpers.
func (f *FieldDataWrapper) errorTypeMismatch(key string) error {
	return fmt.Errorf("failed to resolve value with key %v, type mismatch", key)
}
