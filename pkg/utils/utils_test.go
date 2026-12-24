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

package utils

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func TestZeroKey(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 32)
	raw[31] = 42
	pk, err := crypto.ToECDSA(raw)
	if err != nil {
		t.Fatal(err)
	}
	if pk.D.Sign() == 0 {
		t.Fatal("sanity: expected non-zero D before ZeroKey.")
	}
	ZeroKey(pk)
	if pk.D.Sign() != 0 {
		t.Fatalf("after ZeroKey D.Sign()=%d want 0.", pk.D.Sign())
	}
}

// TestZeroKey_overwritesScalarWords verifies the scalar's memory is overwritten, not just the big.Int's length.
func TestZeroKey_overwritesScalarWords(t *testing.T) {
	t.Parallel()
	// Arrange: a scalar with a set bit in every word; Bits shares the big.Int's backing array.
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = 0x11
	}
	pk, err := crypto.ToECDSA(raw)
	if err != nil {
		t.Fatal(err)
	}
	words := pk.D.Bits()
	if len(words) == 0 {
		t.Fatal("sanity: expected scalar words before ZeroKey.")
	}

	// Act
	ZeroKey(pk)

	// Assert
	for i, w := range words {
		if w != 0 {
			t.Fatalf("word %d still holds scalar data after ZeroKey.", i)
		}
	}
	if pk.D.Sign() != 0 {
		t.Fatalf("after ZeroKey D.Sign()=%d want 0.", pk.D.Sign())
	}
}

func TestZeroKey_nilReceiver(t *testing.T) {
	t.Parallel()
	ZeroKey(nil)
}

func TestZeroKey_nilD(t *testing.T) {
	t.Parallel()
	var pk ecdsa.PrivateKey
	ZeroKey(&pk)
}

// TestParseUint256 verifies ParseUint256 accepts decimal and 0x hex, and returns an error, never a panic,
// for everything else.
func TestParseUint256(t *testing.T) {
	t.Parallel()
	maxU256 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	for in, want := range map[string]*big.Int{
		"0":              big.NewInt(0),
		"100":            big.NewInt(100),
		" 7 ":            big.NewInt(7),
		"0xff":           big.NewInt(255),
		"0XFF":           big.NewInt(255),
		maxU256.String(): maxU256,
	} {
		got, err := ParseUint256(in)
		if err != nil || got.Cmp(want) != 0 {
			t.Errorf("ParseUint256(%q) = %v, %v; want %v.", in, got, err, want)
		}
	}
	tooWide := new(big.Int).Lsh(big.NewInt(1), 256).String()
	for _, in := range []string{"", "   ", "not-a-number", "12abc", "1a", "1.5", "1e18", "-5", "-0", "+5", "0x", "0xzz", "0x-1", "0X-1", "0x-0", "0x+5", "1_000", "0x_ff", "1 000", tooWide} {
		got, err := ParseUint256(in)
		if !errors.Is(err, ErrInvalidUint256) || got != nil {
			t.Errorf("ParseUint256(%q) = %v, %v; want ErrInvalidUint256.", in, got, err)
		}
	}
}

// TestZeroBytes verifies ZeroBytes clears every byte and tolerates nil input.
func TestZeroBytes(t *testing.T) {
	t.Parallel()
	b := []byte{1, 2, 3, 255}
	ZeroBytes(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("b[%d]=%d want 0.", i, v)
		}
	}
	ZeroBytes(nil)
}
