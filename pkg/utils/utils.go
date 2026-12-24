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
	"strings"

	"github.com/ethereum/go-ethereum/common/math"
)

// ZeroKey clears the ECDSA private scalar (D).
//
// Note: Go 1.25 marks ecdsa.PrivateKey.D as deprecated to discourage operating
// on cryptographic scalars via big.Int. Here we intentionally invalidate the
// key after use to reduce the lifetime of sensitive material in memory.
func ZeroKey(k *ecdsa.PrivateKey) {
	if k == nil || k.D == nil {
		return
	}
	// SetInt64 alone only shortens the big.Int and leaves the scalar in its backing array, which Bits shares.
	words := k.D.Bits()
	for i := range words {
		words[i] = 0
	}
	k.D.SetInt64(0)
}

// ErrInvalidUint256 is returned by ParseUint256 for input that is not a non-negative integer of at most 256 bits.
var ErrInvalidUint256 = errors.New("must be a non-negative integer of at most 256 bits, in decimal or 0x-prefixed hex")

// ParseUint256 parses a non-negative integer of at most 256 bits, written in decimal or as 0x-prefixed hex,
// ignoring surrounding whitespace. Empty input, signs, junk, and values wider than 256 bits return
// ErrInvalidUint256.
func ParseUint256(input string) (*big.Int, error) {
	s := strings.TrimSpace(input)
	digits, isDigit := s, isDecimalDigit
	if len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X") {
		digits, isDigit = s[2:], isHexDigit
	}
	// Check every character before parsing: big.Int.SetString accepts a sign, so "-1", "+5", and even "0x-1"
	// would otherwise parse.
	if digits == "" {
		return nil, ErrInvalidUint256
	}
	for i := 0; i < len(digits); i++ {
		if !isDigit(digits[i]) {
			return nil, ErrInvalidUint256
		}
	}
	v, ok := math.ParseBig256(s)
	if !ok || v.Sign() < 0 {
		return nil, ErrInvalidUint256
	}
	return v, nil
}

func isDecimalDigit(c byte) bool { return '0' <= c && c <= '9' }

func isHexDigit(c byte) bool {
	return isDecimalDigit(c) || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// ZeroBytes overwrites b with zeros. Use it to clear sensitive buffers (for example DER-encoded keys) after use.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
