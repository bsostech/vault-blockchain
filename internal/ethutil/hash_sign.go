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

package ethutil

import (
	"crypto/ecdsa"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// HashLength is the number of bytes sign-hash accepts and signs.
const HashLength = 32

var (
	// ErrHashRequired is returned when the hash field is empty.
	ErrHashRequired = errors.New("hash is required")
	// ErrHashLength is returned when the decoded hash is not exactly 32 bytes.
	ErrHashLength = errors.New("hash must be exactly 32 bytes")
)

// ParseHash32 decodes a 32-byte hash given as 0x-prefixed hex, the same encoding sign takes for data.
// Decode errors wrap the hexutil error, so the message matches sign: "decode hash hex: <reason>".
func ParseHash32(s string) ([]byte, error) {
	if s == "" {
		return nil, ErrHashRequired
	}
	hash, err := hexutil.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("decode hash hex: %w", err)
	}
	if len(hash) != HashLength {
		return nil, fmt.Errorf("%w, got %d", ErrHashLength, len(hash))
	}
	return hash, nil
}

// SignHash signs a 32-byte hash as is: no Keccak-256 and no EIP-191 prefix.
// The signature is 65 bytes [R || S || V] with V = 0 or 1, the same format SignKeccak256 returns.
func SignHash(hash []byte, pk *ecdsa.PrivateKey) ([]byte, error) {
	if pk == nil {
		return nil, fmt.Errorf("signing key is nil")
	}
	if len(hash) != HashLength {
		return nil, fmt.Errorf("%w, got %d", ErrHashLength, len(hash))
	}
	sig, err := crypto.Sign(hash, pk)
	if err != nil {
		return nil, fmt.Errorf("sign hash: %w", err)
	}
	return sig, nil
}
