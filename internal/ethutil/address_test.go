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
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// TestParseAddress verifies ParseAddress accepts well-formed addresses and rejects what HexToAddress would
// silently turn into the zero address or a truncated address.
func TestParseAddress(t *testing.T) {
	t.Parallel()
	want := common.HexToAddress("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")
	for _, in := range []string{
		"0x70997970C51812dc3A010C7d01b50e0d17dc79C8", // valid EIP-55 checksum
		"0x70997970c51812dc3a010c7d01b50e0d17dc79c8", // all lowercase
		"0X70997970C51812DC3A010C7D01B50E0D17DC79C8", // all uppercase
		"70997970c51812dc3a010c7d01b50e0d17dc79c8",   // no prefix
		" 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 ",
	} {
		got, err := ParseAddress(in)
		if err != nil || got != want {
			t.Errorf("ParseAddress(%q) = %s, %v; want %s.", in, got.Hex(), err, want.Hex())
		}
	}
	for in, wantErr := range map[string]error{
		"":       ErrInvalidAddress,
		"   ":    ErrInvalidAddress,
		"0xZZZZ": ErrInvalidAddress,
		"hello":  ErrInvalidAddress,
		"0x1234": ErrInvalidAddress,
		"0x70997970C51812dc3A010C7d01b50e0d17dc79C8ff": ErrInvalidAddress,  // 21 bytes
		"0x70997970C51812dc3A010C7d01b50e0d17dc79":     ErrInvalidAddress,  // 19 bytes
		"0x70997970c51812dc3A010C7d01b50e0d17dc79C8":   ErrAddressChecksum, // one letter's case flipped
	} {
		got, err := ParseAddress(in)
		if !errors.Is(err, wantErr) || got != (common.Address{}) {
			t.Errorf("ParseAddress(%q) = %s, %v; want %v.", in, got.Hex(), err, wantErr)
		}
	}
}
