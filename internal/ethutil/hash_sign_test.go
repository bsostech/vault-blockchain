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
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// TestParseHash32_accepts verifies 0x-prefixed hex of 32 bytes decodes in either case.
func TestParseHash32_accepts(t *testing.T) {
	t.Parallel()

	want := crypto.Keccak256([]byte("hello"))
	lower := hex.EncodeToString(want)
	for _, in := range []string{
		"0x" + lower,
		"0X" + lower,
		"0x" + strings.ToUpper(lower),
	} {
		got, err := ParseHash32(in)
		if err != nil {
			t.Fatalf("ParseHash32(%q) err=%v.", in, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ParseHash32(%q)=%x want %x.", in, got, want)
		}
	}
}

// TestParseHash32_rejects verifies empty, unprefixed, non-hex, odd-length, and wrong-length input is rejected.
func TestParseHash32_rejects(t *testing.T) {
	t.Parallel()

	h64 := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", ErrHashRequired},
		{"no 0x prefix", h64, hexutil.ErrMissingPrefix},
		{"prefix only", "0x", ErrHashLength},
		{"31 bytes", "0x" + strings.Repeat("ab", 31), ErrHashLength},
		{"33 bytes", "0x" + strings.Repeat("ab", 33), ErrHashLength},
		{"65 byte signature", "0x" + strings.Repeat("ab", 65), ErrHashLength},
		{"odd length", "0x" + h64[:63], hexutil.ErrOddLength},
		{"non-hex char", "0x" + h64[:62] + "zz", hexutil.ErrSyntax},
		{"double prefix", "0x0x" + h64[:60], hexutil.ErrSyntax},
		{"leading space", " 0x" + h64, hexutil.ErrMissingPrefix},
		{"trailing newline", "0x" + h64 + "\n", hexutil.ErrSyntax},
	}
	for _, tc := range cases {
		_, err := ParseHash32(tc.in)
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: err=%v want %v.", tc.name, err, tc.want)
		}
	}
}

// TestSignHash_recoversSigner verifies the hash is signed as is and recovers the signer address.
func TestSignHash_recoversSigner(t *testing.T) {
	t.Parallel()

	pk, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hash := crypto.Keccak256([]byte("hello"))

	sig, err := SignHash(hash, pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 65 {
		t.Fatalf("len(sig)=%d want 65.", len(sig))
	}
	if sig[64] > 1 {
		t.Fatalf("v=%d want 0 or 1.", sig[64])
	}
	pub, err := crypto.SigToPub(hash, sig)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := crypto.PubkeyToAddress(*pub), crypto.PubkeyToAddress(pk.PublicKey); got != want {
		t.Fatalf("recovered address=%s want %s.", got, want)
	}

	// The same input through SignKeccak256 hashes again, so it must not recover from hash.
	keccakSig, err := SignKeccak256(hash, pk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keccakSig, sig) {
		t.Fatal("SignHash matched SignKeccak256; the hash was hashed again.")
	}
}

// TestSignHash_rejects verifies a nil key and a non-32-byte hash are rejected.
func TestSignHash_rejects(t *testing.T) {
	t.Parallel()

	pk, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignHash(make([]byte, 32), nil); err == nil {
		t.Fatal("expected error for nil key.")
	}
	if _, err := SignHash(make([]byte, 31), pk); !errors.Is(err, ErrHashLength) {
		t.Fatalf("err=%v want ErrHashLength.", err)
	}
}
