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
	"strings"

	"github.com/ethereum/go-ethereum/common"
)

var (
	// ErrInvalidAddress is returned for input that is not a 20-byte hex address.
	ErrInvalidAddress = errors.New("must be a 20-byte hex address (40 hex characters, optional 0x prefix)")
	// ErrAddressChecksum is returned for a mixed-case address whose EIP-55 checksum does not match.
	ErrAddressChecksum = errors.New("has an invalid EIP-55 checksum")
)

// ParseAddress parses a hex Ethereum address strictly, unlike common.HexToAddress, which maps junk to the
// zero address and silently keeps the last 20 bytes of longer input. An all-lowercase or all-uppercase
// address is accepted as is; a mixed-case one must carry a valid EIP-55 checksum, which catches most typos.
func ParseAddress(s string) (common.Address, error) {
	s = strings.TrimSpace(s)
	if !common.IsHexAddress(s) {
		return common.Address{}, ErrInvalidAddress
	}
	addr := common.HexToAddress(s)
	hexPart := s
	if len(hexPart) >= 2 && (hexPart[:2] == "0x" || hexPart[:2] == "0X") {
		hexPart = hexPart[2:]
	}
	mixedCase := hexPart != strings.ToLower(hexPart) && hexPart != strings.ToUpper(hexPart)
	if mixedCase && addr.Hex()[2:] != hexPart {
		return common.Address{}, ErrAddressChecksum
	}
	return addr, nil
}
