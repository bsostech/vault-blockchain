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
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/bsostech/vault-blockchain/internal/ethutil"
)

// TxCommonFields are the request fields every sign-tx endpoint shares, validated.
type TxCommonFields struct {
	ChainID  *big.Int
	Nonce    uint64
	GasLimit uint64
	Value    *big.Int
	Data     []byte
	// To is nil for contract creation, which is what omitting to and address_to means.
	To *common.Address
}

// errChainIDZero is returned for chain_id 0 (or below, should a parser ever let a sign through), which no network uses and which EIP-155 does not protect against replay.
var errChainIDZero = errors.New("invalid chain_id: must be greater than 0")

// TxCommonFields parses and validates chain_id (alias chainID), nonce, gas_limit, value (alias amount), data,
// and to (alias address_to). Every error describes bad input and belongs in a 400 response.
//
// A field that is present must be valid: a malformed number is an error instead of a panic or a silent 0, and
// a malformed address is an error instead of the zero address. Omitting nonce means 0, omitting value means 0,
// and omitting to means contract creation.
func (f *FieldDataWrapper) TxCommonFields() (*TxCommonFields, error) {
	chainID, err := f.MustGetBigIntAny("chain_id", "chainID")
	if err != nil {
		return nil, err
	}
	if chainID.Sign() <= 0 {
		return nil, errChainIDZero
	}
	gasLimit, err := f.MustGetUint64("gas_limit")
	if err != nil {
		return nil, err
	}
	nonce, err := f.OptionalUint64("nonce", 0)
	if err != nil {
		return nil, err
	}
	value, err := f.OptionalBigIntAny(big.NewInt(0), "value", "amount")
	if err != nil {
		return nil, err
	}
	var data []byte
	if dataStr := f.GetString("data", ""); strings.TrimSpace(dataStr) != "" {
		data, err = hexutil.Decode(dataStr)
		if err != nil {
			return nil, fmt.Errorf("invalid data hex: %w", err)
		}
	}
	var to *common.Address
	if toStr := f.GetStringFirstNonEmpty("to", "address_to"); toStr != "" {
		addr, err := ethutil.ParseAddress(toStr)
		if err != nil {
			return nil, fmt.Errorf("invalid to: %w", err)
		}
		to = &addr
	}
	return &TxCommonFields{
		ChainID:  chainID,
		Nonce:    nonce,
		GasLimit: gasLimit,
		Value:    value,
		Data:     data,
		To:       to,
	}, nil
}
