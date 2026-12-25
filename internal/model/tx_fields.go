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
	// To is nil for contract creation, which is what omitting to and address_to means. Data then holds
	// the contract bytecode and is never empty.
	To *common.Address
}

// errChainIDNotPositive rejects chain_id 0, which no network uses and EIP-155 cannot protect from replay.
var errChainIDNotPositive = errors.New("invalid chain_id: must be greater than 0")

// errContractCreationWithoutData rejects a transaction with neither a recipient nor data. It would deploy a
// contract with no code, and any value sent with it could never be moved again. go-ethereum's
// eth_sendTransaction refuses the same request.
var errContractCreationWithoutData = errors.New("contract creation without data: set to for a transfer or a call, or data to the contract bytecode")

// TxCommonFields parses and validates chain_id (alias chainID), nonce, gas_limit, value (alias amount), data,
// and to (alias address_to). Every error describes bad input and belongs in a 400 response.
//
// A field that is present must be valid: a malformed number is an error instead of a panic or a silent 0, and
// a malformed address is an error instead of the zero address. Omitting nonce means 0, omitting value means 0,
// and omitting to means contract creation, which then requires data. An empty to is an error, not contract
// creation, since it more likely comes from a client that failed to fill in the recipient. Only to and its
// alias treat a sent "" as an error: for the other fields "" still means omitted, because a wrong default
// there cannot send value to a contract nobody controls.
func (f *FieldDataWrapper) TxCommonFields() (*TxCommonFields, error) {
	chainID, err := f.MustGetBigIntAny("chain_id", "chainID")
	if err != nil {
		return nil, err
	}
	if chainID.Sign() <= 0 {
		return nil, errChainIDNotPositive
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
	if err := f.checkScalar("data"); err != nil {
		return nil, err
	}
	var data []byte
	if dataStr := f.GetString("data", ""); strings.TrimSpace(dataStr) != "" {
		data, err = hexutil.Decode(dataStr)
		if err != nil {
			return nil, fmt.Errorf("invalid data hex: %w", err)
		}
	}
	to, err := f.optionalAddressAny("to", "address_to")
	if err != nil {
		return nil, err
	}
	if to == nil && len(data) == 0 {
		return nil, errContractCreationWithoutData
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

// optionalAddressAny parses every value among keys (aliases of one address field) with ethutil.ParseAddress.
// It returns nil when every key is omitted, and an error when a value is empty or invalid or two aliases name
// different addresses.
func (f *FieldDataWrapper) optionalAddressAny(keys ...string) (*common.Address, error) {
	var got *common.Address
	var gotKey string
	for _, k := range keys {
		if err := f.checkScalar(k); err != nil {
			return nil, err
		}
		if _, sent := f.Raw[k]; !sent {
			continue
		}
		s := f.GetString(k, "")
		if s == "" {
			return nil, fmt.Errorf("invalid %s: must not be empty; omit the field instead", k)
		}
		addr, err := ethutil.ParseAddress(s)
		if err != nil {
			return nil, fmt.Errorf("invalid %s: %w", k, err)
		}
		if got != nil && *got != addr {
			return nil, fmt.Errorf("conflicting values for %s and %s", gotKey, k)
		}
		if got == nil {
			got, gotKey = &addr, k
		}
	}
	return got, nil
}
