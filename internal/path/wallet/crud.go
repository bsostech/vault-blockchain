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

package wallet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/helper/locksutil"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/tyler-smith/go-bip39"

	"github.com/bsostech/vault-blockchain/internal/model"
	"github.com/bsostech/vault-blockchain/internal/path/storagekey"
)

// errWalletAlreadyExists indicates a seed is already stored for wallet_id.
var errWalletAlreadyExists = errors.New("wallet_id already exists")

// errAccountIndexLimitReached indicates the next derived index would exceed BIP-44 bounds.
var errAccountIndexLimitReached = errors.New("account index limit reached")

// walletLocks serialises work on one wallet_id: the seed existence check and write in create and
// import, and the counter read-increment-write in account creation. It is a fixed set of hashed
// locks, so memory stays bounded however many wallet_id values are requested. Each backend (mount)
// gets its own set, so a long batch on one mount never blocks another. The locks live in one
// process, so they hold only on a single active Vault node.
type walletLocks locksutil.StandardLockArray

// newWalletLocks returns the lock set for one backend.
func newWalletLocks() walletLocks {
	return walletLocks(locksutil.CreateLocks())
}

// lock locks wallet_id and returns the function that unlocks it.
func (l walletLocks) lock(walletID string) (unlock func()) {
	entry := locksutil.LockForKey(l, walletID)
	entry.Lock()
	return entry.Unlock
}

// maxBatchDerivedAccounts caps how many derived accounts one batch request may create.
const maxBatchDerivedAccounts = 10000

// maxBulkReadDerivedSpan is the maximum inclusive range size (end - start + 1) for bulk metadata read.
const maxBulkReadDerivedSpan = 10000

// putWalletSeedIfAbsent writes the BIP-39 seed JSON under wallets/<id>/seed if absent.
func putWalletSeedIfAbsent(
	ctx context.Context,
	req *logical.Request,
	locks walletLocks,
	walletID, mnemonic string,
) error {
	seedKey := storagekey.SeedKey(walletID)
	defer locks.lock(walletID)()
	existing, err := req.Storage.Get(ctx, seedKey)
	if err != nil {
		return fmt.Errorf("get wallet seed %s: %w", walletID, err)
	}
	if existing != nil {
		return errWalletAlreadyExists
	}

	seed := &model.WalletSeed{Mnemonic: mnemonic}
	entry, err := logical.StorageEntryJSON(seedKey, seed)
	if err != nil {
		return fmt.Errorf("encode wallet seed %s: %w", walletID, err)
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return fmt.Errorf("put wallet seed %s: %w", walletID, err)
	}
	return nil
}

// generateMnemonic24 returns a random BIP-39 mnemonic with 256-bit entropy (24 words).
func generateMnemonic24() (string, error) {
	entropy, err := bip39.NewEntropy(256)
	if err != nil {
		return "", fmt.Errorf("generate entropy: %w", err)
	}
	mnemonic, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return "", fmt.Errorf("generate mnemonic: %w", err)
	}
	return mnemonic, nil
}

// respondWalletConflict returns HTTP 409 when the wallet_id already has a stored seed.
func respondWalletConflict(req *logical.Request) (*logical.Response, error) {
	return logical.RespondWithStatusCode(
		logical.ErrorResponse("%s", errWalletAlreadyExists.Error()),
		req,
		http.StatusConflict,
	)
}

// makeHandleWalletCreateAuto returns a handler that generates a 24-word mnemonic, stores it for
// wallet_id, and returns only the id.
func makeHandleWalletCreateAuto(locks walletLocks) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		walletID, err := model.NewFieldDataWrapper(data).MustGetString("wallet_id")
		if err != nil || walletID == "" {
			return logical.ErrorResponse("wallet_id is required"), nil
		}

		mnemonic, err := generateMnemonic24()
		if err != nil {
			return nil, err
		}

		if err := putWalletSeedIfAbsent(ctx, req, locks, walletID, mnemonic); err != nil {
			if errors.Is(err, errWalletAlreadyExists) {
				return respondWalletConflict(req)
			}
			return nil, err
		}

		return &logical.Response{
			Data: map[string]interface{}{
				"wallet_id": walletID,
			},
		}, nil
	}
}

// makeHandleWalletImport returns a handler that validates and stores an existing mnemonic for
// wallet_id without returning it.
func makeHandleWalletImport(locks walletLocks) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		wrapper := model.NewFieldDataWrapper(data)
		walletID, err := wrapper.MustGetString("wallet_id")
		if err != nil {
			return logical.ErrorResponse("%s", err.Error()), nil
		}
		mnemonic, err := wrapper.MustGetString("mnemonic")
		if err != nil {
			return logical.ErrorResponse("%s", err.Error()), nil
		}
		// Store the normalized form so the wallet derives the same addresses as other BIP-39 wallets.
		mnemonic = model.NormalizeMnemonic(mnemonic)
		if !bip39.IsMnemonicValid(mnemonic) {
			return logical.ErrorResponse("invalid mnemonic"), nil
		}

		if err := putWalletSeedIfAbsent(ctx, req, locks, walletID, mnemonic); err != nil {
			if errors.Is(err, errWalletAlreadyExists) {
				return respondWalletConflict(req)
			}
			return nil, err
		}

		return &logical.Response{
			Data: map[string]interface{}{
				"wallet_id": walletID,
			},
		}, nil
	}
}

// handleListWallets returns the sorted wallet_id values found under wallets/, whether or not each has a stored seed.
func handleListWallets(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	children, err := req.Storage.List(ctx, "wallets/")
	if err != nil {
		return nil, fmt.Errorf("list wallets: %w", err)
	}
	seen := make(map[string]struct{}, len(children))
	var ids []string
	for _, child := range children {
		id := strings.TrimSuffix(child, "/")
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return logical.ListResponse(ids), nil
}

// createNextDerivedAccount allocates the current counter index, persists derived metadata, and advances the counter.
// Caller must hold the wallet lock and ensure the wallet seed exists.
func createNextDerivedAccount(ctx context.Context, req *logical.Request, walletID, mnemonic string) (indexStr, address, derivationPath string, err error) {
	nextIndex, err := ReadWalletCounter(ctx, req.Storage, walletID)
	if err != nil {
		return "", "", "", err
	}
	if err := model.ValidateAddressIndex(uint64(nextIndex)); err != nil {
		return "", "", "", errAccountIndexLimitReached
	}

	address, derivationPath, err = model.DeriveEthereumAccount(mnemonic, nextIndex)
	if err != nil {
		return "", "", "", fmt.Errorf("derive account %s/%d: %w", walletID, nextIndex, err)
	}

	indexStr = fmt.Sprintf("%d", nextIndex)
	derived := &model.DerivedAccount{
		Address:        address,
		DerivationPath: derivationPath,
	}
	entry, err := logical.StorageEntryJSON(storagekey.AccountKey(walletID, indexStr), derived)
	if err != nil {
		return "", "", "", fmt.Errorf("encode derived account %s/%s: %w", walletID, indexStr, err)
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return "", "", "", fmt.Errorf("put derived account %s/%s: %w", walletID, indexStr, err)
	}
	if err := WriteWalletCounter(ctx, req.Storage, walletID, nextIndex+1); err != nil {
		return "", "", "", err
	}
	return indexStr, address, derivationPath, nil
}

// makeHandleDerivedAccountCreate returns a handler that derives m/44'/60'/0'/0/<counter> and
// persists address metadata for the wallet. The index is assigned automatically using a
// per-wallet counter. The wallet lock serialises the counter read-increment-write sequence so that
// concurrent requests to the same wallet_id cannot derive the same address.
func makeHandleDerivedAccountCreate(locks walletLocks) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		walletID, err := model.NewFieldDataWrapper(data).MustGetString("wallet_id")
		if err != nil || walletID == "" {
			return logical.ErrorResponse("wallet_id is required"), nil
		}

		defer locks.lock(walletID)()

		seed, err := ReadWalletSeed(ctx, req.Storage, walletID)
		if err != nil {
			return nil, err
		}
		if seed == nil || seed.Mnemonic == "" {
			return logical.ErrorResponse("wallet not found"), nil
		}

		indexStr, address, derivationPath, err := createNextDerivedAccount(ctx, req, walletID, seed.Mnemonic)
		if err != nil {
			if errors.Is(err, errAccountIndexLimitReached) {
				return logical.ErrorResponse("account index limit reached (max 2147483647)"), nil
			}
			return nil, err
		}

		return &logical.Response{
			Data: map[string]interface{}{
				"address":         address,
				"account_index":   indexStr,
				"derivation_path": derivationPath,
			},
		}, nil
	}
}

// makeHandleBatchDerivedAccountCreate returns a handler that creates up to maxBatchDerivedAccounts
// derived accounts in one request, holding the wallet lock for the whole loop.
func makeHandleBatchDerivedAccountCreate(locks walletLocks) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		wrapper := model.NewFieldDataWrapper(data)
		walletID, err := wrapper.MustGetString("wallet_id")
		if err != nil || walletID == "" {
			return logical.ErrorResponse("wallet_id is required"), nil
		}
		countStr, err := wrapper.MustGetString("count")
		if err != nil || countStr == "" {
			return logical.ErrorResponse("count is required"), nil
		}
		count, err := strconv.Atoi(countStr)
		if err != nil || count < 1 {
			return logical.ErrorResponse("count must be a positive integer"), nil
		}
		if count > maxBatchDerivedAccounts {
			return logical.ErrorResponse("count must be <= %d", maxBatchDerivedAccounts), nil
		}

		defer locks.lock(walletID)()

		seed, err := ReadWalletSeed(ctx, req.Storage, walletID)
		if err != nil {
			return nil, err
		}
		if seed == nil || seed.Mnemonic == "" {
			return logical.ErrorResponse("wallet not found"), nil
		}

		nextStart, err := ReadWalletCounter(ctx, req.Storage, walletID)
		if err != nil {
			return nil, err
		}
		// Reject the whole batch if any index would exceed BIP-44 address_index max (avoids partial creates).
		lastIndex := uint64(nextStart) + uint64(count) - 1
		if lastIndex > uint64(model.MaxBIP44AddressIndex) {
			return logical.ErrorResponse("account index limit reached (max 2147483647)"), nil
		}

		accounts := make([]interface{}, 0, count)
		for i := 0; i < count; i++ {
			indexStr, address, derivationPath, err := createNextDerivedAccount(ctx, req, walletID, seed.Mnemonic)
			if err != nil {
				if errors.Is(err, errAccountIndexLimitReached) {
					return logical.ErrorResponse("account index limit reached (max 2147483647)"), nil
				}
				return nil, err
			}
			accounts = append(accounts, map[string]interface{}{
				"account_index":   indexStr,
				"address":         address,
				"derivation_path": derivationPath,
			})
		}

		return &logical.Response{
			Data: map[string]interface{}{
				"wallet_id": walletID,
				"accounts":  accounts,
			},
		}, nil
	}
}

// parseInclusiveIndexRange validates start/end query parameters from FieldData (Method A: both required).
// Returns (start, end, nil, nil) on valid input; (0, 0, errResp, nil) on logical validation error;
// (0, 0, nil, err) is never returned but kept for signature consistency with handler conventions.
func parseInclusiveIndexRange(data *framework.FieldData) (start, end int, errResp *logical.Response, err error) {
	wrapper := model.NewFieldDataWrapper(data)
	startStr, e := wrapper.MustGetString("start")
	if e != nil || startStr == "" {
		return 0, 0, logical.ErrorResponse("start is required"), nil
	}
	endStr, e := wrapper.MustGetString("end")
	if e != nil || endStr == "" {
		return 0, 0, logical.ErrorResponse("end is required"), nil
	}

	startVal, e := strconv.Atoi(startStr)
	if e != nil || startVal < 0 {
		return 0, 0, logical.ErrorResponse("start must be a non-negative integer"), nil
	}
	if uint64(startVal) > uint64(model.MaxBIP44AddressIndex) {
		return 0, 0, logical.ErrorResponse("start must be <= 2147483647"), nil
	}
	endVal, e := strconv.Atoi(endStr)
	if e != nil || endVal < 0 {
		return 0, 0, logical.ErrorResponse("end must be a non-negative integer"), nil
	}
	if uint64(endVal) > uint64(model.MaxBIP44AddressIndex) {
		return 0, 0, logical.ErrorResponse("end must be <= 2147483647"), nil
	}
	if startVal > endVal {
		return 0, 0, logical.ErrorResponse("start must be <= end"), nil
	}
	span := uint64(endVal) - uint64(startVal) + 1
	if span > maxBulkReadDerivedSpan {
		return 0, 0, logical.ErrorResponse("range must include at most %d indices (end - start + 1)", maxBulkReadDerivedSpan), nil
	}
	return startVal, endVal, nil, nil
}

// handleReadDerivedAccountsRange returns address and derivation_path for each index in [start, end].
// Both start and end are required query parameters. Every index in the range must exist in storage;
// span (end - start + 1) must be <= maxBulkReadDerivedSpan.
func handleReadDerivedAccountsRange(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	walletID, err := model.NewFieldDataWrapper(data).MustGetString("wallet_id")
	if err != nil || walletID == "" {
		return logical.ErrorResponse("wallet_id is required"), nil
	}
	startVal, endVal, errResp, err := parseInclusiveIndexRange(data)
	if err != nil {
		return nil, err
	}
	if errResp != nil {
		return errResp, nil
	}

	accounts := make([]interface{}, 0, endVal-startVal+1)
	for idx := startVal; idx <= endVal; idx++ {
		indexStr := strconv.Itoa(idx)
		entry, err := req.Storage.Get(ctx, storagekey.AccountKey(walletID, indexStr))
		if err != nil {
			return nil, fmt.Errorf("get derived account %s/%s: %w", walletID, indexStr, err)
		}
		if entry == nil {
			return logical.ErrorResponse("derived account not found at index %s", indexStr), nil
		}
		var derived model.DerivedAccount
		if err := entry.DecodeJSON(&derived); err != nil {
			return nil, fmt.Errorf("decode derived account %s/%s: %w", walletID, indexStr, err)
		}
		accounts = append(accounts, map[string]interface{}{
			"account_index":   indexStr,
			"address":         derived.Address,
			"derivation_path": derived.DerivationPath,
		})
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"wallet_id": walletID,
			"accounts":  accounts,
		},
	}, nil
}

// handleDerivedAccountRead returns stored address and derivation path for wallet_id and index.
func handleDerivedAccountRead(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	walletID, err := model.NewFieldDataWrapper(data).MustGetString("wallet_id")
	if err != nil || walletID == "" {
		return logical.ErrorResponse("wallet_id is required"), nil
	}
	indexStr, err := model.NewFieldDataWrapper(data).MustGetString("index")
	if err != nil || indexStr == "" {
		return logical.ErrorResponse("index is required"), nil
	}

	entry, err := req.Storage.Get(ctx, storagekey.AccountKey(walletID, indexStr))
	if err != nil {
		return nil, fmt.Errorf("get derived account %s/%s: %w", walletID, indexStr, err)
	}
	if entry == nil {
		return logical.ErrorResponse("derived account not found"), nil
	}

	var derived model.DerivedAccount
	if err := entry.DecodeJSON(&derived); err != nil {
		return nil, fmt.Errorf("decode derived account %s/%s: %w", walletID, indexStr, err)
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"address":         derived.Address,
			"account_index":   indexStr,
			"derivation_path": derived.DerivationPath,
		},
	}, nil
}

// handleListDerivedAccounts returns sorted index strings for derived accounts that exist in storage.
func handleListDerivedAccounts(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	walletID, err := model.NewFieldDataWrapper(data).MustGetString("wallet_id")
	if err != nil || walletID == "" {
		return logical.ErrorResponse("wallet_id is required"), nil
	}
	children, err := req.Storage.List(ctx, storagekey.AccountsListPrefix(walletID))
	if err != nil {
		return nil, fmt.Errorf("list derived accounts %s: %w", walletID, err)
	}

	indices := make([]int, 0, len(children))
	for _, child := range children {
		idxStr := strings.TrimSuffix(child, "/")
		if idxStr == "" {
			continue
		}
		idxInt, err := strconv.Atoi(idxStr)
		if err != nil {
			continue
		}
		indices = append(indices, idxInt)
	}
	sort.Ints(indices)

	keys := make([]string, len(indices))
	for i, idx := range indices {
		keys[i] = fmt.Sprintf("%d", idx)
	}
	return logical.ListResponse(keys), nil
}
