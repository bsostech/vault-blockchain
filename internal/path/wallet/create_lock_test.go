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
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/bsostech/vault-blockchain/internal/path/storagekey"
)

// gatedSeedStorage reads a seed key from the underlying storage and then holds the result until
// all expected callers have read it, or until a timeout. Unsynchronised check-then-write sequences
// therefore all see "no seed" before any of them writes.
type gatedSeedStorage struct {
	logical.Storage
	key     string
	mu      sync.Mutex
	arrived int
	want    int
	all     chan struct{}
}

func (g *gatedSeedStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	entry, err := g.Storage.Get(ctx, key)
	if key == g.key {
		g.mu.Lock()
		g.arrived++
		if g.arrived == g.want {
			close(g.all)
		}
		g.mu.Unlock()
		select {
		case <-g.all:
		case <-time.After(200 * time.Millisecond):
		}
	}
	return entry, err
}

// TestWalletCreateImport_concurrentSameIDOnlyOneWins verifies that concurrent create and import
// requests for one wallet_id store exactly one seed and answer the others with 409.
func TestWalletCreateImport_concurrentSameIDOnlyOneWins(t *testing.T) {
	t.Parallel()

	const walletID = "wrace"
	ctx := context.Background()
	inmem := new(logical.InmemStorage)
	locks := newWalletLocks()
	create := makeHandleWalletCreateAuto(locks)
	importWallet := makeHandleWalletImport(locks)

	// An empty mnemonic means a create request, which never reveals its mnemonic.
	mnemonics := []string{"", "", "", ""}
	for i := 2; i < len(mnemonics); i++ {
		m, err := generateMnemonic24()
		if err != nil {
			t.Fatal(err)
		}
		mnemonics[i] = m
	}
	s := &gatedSeedStorage{Storage: inmem, key: storagekey.SeedKey(walletID), want: len(mnemonics), all: make(chan struct{})}
	req := &logical.Request{Storage: s}

	resps := make([]*logical.Response, len(mnemonics))
	errs := make([]error, len(mnemonics))
	var wg sync.WaitGroup
	for i, mnemonic := range mnemonics {
		wg.Add(1)
		go func(i int, mnemonic string) {
			defer wg.Done()
			if mnemonic == "" {
				resps[i], errs[i] = create(ctx, req, walletFieldData(map[string]interface{}{"wallet_id": walletID}))
				return
			}
			resps[i], errs[i] = importWallet(ctx, req, walletFieldData(map[string]interface{}{"wallet_id": walletID, "mnemonic": mnemonic}))
		}(i, mnemonic)
	}
	wg.Wait()

	winner := -1
	for i, resp := range resps {
		if errs[i] != nil {
			t.Fatalf("request %d: %v", i, errs[i])
		}
		if resp == nil {
			t.Fatalf("request %d: nil response", i)
		}
		if code, _ := resp.Data[logical.HTTPStatusCode].(int); code == http.StatusConflict {
			continue
		}
		if resp.IsError() {
			t.Fatalf("request %d: unexpected error response %v", i, resp.Data)
		}
		if winner != -1 {
			t.Fatalf("requests %d and %d both stored a seed for one wallet_id", winner, i)
		}
		winner = i
	}
	if winner == -1 {
		t.Fatal("no request stored a seed")
	}

	seed, err := ReadWalletSeed(ctx, inmem, walletID)
	if err != nil {
		t.Fatal(err)
	}
	if seed == nil || seed.Mnemonic == "" {
		t.Fatal("no seed stored")
	}
	if mnemonics[winner] != "" && seed.Mnemonic != mnemonics[winner] {
		t.Fatal("stored seed is not the one from the request that succeeded")
	}
}

// TestWalletLocks_separatePerBackend verifies that two lock sets, as two backends get, do not
// block each other on the same wallet_id.
func TestWalletLocks_separatePerBackend(t *testing.T) {
	t.Parallel()

	unlock := newWalletLocks().lock("w")
	defer unlock()

	done := make(chan struct{})
	go func() {
		newWalletLocks().lock("w")()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("a second lock set waited on the first one")
	}
}
