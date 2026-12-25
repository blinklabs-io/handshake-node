// Copyright (c) 2026 The handshake-node developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"sync"
	"testing"

	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/wire"
)

// addFlushedCovenantEntries adds count outputs carrying a covenant to the
// cache and flushes them, so they exist on disk and not in the cache.
func addFlushedCovenantEntries(t *testing.T, chain *BlockChain,
	count int) ([]wire.OutPoint, wire.Covenant) {

	t.Helper()

	covenant := wire.Covenant{
		Type:  wire.CovenantUpdate,
		Items: [][]byte{bytes.Repeat([]byte{0xcd}, 32), {9, 8, 7, 6}},
	}
	ops := make([]wire.OutPoint, count)
	for i := range ops {
		ops[i] = outpointFromInt(i + 1)
		txOut := &wire.TxOut{
			Value:    1000,
			Address:  wire.Address{Hash: getValidP2PKHScript()},
			Covenant: covenant,
		}
		if err := chain.utxoCache.addTxOut(ops[i], txOut, false, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := chain.FlushUtxoCache(FlushRequired); err != nil {
		t.Fatal(err)
	}
	if got := chain.utxoCache.cachedEntries.length(); got != 0 {
		t.Fatalf("cache entries after flush: got %d, want 0", got)
	}
	return ops, covenant
}

// TestInventoryMissesDoNotFillUtxoCache checks that looking up outpoints that
// are not in the database, as transaction inventory does, leaves the cache
// empty.
func TestInventoryMissesDoNotFillUtxoCache(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	chain, _, tearDown := utxoCacheTestChain(t.Name())
	t.Cleanup(tearDown)

	for i := uint32(0); i < 500; i++ {
		var hash chainhash.Hash
		binary.LittleEndian.PutUint32(hash[:], i+1)
		for index := uint32(0); index < 2; index++ {
			entry, err := chain.FetchUtxoEntry(wire.OutPoint{
				Hash: hash, Index: index,
			})
			if err != nil {
				t.Fatal(err)
			}
			if entry != nil {
				t.Fatalf("unexpected entry for %v:%d", hash, index)
			}
		}
	}

	if got := chain.utxoCache.cachedEntries.length(); got != 0 {
		t.Fatalf("cache entries after missing lookups: got %d, want 0", got)
	}
}

// TestKnownInventoryDoesNotFillUtxoCache checks that FetchUtxoEntry returns
// outputs that exist on disk, covenants intact, without adding them to the
// cache.
func TestKnownInventoryDoesNotFillUtxoCache(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	chain, _, tearDown := utxoCacheTestChain(t.Name())
	t.Cleanup(tearDown)

	ops, covenant := addFlushedCovenantEntries(t, chain, 64)
	for _, op := range ops {
		entry, err := chain.FetchUtxoEntry(op)
		if err != nil {
			t.Fatal(err)
		}
		if entry == nil {
			t.Fatalf("flushed entry %v not found", op)
		}
		if !reflect.DeepEqual(entry.Covenant(), covenant) {
			t.Fatalf("covenant of %v changed: got %+v", op, entry.Covenant())
		}
	}

	if got := chain.utxoCache.cachedEntries.length(); got != 0 {
		t.Fatalf("cache entries after known lookups: got %d, want 0", got)
	}
	if got := chain.utxoCache.totalEntryMemory; got != 0 {
		t.Fatalf("entry memory after known lookups: got %d, want 0", got)
	}
}

// TestFetchUtxoEntryServesDirtyEntries checks that an unflushed entry is
// served from the cache, and that an unflushed spend of an on-disk entry is
// reported as spent rather than read back from disk.
func TestFetchUtxoEntryServesDirtyEntries(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	chain, _, tearDown := utxoCacheTestChain(t.Name())
	t.Cleanup(tearDown)

	ops, _ := addFlushedCovenantEntries(t, chain, 2)

	fresh := outpointFromInt(100)
	txOut := &wire.TxOut{Value: 5, Address: wire.Address{Hash: getValidP2PKHScript()}}
	if err := chain.utxoCache.addTxOut(fresh, txOut, false, 2); err != nil {
		t.Fatal(err)
	}
	entry, err := chain.FetchUtxoEntry(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if entry == nil || entry.Amount() != 5 {
		t.Fatalf("unflushed entry not served: got %+v", entry)
	}

	// Spending an entry that is already on disk must hide it until the
	// deletion is flushed.
	if err := chain.utxoCache.addTxIn(&wire.TxIn{PreviousOutPoint: ops[0]}, nil); err != nil {
		t.Fatal(err)
	}
	entry, err = chain.FetchUtxoEntry(ops[0])
	if err != nil {
		t.Fatal(err)
	}
	if entry != nil && !entry.IsSpent() {
		t.Fatal("spent on-disk entry served as unspent")
	}
}

// TestMapSliceBudgetExhaustion checks that entries put after the estimated
// cache budget is used up share one overflow map, so lookup cost does not
// grow with the number of over-budget entries, and stay readable.
func TestMapSliceBudgetExhaustion(t *testing.T) {
	t.Parallel()

	ms := mapSlice{
		maps:                []map[wire.OutPoint]*UtxoEntry{make(map[wire.OutPoint]*UtxoEntry, 1)},
		maxEntries:          []int{1},
		maxTotalMemoryUsage: 1,
	}
	const count = 10_000
	for i := uint32(0); i < count; i++ {
		ms.put(wire.OutPoint{Index: i}, nil, 0)
	}
	if got := len(ms.maps); got != 2 {
		t.Fatalf("map count after %d over-budget entries: got %d, want 2",
			count, got)
	}
	if got := ms.length(); got != count {
		t.Fatalf("length after %d puts: got %d", count, got)
	}
	for i := uint32(0); i < count; i++ {
		if _, ok := ms.get(wire.OutPoint{Index: i}); !ok {
			t.Fatalf("entry %d is missing", i)
		}
	}

	// A flush keeps only the first, budgeted map.
	ms.deleteMaps()
	if got := len(ms.maps); got != 1 {
		t.Fatalf("map count after deleteMaps: got %d, want 1", got)
	}
}

// TestConcurrentUtxoFetchAccounting checks that concurrent public reads of
// on-disk outputs do not race while filling the cache and its byte count.
func TestConcurrentUtxoFetchAccounting(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	chain, _, tearDown := utxoCacheTestChain(t.Name())
	t.Cleanup(tearDown)

	const count = 64
	ops, _ := addFlushedCovenantEntries(t, chain, count)

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, count)
	for _, op := range ops {
		wg.Add(1)
		go func(op wire.OutPoint) {
			defer wg.Done()
			<-start
			tx := wire.NewMsgTx(wire.TxVersion)
			tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
			tx.AddTxOut(&wire.TxOut{Value: 1})
			view, err := chain.FetchUtxoView(hnsutil.NewTx(tx))
			var entry *UtxoEntry
			if err == nil {
				entry = view.LookupEntry(op)
			}
			if err == nil && entry == nil {
				err = AssertError("missing persisted output")
			}
			results <- err
		}(op)
	}
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := chain.utxoCache.cachedEntries.length(); got != count {
		t.Fatalf("cache entries after concurrent views: got %d, want %d",
			got, count)
	}
}
