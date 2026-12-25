// Copyright (c) 2026 The handshake-node developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/blinklabs-io/handshake-node/database"
	"github.com/blinklabs-io/handshake-node/wire"
)

var errInjectedConsistencyWrite = errors.New("injected consistency write failure")

// failConsistencyPutDB fails the first write of the UTXO consistency key made
// through Update while armed, after every earlier write in the same database
// transaction succeeded.
type failConsistencyPutDB struct {
	database.DB
	armed bool
	fired bool
}

func (db *failConsistencyPutDB) Update(fn func(database.Tx) error) error {
	return db.DB.Update(func(tx database.Tx) error {
		return fn(&failConsistencyPutTx{Tx: tx, db: db})
	})
}

type failConsistencyPutTx struct {
	database.Tx
	db *failConsistencyPutDB
}

func (tx *failConsistencyPutTx) Metadata() database.Bucket {
	return &failConsistencyPutBucket{
		wrappedBucket: tx.Tx.Metadata(), db: tx.db,
	}
}

type wrappedBucket = database.Bucket

type failConsistencyPutBucket struct {
	wrappedBucket
	db *failConsistencyPutDB
}

func (b *failConsistencyPutBucket) Put(key, value []byte) error {
	if b.db.armed && bytes.Equal(key, utxoStateConsistencyKeyName) {
		b.db.armed = false
		b.db.fired = true
		return errInjectedConsistencyWrite
	}
	return b.wrappedBucket.Put(key, value)
}

func diskUtxoEntry(t *testing.T, db database.DB, op wire.OutPoint) *UtxoEntry {
	t.Helper()

	var entry *UtxoEntry
	err := db.View(func(tx database.Tx) error {
		var err error
		entry, err = dbFetchUtxoEntry(
			tx, tx.Metadata().Bucket(utxoSetBucketName), op,
		)
		return err
	})
	if err != nil {
		t.Fatalf("fetching %v from disk: %v", op, err)
	}
	return entry
}

// TestFailedFlushKeepsUtxoEntries checks that a flush whose database
// transaction rolls back leaves every unflushed entry, covenant included,
// served by the cache, and that the next successful flush persists them
// before the consistency hash advances.
func TestFailedFlushKeepsUtxoEntries(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	chain, _, tearDown := utxoCacheTestChain(t.Name())
	t.Cleanup(tearDown)
	cache := chain.utxoCache

	covenant := wire.Covenant{
		Type:  wire.CovenantUpdate,
		Items: [][]byte{bytes.Repeat([]byte{0xab}, 32), {1, 2, 3, 4}},
	}
	const count = 8
	ops := make([]wire.OutPoint, count)
	for i := range ops {
		ops[i] = outpointFromInt(i + 1)
		txOut := &wire.TxOut{
			Value:    10000 + int64(i),
			Address:  wire.Address{Hash: getValidP2PKHScript()},
			Covenant: covenant,
		}
		if err := cache.addTxOut(ops[i], txOut, false, 1); err != nil {
			t.Fatal(err)
		}
	}
	if got := cache.cachedEntries.length(); got != count {
		t.Fatalf("cache entries before flush: got %d, want %d", got, count)
	}
	memBefore := cache.totalEntryMemory
	flushHashBefore := cache.lastFlushHash
	bestHash := chain.BestSnapshot().Hash

	failing := &failConsistencyPutDB{DB: chain.db, armed: true}
	chain.db = failing
	cache.db = failing

	err := chain.FlushUtxoCache(FlushRequired)
	if !errors.Is(err, errInjectedConsistencyWrite) {
		t.Fatalf("flush error: got %v, want injected failure", err)
	}
	if !failing.fired {
		t.Fatal("consistency write failure was not injected")
	}

	if got := cache.cachedEntries.length(); got != count {
		t.Fatalf("cache entries after failed flush: got %d, want %d",
			got, count)
	}
	if cache.totalEntryMemory != memBefore {
		t.Fatalf("entry memory after failed flush: got %d, want %d",
			cache.totalEntryMemory, memBefore)
	}
	if cache.lastFlushHash != flushHashBefore {
		t.Fatal("last flush hash moved on a failed flush")
	}
	for i, op := range ops {
		entry, err := chain.FetchUtxoEntry(op)
		if err != nil {
			t.Fatal(err)
		}
		if entry == nil {
			t.Fatalf("entry %d missing from cache after failed flush", i)
		}
		if !reflect.DeepEqual(entry.Covenant(), covenant) {
			t.Fatalf("entry %d covenant changed: got %+v", i,
				entry.Covenant())
		}
		if diskUtxoEntry(t, failing, op) != nil {
			t.Fatalf("entry %d reached disk despite rollback", i)
		}
	}

	if err := chain.FlushUtxoCache(FlushRequired); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	for i, op := range ops {
		entry := diskUtxoEntry(t, failing, op)
		if entry == nil {
			t.Fatalf("entry %d not persisted by retry flush", i)
		}
		if entry.Amount() != 10000+int64(i) ||
			!reflect.DeepEqual(entry.Covenant(), covenant) {

			t.Fatalf("entry %d changed on disk: amount %d covenant %+v",
				i, entry.Amount(), entry.Covenant())
		}
	}
	if got := cache.cachedEntries.length(); got != 0 {
		t.Fatalf("cache entries after committed flush: got %d, want 0", got)
	}
	if cache.totalEntryMemory != 0 {
		t.Fatalf("entry memory after committed flush: got %d, want 0",
			cache.totalEntryMemory)
	}
	if cache.lastFlushHash != bestHash {
		t.Fatal("last flush hash not set by committed flush")
	}
	if err := assertConsistencyState(chain, &bestHash); err != nil {
		t.Fatal(err)
	}
}
