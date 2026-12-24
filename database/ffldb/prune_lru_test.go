// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package ffldb

import (
	"slices"
	"testing"

	"github.com/blinklabs-io/handshake-node/database"
)

// TestPruneRemovesOpenFileFromLRU checks that pruning a block file which was
// open for reads removes it from every open-file structure.
func TestPruneRemovesOpenFileFromLRU(t *testing.T) {
	t.Parallel()

	_, idb, _, deletedHashes, deletedFiles := setupPrunableDB(t)
	defer func() { _ = idb.Close() }()
	store := idb.(*db).store

	err := idb.View(func(tx database.Tx) error {
		_, err := tx.FetchBlock(&deletedHashes[0])
		return err
	})
	if err != nil {
		t.Fatalf("fetch block before prune: %v", err)
	}
	store.obfMutex.RLock()
	var fileNum uint32
	open := 0
	for n := range store.openBlockFiles {
		fileNum = n
		open++
	}
	store.obfMutex.RUnlock()
	if open != 1 || !slices.Contains(deletedFiles, fileNum) {
		t.Fatalf("expected one open file among the pruned files %v, got "+
			"%d (last %d)", deletedFiles, open, fileNum)
	}

	err = idb.Update(func(tx database.Tx) error {
		_, err := tx.PruneBlocks(pruneCrashTarget)
		return err
	})
	if err != nil {
		t.Fatalf("prune: %v", err)
	}

	store.obfMutex.RLock()
	defer store.obfMutex.RUnlock()
	store.lruMutex.Lock()
	defer store.lruMutex.Unlock()
	if _, ok := store.openBlockFiles[fileNum]; ok {
		t.Fatal("pruned block file remains open")
	}
	if _, ok := store.fileNumToLRUElem[fileNum]; ok {
		t.Fatal("pruned block file remains in the LRU lookup")
	}
	for elem := store.openBlocksLRU.Front(); elem != nil; elem = elem.Next() {
		if elem.Value.(uint32) == fileNum {
			t.Fatal("pruned block file remains in the LRU list")
		}
	}
}
