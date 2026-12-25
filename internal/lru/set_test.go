// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package lru

import (
	"sync"
	"testing"
)

// TestSetEvictsLeastRecentlyUsed checks that a full set evicts the least
// recently used item, and that Put and Contains both mark an item used.
func TestSetEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()

	s := NewSet[int](3)
	s.Put(1)
	s.Put(2)
	s.Put(3)

	// Touch 1 by lookup and 2 by a repeated Put, leaving 3 the oldest.
	if !s.Contains(1) {
		t.Fatal("1 missing before eviction")
	}
	s.Put(2)
	s.Put(4)

	if s.Contains(3) {
		t.Fatal("least recently used item 3 was not evicted")
	}
	for _, v := range []int{1, 2, 4} {
		if !s.Contains(v) {
			t.Fatalf("%d was evicted, want it kept", v)
		}
	}
}

// TestSetZeroLimit checks that a set with no capacity holds nothing.
func TestSetZeroLimit(t *testing.T) {
	t.Parallel()

	s := NewSet[string](0)
	s.Put("a")
	if s.Contains("a") {
		t.Fatal("zero-limit set kept an item")
	}
}

// TestNewSetDoesNotPreallocate checks that creating a large set does not
// allocate storage for its full capacity, since every peer creates several.
func TestNewSetDoesNotPreallocate(t *testing.T) {
	t.Parallel()

	result := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			_ = NewSet[string](5000)
		}
	})
	if got := result.AllocedBytesPerOp(); got > 1024 {
		t.Fatalf("NewSet(5000) allocated %d bytes, want at most 1024", got)
	}
}

// TestSetConcurrentAccess exercises the set from several goroutines; run with
// -race.
func TestSetConcurrentAccess(t *testing.T) {
	t.Parallel()

	s := NewSet[int](64)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 1000 {
				s.Put(g*1000 + i)
				s.Contains(i)
			}
		})
	}
	wg.Wait()
}
