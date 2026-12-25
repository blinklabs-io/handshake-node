// Copyright (c) 2013-2016 The btcsuite developers
// Copyright (c) 2015-2026 The Decred developers
// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package lru provides a bounded set that evicts its least recently used item.
//
// It is a generic port of the cache from github.com/decred/dcrd/lru v1.1.3.
// Unlike github.com/decred/dcrd/container/lru, it does not preallocate
// storage for its full capacity, which matters because every peer creates
// several of these sets, and a lookup marks the item recently used.
package lru

import (
	"container/list"
	"sync"
)

// Set is a goroutine-safe set that holds at most a fixed number of items and
// evicts the least recently used item to make room for a new one.
type Set[T comparable] struct {
	mtx   sync.Mutex
	items map[T]*list.Element
	order *list.List // Front is most recently used.
	limit uint32
}

// NewSet returns an empty set that holds at most limit items. Storage grows
// with the items added rather than being allocated up front.
func NewSet[T comparable](limit uint32) *Set[T] {
	return &Set[T]{
		items: make(map[T]*list.Element),
		order: list.New(),
		limit: limit,
	}
}

// Put adds item to the set and marks it most recently used. When the set is
// full, the least recently used item is evicted first.
func (s *Set[T]) Put(item T) {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	if s.limit == 0 {
		return
	}

	if elem, exists := s.items[item]; exists {
		s.order.MoveToFront(elem)
		return
	}

	// Reuse the evicted item's list element for the new item.
	if uint32(len(s.items)) >= s.limit {
		elem := s.order.Back()
		delete(s.items, elem.Value.(T))
		elem.Value = item
		s.order.MoveToFront(elem)
		s.items[item] = elem
		return
	}

	s.items[item] = s.order.PushFront(item)
}

// Contains reports whether item is in the set, and marks it most recently
// used when it is.
func (s *Set[T]) Contains(item T) bool {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	elem, exists := s.items[item]
	if exists {
		s.order.MoveToFront(elem)
	}
	return exists
}
