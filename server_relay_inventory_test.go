// Copyright (c) 2026 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package main

import (
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

func returnsWithin(t *testing.T, msg string, fn func()) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

func recvRelay(t *testing.T, s *server, msg string) relayMsg {
	t.Helper()

	select {
	case m := <-s.relayInv:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
	return relayMsg{}
}

// TestRelayInventoryDoesNotBlockOnFullQueue checks that peer handling can
// still reach the sync manager while the relay queue is saturated.
func TestRelayInventoryDoesNotBlockOnFullQueue(t *testing.T) {
	t.Parallel()

	s := &server{relayInv: make(chan relayMsg, 1)}
	firstHash := chainhash.Hash{0x61}
	first := wire.NewInvVect(wire.InvTypeTx, &firstHash)
	s.RelayInventory(first, nil)
	require.Len(t, s.relayInv, 1)

	secondHash := chainhash.Hash{0x62}
	second := wire.NewInvVect(wire.InvTypeTx, &secondHash)
	returnsWithin(t, "RelayInventory blocked on a full queue", func() {
		s.RelayInventory(second, nil)
	})

	require.Equal(t, first, recvRelay(t, s, "first item lost").invVect)
}

// TestRelayInventoryKeepsBlockWhenQueueFull checks that a locally accepted
// block is still announced after the peer handler drains a saturated queue.
func TestRelayInventoryKeepsBlockWhenQueueFull(t *testing.T) {
	t.Parallel()

	s := &server{
		relayInv: make(chan relayMsg, 1),
		quit:     make(chan struct{}),
	}
	defer close(s.quit)
	firstHash := chainhash.Hash{0x63}
	first := wire.NewInvVect(wire.InvTypeTx, &firstHash)
	s.RelayInventory(first, nil)

	blockHash := chainhash.Hash{0x64}
	block := wire.NewInvVect(wire.InvTypeBlock, &blockHash)
	returnsWithin(t, "block relay blocked the caller", func() {
		s.RelayInventory(block, nil)
	})

	require.Equal(t, first, recvRelay(t, s, "first item lost").invVect)
	require.Equal(t, block, recvRelay(t, s,
		"block announcement was lost after the queue drained").invVect)
}

// TestRelayInventoryKeepsBlockOrder checks that a child block cannot pass its
// parent while the relay channel is saturated.
func TestRelayInventoryKeepsBlockOrder(t *testing.T) {
	t.Parallel()

	s := &server{
		relayInv: make(chan relayMsg, 1),
		quit:     make(chan struct{}),
	}
	defer close(s.quit)
	firstHash := chainhash.Hash{0x65}
	s.RelayInventory(wire.NewInvVect(wire.InvTypeTx, &firstHash), nil)

	parentHash := chainhash.Hash{0x66}
	childHash := chainhash.Hash{0x67}
	parent := wire.NewInvVect(wire.InvTypeBlock, &parentHash)
	child := wire.NewInvVect(wire.InvTypeBlock, &childHash)
	returnsWithin(t, "block relay blocked the caller", func() {
		s.RelayInventory(parent, nil)
		s.RelayInventory(child, nil)
	})
	recvRelay(t, s, "first item lost")

	for _, want := range []*wire.InvVect{parent, child} {
		require.Equal(t, want, recvRelay(t, s,
			"queued block announcement was not sent").invVect)
	}
}

// TestRelayInventoryBlockSenderStopsOnQuit checks that a pending block sender
// does not outlive the server when nothing drains the relay queue.
func TestRelayInventoryBlockSenderStopsOnQuit(t *testing.T) {
	t.Parallel()

	s := &server{
		relayInv: make(chan relayMsg, 1),
		quit:     make(chan struct{}),
	}
	firstHash := chainhash.Hash{0x68}
	s.RelayInventory(wire.NewInvVect(wire.InvTypeTx, &firstHash), nil)
	blockHash := chainhash.Hash{0x69}
	s.RelayInventory(wire.NewInvVect(wire.InvTypeWitnessBlock, &blockHash), nil)

	close(s.quit)
	require.Eventually(t, func() bool {
		s.relayBlocksMu.Lock()
		defer s.relayBlocksMu.Unlock()
		return !s.relayBlocksSending
	}, 5*time.Second, 5*time.Millisecond)
}
