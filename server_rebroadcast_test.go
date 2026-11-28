// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package main

import (
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/utxorpc"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

// The rebroadcast handler is started from this predicate, and both the
// JSON-RPC and UTxO RPC servers hand it work. Reporting false while
// either is running would leave their submissions parked on an
// unbuffered channel with nothing draining it.
func TestSubmissionServicesEnabled(t *testing.T) {
	tests := []struct {
		name    string
		rpc     bool
		utxorpc bool
		want    bool
	}{
		{name: "neither", want: false},
		{name: "json-rpc only", rpc: true, want: true},
		{name: "utxorpc only", utxorpc: true, want: true},
		{name: "both", rpc: true, utxorpc: true, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &server{}
			if tc.rpc {
				s.rpcServer = &rpcServer{}
			}
			if tc.utxorpc {
				s.utxorpcServer = &utxorpc.Server{}
			}
			require.Equal(t, tc.want, s.submissionServicesEnabled())
		})
	}
}

// Shutdown races the submission paths, so the sends must abandon rather
// than park forever once the handler has stopped draining.
func TestRebroadcastInventoryDoesNotBlockAfterShutdown(t *testing.T) {
	s := &server{
		modifyRebroadcastInv: make(chan any),
		quit:                 make(chan struct{}),
	}
	close(s.quit)

	iv := wire.NewInvVect(wire.InvTypeTx, &chainhash.Hash{0x01})

	for name, call := range map[string]func(){
		"add":    func() { s.AddRebroadcastInventory(iv, nil) },
		"remove": func() { s.RemoveRebroadcastInventory(iv) },
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				call()
			}()

			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("rebroadcast inventory update blocked " +
					"with no handler draining the channel")
			}
		})
	}
}

// A running handler must still receive the updates it is there to track.
func TestRebroadcastInventoryReachesRunningHandler(t *testing.T) {
	s := &server{
		modifyRebroadcastInv: make(chan any),
		quit:                 make(chan struct{}),
	}
	t.Cleanup(func() { close(s.quit) })

	received := make(chan any, 1)
	go func() {
		received <- <-s.modifyRebroadcastInv
	}()

	iv := wire.NewInvVect(wire.InvTypeTx, &chainhash.Hash{0x02})
	s.AddRebroadcastInventory(iv, nil)

	select {
	case update := <-received:
		add, ok := update.(broadcastInventoryAdd)
		require.True(t, ok, "unexpected update type %T", update)
		require.Equal(t, iv, add.invVect)
	case <-time.After(10 * time.Second):
		t.Fatal("handler never received the inventory update")
	}
}
