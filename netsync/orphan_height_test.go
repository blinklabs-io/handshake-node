// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/stretchr/testify/require"
)

// TestOrphanCoinbaseHeightNotTrusted checks that the height in an orphan's
// coinbase, which has not been checked against a parent, does not raise the
// serving peer's height or send a current node into IBD peer selection.
func TestOrphanCoinbaseHeightNotTrusted(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	addCurrentTip(t, sm, &params, *params.GenesisHash, 0)

	attacker := newSyncCandidate(t, sm, 1)
	const claimedHeight = 2_000_000_000
	missingParent := chainhash.Hash{1, 2, 3}
	orphan := generateTestBlocksFrom(t, &params, missingParent,
		time.Now().Add(-time.Minute).Truncate(time.Second),
		claimedHeight-1, 1, 0)[0]
	hash := orphan.Hash()
	sm.requestedBlocks[*hash] = struct{}{}
	sm.peerStates[attacker].requestedBlocks[*hash] = struct{}{}

	sm.handleBlockMsg(&blockMsg{
		block: orphan, peer: attacker, reply: make(chan struct{}, 1),
	})

	require.True(t, sm.chain.IsKnownOrphan(hash))
	require.Equal(t, int32(1), sm.chain.BestSnapshot().Height)
	require.Equal(t, int32(1), attacker.LastBlock(),
		"an orphan's unverified coinbase height raised the peer height")
	require.False(t, sm.isInIBDMode())
	sm.startSync()
	require.False(t, sm.ibdMode)
	require.Nil(t, sm.syncPeer)
}
