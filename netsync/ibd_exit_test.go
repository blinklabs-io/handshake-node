// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/blockchain"
	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

// addCurrentTip connects a block with a current timestamp on top of parent so
// the validated chain reports IsCurrent.
func addCurrentTip(t *testing.T, sm *SyncManager, params *chaincfg.Params,
	parentHash chainhash.Hash, parentHeight int32) *hnsutil.Block {

	t.Helper()
	blocks := generateTestBlocksFrom(t, params, parentHash,
		time.Now().Add(-time.Minute).Truncate(time.Second), parentHeight,
		1, 0)
	_, _, err := sm.chain.ProcessBlock(blocks[0], blockchain.BFNone)
	require.NoError(t, err)
	require.True(t, sm.chain.IsCurrent())
	return blocks[0]
}

// TestSyncPeerLossExitsIBDWhenAtTip verifies that losing the only higher peer
// at a current tip ends IBD, so inventory from an honest peer is fetched.
func TestSyncPeerLossExitsIBDWhenAtTip(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	addCurrentTip(t, sm, &params, *params.GenesisHash, 0)

	stalled := newSyncCandidate(t, sm, 2)
	sm.startSync()
	require.Same(t, stalled, sm.syncPeer)
	require.True(t, sm.ibdMode)
	sm.handleDonePeerMsg(stalled)
	require.Nil(t, sm.syncPeer)

	honest := newSyncCandidate(t, sm, 1)
	sm.peerStates[honest].requestedProofs = map[chainhash.Hash]struct{}{}
	hash := chainhash.Hash{0x42}
	announceInv(t, sm, honest, wire.NewInvVect(wire.InvTypeBlock, &hash))
	require.Contains(t, sm.peerStates[honest].requestedBlocks, hash,
		"inventory from an honest peer was ignored after sync peer loss")
	require.False(t, sm.ibdMode)
}

// TestSyncPeerLossKeepsIBDForMissingHeaderBlocks verifies that IBD stays
// active when a known header still needs its block, so an unselected peer
// cannot pin that block before a replacement sync peer is chosen.
func TestSyncPeerLossKeepsIBDForMissingHeaderBlocks(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	tip := addCurrentTip(t, sm, &params, *params.GenesisHash, 0)

	next := generateTestBlocksFrom(t, &params, *tip.Hash(),
		tip.MsgBlock().Header.Timestamp, 1, 1, 0)[0]
	_, err := sm.chain.ProcessBlockHeader(
		&next.MsgBlock().Header, blockchain.BFNone, false)
	require.NoError(t, err)
	hash := *next.Hash()

	stalled := newSyncCandidate(t, sm, 2)
	sm.startSync()
	require.Same(t, stalled, sm.syncPeer)
	require.Contains(t, sm.peerStates[stalled].requestedBlocks, hash)
	sm.handleDonePeerMsg(stalled)
	require.Nil(t, sm.syncPeer)
	require.NotContains(t, sm.requestedBlocks, hash)

	withholder := newSyncCandidate(t, sm, 1)
	sm.peerStates[withholder].requestedProofs = map[chainhash.Hash]struct{}{}
	announceInv(t, sm, withholder, wire.NewInvVect(wire.InvTypeBlock, &hash))
	require.NotContains(t, sm.requestedBlocks, hash,
		"unselected peer pinned a missing header block")

	honest := newSyncCandidate(t, sm, 2)
	sm.startSync()
	require.Same(t, honest, sm.syncPeer)
	require.Contains(t, sm.peerStates[honest].requestedBlocks, hash)
	require.NotContains(t, sm.peerStates[withholder].requestedBlocks, hash)
}
