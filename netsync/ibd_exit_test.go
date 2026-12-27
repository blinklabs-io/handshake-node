// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"errors"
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

// TestFalseHeightPeersCannotSuppressCurrentTipInventory verifies that a peer's
// unverified advertised height cannot suppress honest block and transaction
// inventory at a validated current tip, including after the sync role rotates
// between false-height peers.
func TestFalseHeightPeersCannotSuppressCurrentTipInventory(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	tip := addCurrentTip(t, sm, params, *params.GenesisHash, 0)
	_, err := sm.chain.ProcessBlockHeader(
		&tip.MsgBlock().Header, blockchain.BFNone, false)
	require.NoError(t, err)
	_, headerHeight := sm.chain.BestHeader()
	require.Equal(t, int32(1), headerHeight)

	first := newSyncCandidate(t, sm, 2)
	sm.startSync()
	require.Same(t, first, sm.syncPeer)
	require.True(t, sm.ibdMode)
	honest := newSyncCandidate(t, sm, 1)
	second := newSyncCandidate(t, sm, 2)
	sm.peerStates[honest].requestedProofs = map[chainhash.Hash]struct{}{}

	announce := func(seed byte) {
		blockHash := chainhash.Hash{seed}
		txHash := chainhash.Hash{seed + 1}
		announceInv(t, sm, honest,
			wire.NewInvVect(wire.InvTypeBlock, &blockHash),
			wire.NewInvVect(wire.InvTypeTx, &txHash))
		require.Contains(t, sm.peerStates[honest].requestedBlocks,
			blockHash)
		require.Contains(t, sm.peerStates[honest].requestedTxns, txHash)
	}
	announce(0x41)

	sm.lastProgressTime = time.Now().Add(-maxStallDuration - time.Minute)
	sm.handleStallSample()
	sm.handleDonePeerMsg(first)
	require.Same(t, second, sm.syncPeer)
	require.True(t, sm.ibdMode)
	announce(0x43)
}

// TestUnverifiedHeightKeepsIBDGuardForDivergentHeaders verifies that the
// IBD inventory guard stays in force once a header branch is ahead of the
// validated chain: the sync peer's block announcements are ignored while IBD
// is active.  The sync peer is the announcer so only the IBD guard, not the
// earlier non-sync-peer guard, can refuse it.
func TestUnverifiedHeightKeepsIBDGuardForDivergentHeaders(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	tip := addCurrentTip(t, sm, params, *params.GenesisHash, 0)
	next := generateTestBlocksFrom(t, params, *tip.Hash(),
		tip.MsgBlock().Header.Timestamp, 1, 1, 0)[0]
	_, err := sm.chain.ProcessBlockHeader(
		&next.MsgBlock().Header, blockchain.BFNone, false)
	require.NoError(t, err)

	syncPeer := newSyncCandidate(t, sm, 2)
	sm.startSync()
	require.Same(t, syncPeer, sm.syncPeer)
	require.True(t, sm.ibdMode)
	sm.peerStates[syncPeer].requestedProofs = map[chainhash.Hash]struct{}{}

	hash := chainhash.Hash{0x51}
	announceInv(t, sm, syncPeer, wire.NewInvVect(wire.InvTypeBlock, &hash))
	require.NotContains(t, sm.peerStates[syncPeer].requestedBlocks, hash,
		"inventory must stay ignored while a header branch needs blocks")
}

// TestQueueFailureOfSyncPeerExitsIBDAtTip verifies that dropping the sync peer
// after a failed queued request ends IBD at an aligned current tip, as losing
// the peer does.
func TestQueueFailureOfSyncPeerExitsIBDAtTip(t *testing.T) {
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

	sm.failActiveQueuedRequest(stalled, "getheaders",
		errors.New("queue closed"), nil)
	require.Nil(t, sm.syncPeer)
	require.False(t, sm.ibdMode,
		"IBD must end when the dropped sync peer leaves an aligned tip")
}

// TestConnectedBlockCleansMempoolBehindKnownHeaders verifies that a connected
// block still cleans the mempool while known headers are ahead of it.
func TestConnectedBlockCleansMempoolBehindKnownHeaders(t *testing.T) {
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
	require.False(t, sm.current())

	txPool, block := coinbaseProofPoolAndBlock(t)
	sm.txMemPool = txPool
	sm.handleBlockchainNotification(&blockchain.Notification{
		Type: blockchain.NTBlockConnected,
		Data: block,
	})

	proofs, err := txPool.CoinbaseProofs(1)
	require.NoError(t, err)
	require.Empty(t, proofs,
		"a connected block must clean the mempool behind known headers")
}

// TestSiblingHeaderAfterDirectBlockKeepsCurrent verifies that a block
// connected without its header first moves the best header, so a sibling
// header with equal work cannot make the validated tip look non-current.
func TestSiblingHeaderAfterDirectBlockKeepsCurrent(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	tip := addCurrentTip(t, sm, &params, *params.GenesisHash, 0)
	bestHash, _ := sm.chain.BestHeader()
	require.Equal(t, *tip.Hash(), bestHash)

	sibling := generateTestBlocksFrom(t, &params, *params.GenesisHash,
		time.Now().Add(-time.Minute).Truncate(time.Second), 0, 1, 1)[0]
	_, err := sm.chain.ProcessBlockHeader(
		&sibling.MsgBlock().Header, blockchain.BFNone, false)
	require.NoError(t, err)
	require.True(t, sm.current(),
		"an equal-work sibling header must not make the tip non-current")
}
