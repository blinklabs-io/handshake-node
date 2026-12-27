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

// TestKnownHeadersDoNotResetIBDStallTimer verifies that a sync peer replaying
// headers it already delivered cannot keep refreshing the stall timer.
func TestKnownHeadersDoNotResetIBDStallTimer(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	syncPeer := startIBD(t, sm, 2)
	block := generateTestBlocks(t, &params, 1)[0]

	// New headers advance the best header and count as progress.
	sm.lastProgressTime = time.Time{}
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, block), peer: syncPeer,
	})
	_, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(1), bestHeight)
	require.False(t, sm.lastProgressTime.IsZero(),
		"headers that advance the best header are progress")

	sm.lastProgressTime = time.Time{}
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, block), peer: syncPeer,
	})
	require.True(t, sm.lastProgressTime.IsZero(),
		"replayed headers must not refresh the stall timer")
}

// TestIBDHeaderBatchLocators verifies the continuation request during IBD:
// a batch that advances the best header continues from a full locator, and a
// full lower-work batch continues from its own last header instead of
// repeating the best header's locator, which would loop on the same fork.
func TestIBDHeaderBatchLocators(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	const count = wire.MaxBlockHeadersPerMsg
	honest := generateTestBlocks(t, &params, count)
	fork := generateTestBlocksFrom(t, &params, *params.GenesisHash,
		time.Time{}, 0, count, 1)

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	syncPeer, remote := checkpointTestPeer(t, sm, &params, 2*count)
	sm.ibdMode = true

	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, honest...), peer: syncPeer,
	})
	msg := readSyncTestPeerMessage(t, remote, &params)
	getHeaders, ok := msg.(*wire.HnsMsgGetHeaders)
	require.True(t, ok, "got %T, want *wire.HnsMsgGetHeaders", msg)
	require.Equal(t, *honest[count-1].Hash(),
		chainhash.Hash(getHeaders.Locator[0]))
	require.Greater(t, len(getHeaders.Locator), 1,
		"progress must continue from a full locator")
	require.Equal(t, *params.GenesisHash,
		chainhash.Hash(getHeaders.Locator[len(getHeaders.Locator)-1]))

	// The fork ties the best header's work, so the best header does not
	// move.  The peer must still be asked for what follows the fork.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, fork...), peer: syncPeer,
	})
	bestHash, _ := sm.chain.BestHeader()
	require.Equal(t, *honest[count-1].Hash(), bestHash)
	requireGetHeaders(t, remote, &params, *fork[count-1].Hash())
}

// TestInvalidBlockDoesNotRemainBestHeader verifies that a block failing full
// validation takes its header descendants off the best header chain, and that
// those descendants cannot be extended again.
func TestInvalidBlockDoesNotRemainBestHeader(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	bad := overpayingBlock(t, &params, generateTestBlocks(t, &params, 1)[0])
	kids := generateTestBlocksFrom(t, &params, *bad.Hash(),
		bad.MsgBlock().Header.Timestamp, 1, 3, 0)
	for _, block := range append([]*hnsutil.Block{bad}, kids[:2]...) {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}
	_, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(3), bestHeight)

	_, _, err := sm.chain.ProcessBlock(bad, blockchain.BFNone)
	require.Error(t, err)

	bestHash, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(0), bestHeight,
		"the best header must leave the failed branch")
	require.Equal(t, *params.GenesisHash, bestHash)

	_, err = sm.chain.ProcessBlockHeader(
		&kids[2].MsgBlock().Header, blockchain.BFNone, false)
	require.Error(t, err)
	bestHash, bestHeight = sm.chain.BestHeader()
	require.Equal(t, int32(0), bestHeight)
	require.Equal(t, *params.GenesisHash, bestHash)
}

// TestInvalidBlockReselectsValidHeaderBranch verifies that when the failed
// branch leaves the best header chain, a valid header-only branch with more
// work than the failed block's parent becomes the best header.
func TestInvalidBlockReselectsValidHeaderBranch(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	bad := overpayingBlock(t, &params, generateTestBlocks(t, &params, 1)[0])
	kids := generateTestBlocksFrom(t, &params, *bad.Hash(),
		bad.MsgBlock().Header.Timestamp, 1, 2, 0)
	valid := generateTestBlocksFrom(t, &params, *params.GenesisHash,
		params.GenesisBlock.Header.Timestamp, 0, 2, 1)
	headers := append([]*hnsutil.Block{bad}, kids...)
	headers = append(headers, valid...)
	for _, block := range headers {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}
	_, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(3), bestHeight)

	_, _, err := sm.chain.ProcessBlock(bad, blockchain.BFNone)
	require.Error(t, err)

	bestHash, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(2), bestHeight,
		"the best header must move to the valid header branch")
	require.Equal(t, *valid[1].Hash(), bestHash)
}

// TestInvalidSideBranchCannotExtendHeaders verifies that a failed
// reorganization marks the header-only descendants of the failed block
// invalid, so a later header cannot promote that branch with more work.
func TestInvalidSideBranchCannotExtendHeaders(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	honest := generateTestBlocks(t, &params, 4)
	for _, block := range honest[:2] {
		_, _, err := sm.chain.ProcessBlock(block, blockchain.BFNone)
		require.NoError(t, err)
	}
	for _, block := range honest[2:] {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}

	bad := overpayingBlock(t, &params,
		generateTestBlocksFrom(t, &params, *params.GenesisHash,
			time.Time{}, 0, 1, 1)[0])
	rest := generateTestBlocksFrom(t, &params, *bad.Hash(),
		bad.MsgBlock().Header.Timestamp, 1, 4, 1)
	fork := append([]*hnsutil.Block{bad}, rest...)
	for _, block := range fork[:4] {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}
	for _, block := range fork[:2] {
		_, _, err := sm.chain.ProcessBlock(block, blockchain.BFNone)
		require.NoError(t, err)
	}
	_, _, err := sm.chain.ProcessBlock(fork[2], blockchain.BFNone)
	require.Error(t, err)

	_, err = sm.chain.ProcessBlockHeader(
		&fork[4].MsgBlock().Header, blockchain.BFNone, false)
	require.Error(t, err)
	bestHash, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(4), bestHeight)
	require.Equal(t, *honest[3].Hash(), bestHash)
}

// TestIBDContinuesLowerWorkBatchAtAdvertisedHeight verifies that a full
// lower-work header batch is continued from its own last header even when the
// sync peer's advertised height does not exceed the best header, and that the
// known headers do not count as progress.
func TestIBDContinuesLowerWorkBatchAtAdvertisedHeight(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	const count = wire.MaxBlockHeadersPerMsg
	honest := generateTestBlocks(t, &params, count)
	fork := generateTestBlocksFrom(t, &params, *params.GenesisHash,
		time.Time{}, 0, count, 1)

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	for _, block := range honest {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}
	syncPeer, remote := checkpointTestPeer(t, sm, &params, count)
	sm.ibdMode = true

	sm.lastProgressTime = time.Time{}
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, fork...), peer: syncPeer,
	})
	bestHash, _ := sm.chain.BestHeader()
	require.Equal(t, *honest[count-1].Hash(), bestHash)
	requireGetHeaders(t, remote, &params, *fork[count-1].Hash())
	require.True(t, sm.lastProgressTime.IsZero(),
		"a lower-work batch must not refresh the stall timer")
}

// TestInvalidBlockReselectsValidPrefixOfInvalidatedBranch verifies that the
// best header can move to a valid header whose only children are invalid,
// rather than falling back to the validated tip.
func TestInvalidBlockReselectsValidPrefixOfInvalidatedBranch(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	bad := overpayingBlock(t, &params, generateTestBlocks(t, &params, 1)[0])
	kids := generateTestBlocksFrom(t, &params, *bad.Hash(),
		bad.MsgBlock().Header.Timestamp, 1, 2, 0)
	other := generateTestBlocksFrom(t, &params, *params.GenesisHash,
		params.GenesisBlock.Header.Timestamp, 0, 3, 1)
	headers := append([]*hnsutil.Block{bad}, kids...)
	headers = append(headers, other...)
	for _, block := range headers {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}
	bestHash, bestHeight := sm.chain.BestHeader()
	require.Equal(t, int32(3), bestHeight)
	require.Equal(t, *kids[1].Hash(), bestHash)

	require.NoError(t, sm.chain.InvalidateBlock(other[2].Hash()))
	_, _, err := sm.chain.ProcessBlock(bad, blockchain.BFNone)
	require.Error(t, err)

	bestHash, bestHeight = sm.chain.BestHeader()
	require.Equal(t, int32(2), bestHeight,
		"the best header must move to the valid prefix of the other branch")
	require.Equal(t, *other[1].Hash(), bestHash)
}

// TestNonSyncPeerLowerWorkBatchDoesNotContinue verifies that a full batch of
// known headers from a peer other than the sync peer does not make the sync
// peer walk the headers again.
func TestNonSyncPeerLowerWorkBatchDoesNotContinue(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	const count = wire.MaxBlockHeadersPerMsg
	honest := generateTestBlocks(t, &params, count)

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	for _, block := range honest {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}
	other, _, cleanupOther := connectSyncTestPeer(t, &params, count)
	defer cleanupOther()
	sm.peerStates[other] = newRequestTestState()
	_, remote := checkpointTestPeer(t, sm, &params, 2*count)
	sm.ibdMode = true

	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, honest...), peer: other,
	})
	require.NoError(t, remote.SetReadDeadline(
		time.Now().Add(200*time.Millisecond)))
	_, msg, _, err := wire.ReadHandshakeMessageN(remote, params.Net)
	require.Error(t, err, "the sync peer was sent %T", msg)
}
