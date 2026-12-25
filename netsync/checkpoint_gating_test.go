// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"net"
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/blockchain"
	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/peer"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

// checkpointTestPeer connects a loopback peer advertising height and makes it
// the sync peer.  The returned connection is the remote end of the peer.
func checkpointTestPeer(t *testing.T, sm *SyncManager,
	params *chaincfg.Params, height int32) (*peer.Peer, net.Conn) {

	t.Helper()
	p, remote, cleanup := connectSyncTestPeer(t, params, height)
	t.Cleanup(cleanup)
	sm.peerStates[p] = newRequestTestState()
	sm.syncPeer = p
	return p, remote
}

func headersFor(t *testing.T, blocks ...*hnsutil.Block) *wire.HnsMsgHeaders {
	t.Helper()
	msg := &wire.HnsMsgHeaders{}
	for _, block := range blocks {
		msg.Headers = append(msg.Headers, &block.MsgBlock().Header)
	}
	return msg
}

func requireGetHeaders(t *testing.T, remote net.Conn, params *chaincfg.Params,
	wantFirstLocator chainhash.Hash) {

	t.Helper()
	msg := readSyncTestPeerMessage(t, remote, params)
	getHeaders, ok := msg.(*wire.HnsMsgGetHeaders)
	require.True(t, ok, "got %T, want *wire.HnsMsgGetHeaders", msg)
	require.NotEmpty(t, getHeaders.Locator)
	require.Equal(t, wantFirstLocator, chainhash.Hash(getHeaders.Locator[0]))
}

// TestCheckpointDownloadWaitsForProvenHeader verifies that a sync peer cannot
// make the node download a low-work fork before the best header chain proves
// the next checkpoint, and that a request batch stops at that checkpoint.
func TestCheckpointDownloadWaitsForProvenHeader(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	honest := generateTestBlocks(t, &params, 4)
	params.Checkpoints = []chaincfg.Checkpoint{{
		Height: 3, Hash: honest[2].Hash(),
	}}
	fork := generateTestBlocksFrom(t, &params, *params.GenesisHash,
		time.Time{}, 0, 2, 1)

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	syncPeer, remote := checkpointTestPeer(t, sm, &params, 2)
	sm.ibdMode = true

	// The peer's headers end before the checkpoint.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, fork...), peer: syncPeer,
	})
	_, headerHeight := sm.chain.BestHeader()
	require.Equal(t, int32(2), headerHeight)
	require.Empty(t, sm.requestedBlocks,
		"headers that do not reach the checkpoint must not download")

	// The honest chain proves the checkpoint.  The batch must not queue
	// the block past it.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, honest...), peer: syncPeer,
	})
	requireGetData(t, remote, &params,
		*honest[0].Hash(), *honest[1].Hash(), *honest[2].Hash())
	require.NotContains(t, sm.requestedBlocks, *honest[3].Hash(),
		"the next batch must wait until the checkpoint connects")

	for _, block := range honest[:3] {
		sm.handleBlockMsg(&blockMsg{block: block, peer: syncPeer})
	}
	requireGetData(t, remote, &params, *honest[3].Hash())
	require.Contains(t, sm.requestedBlocks, *honest[3].Hash())
	sm.handleBlockMsg(&blockMsg{block: honest[3], peer: syncPeer})
	require.Equal(t, int32(4), sm.chain.BestSnapshot().Height)
}

// TestIntermediateCheckpointKeepsHeaderFirstSync verifies that a block
// inventory announcement cannot bypass header-first sync after the selected
// peer ended IBD at an intermediate checkpoint.
func TestIntermediateCheckpointKeepsHeaderFirstSync(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	blocks := generateTestBlocks(t, &params, 6)
	params.Checkpoints = []chaincfg.Checkpoint{
		{Height: 3, Hash: blocks[2].Hash()},
		{Height: 5, Hash: blocks[4].Hash()},
		{Height: 6, Hash: blocks[5].Hash()},
	}

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	syncPeer, remote := checkpointTestPeer(t, sm, &params, 3)
	sm.ibdMode = true

	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, blocks[:3]...), peer: syncPeer,
	})
	requireGetData(t, remote, &params,
		*blocks[0].Hash(), *blocks[1].Hash(), *blocks[2].Hash())
	for _, block := range blocks[:3] {
		sm.handleBlockMsg(&blockMsg{block: block, peer: syncPeer})
	}
	require.Equal(t, int32(3), sm.chain.BestSnapshot().Height)
	require.False(t, sm.ibdMode,
		"the selected peer's header tip ends at the first checkpoint")

	announceInv(t, sm, syncPeer,
		wire.NewInvVect(wire.InvTypeBlock, blocks[3].Hash()))
	require.Empty(t, sm.requestedBlocks,
		"inventory must not bypass the next checkpoint")
	require.Empty(t, sm.peerStates[syncPeer].requestQueue)
	requireGetHeaders(t, remote, &params, *blocks[2].Hash())

	// The next headers can arrive before the blocks through height five.
	// Connecting that checkpoint must refill the download without more
	// invs.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, blocks[3:5]...), peer: syncPeer,
	})
	requireGetData(t, remote, &params, *blocks[3].Hash(), *blocks[4].Hash())
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, blocks[5:]...), peer: syncPeer,
	})
	require.Len(t, sm.requestedBlocks, 2,
		"the last range must wait for the checkpoint at height five")

	for _, block := range blocks[3:5] {
		sm.handleBlockMsg(&blockMsg{block: block, peer: syncPeer})
	}
	require.Contains(t, sm.requestedBlocks, *blocks[5].Hash(),
		"connecting the checkpoint at height five must refill")
	requireGetData(t, remote, &params, *blocks[5].Hash())
	sm.handleBlockMsg(&blockMsg{block: blocks[5], peer: syncPeer})
	require.Equal(t, int32(6), sm.chain.BestSnapshot().Height)
	require.False(t, sm.ibdMode)
}

// TestCheckpointHeaderBatchContinuation verifies that an inventory-driven
// header request continues when a full batch ends before the next checkpoint,
// even if the peer advertised a stale height or switched to a lower-work
// branch.
func TestCheckpointHeaderBatchContinuation(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	const count = wire.MaxBlockHeadersPerMsg + 2
	blocks := generateTestBlocks(t, &params, count)
	// The fork shares block 1 and ties the work of blocks until its last
	// header.
	fork := append([]*hnsutil.Block{blocks[0]},
		generateTestBlocksFrom(t, &params, *blocks[0].Hash(),
			blocks[0].MsgBlock().Header.Timestamp, 1, count-1, 1)...)
	params.Checkpoints = []chaincfg.Checkpoint{
		{Height: 1, Hash: blocks[0].Hash()},
		{Height: count, Hash: fork[count-1].Hash()},
	}

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	_, err := sm.chain.ProcessBlockHeader(
		&blocks[0].MsgBlock().Header, blockchain.BFNone, false)
	require.NoError(t, err)
	_, _, err = sm.chain.ProcessBlock(blocks[0], blockchain.BFNone)
	require.NoError(t, err)
	local, remote := checkpointTestPeer(t, sm, &params, 1)

	announceInv(t, sm, local,
		wire.NewInvVect(wire.InvTypeBlock, blocks[1].Hash()))
	requireGetHeaders(t, remote, &params, *blocks[0].Hash())

	// A full batch continues from its last header although the peer's
	// advertised height is stale.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, blocks[1:count-1]...), peer: local,
	})
	requireGetHeaders(t, remote, &params, *blocks[count-2].Hash())
	require.Empty(t, sm.requestedBlocks)

	// The peer switches to another branch that ties the best header's work.
	// A repeated best-header locator would suppress the next request.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, fork[1:count-1]...), peer: local,
	})
	requireGetHeaders(t, remote, &params, *fork[count-2].Hash())
	require.Empty(t, sm.requestedBlocks)

	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, fork[count-1]), peer: local,
	})
	require.Contains(t, sm.requestedBlocks, *fork[1].Hash())
}

// TestHeaderBatchCrossesCheckpoint verifies that a peer with a stale
// advertised height can finish a download spanning two checkpoints when a
// full header batch crosses the first checkpoint and stops before the next.
func TestHeaderBatchCrossesCheckpoint(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	const count = wire.MaxBlockHeadersPerMsg + 1
	blocks := generateTestBlocks(t, &params, count)
	params.Checkpoints = []chaincfg.Checkpoint{
		{Height: 3, Hash: blocks[2].Hash()},
		{Height: count, Hash: blocks[count-1].Hash()},
	}

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	local, remote := checkpointTestPeer(t, sm, &params, 3)
	sm.syncPeer = nil
	sm.peerStates[local].syncCandidate = true
	sm.startSync()
	require.Same(t, local, sm.syncPeer)
	requireGetHeaders(t, remote, &params, *params.GenesisHash)

	// The batch proves the first checkpoint and stops before the second.
	// The blocks through the first checkpoint download while the next
	// headers are requested.
	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, blocks[:count-1]...), peer: local,
	})
	requireGetHeaders(t, remote, &params, *blocks[count-2].Hash())
	requireGetData(t, remote, &params,
		*blocks[0].Hash(), *blocks[1].Hash(), *blocks[2].Hash())
	require.Len(t, sm.requestedBlocks, 3)
	for _, block := range blocks[:3] {
		sm.handleBlockMsg(&blockMsg{block: block, peer: local})
	}
	require.Equal(t, int32(3), sm.chain.BestSnapshot().Height)
	require.Empty(t, sm.requestedBlocks)

	sm.handleHeadersMsg(&headersMsg{
		headers: headersFor(t, blocks[count-1]), peer: local,
	})
	require.Contains(t, sm.requestedBlocks, *blocks[3].Hash())
	for _, block := range blocks[3:] {
		require.Contains(t, sm.requestedBlocks, *block.Hash())
		sm.handleBlockMsg(&blockMsg{block: block, peer: local})
	}
	require.Equal(t, int32(count), sm.chain.BestSnapshot().Height)
	require.False(t, sm.ibdMode)
}
