// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/mempool"
	"github.com/blinklabs-io/handshake-node/peer"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

// TestOwnerLossRetriesSecondAnnouncer checks that a notfound reply or the
// departure of the peer that owns a request asks the second announcer for the
// hash without another inventory announcement.
func TestOwnerLossRetriesSecondAnnouncer(t *testing.T) {
	t.Parallel()

	for _, invType := range []wire.InvType{wire.InvTypeBlock, wire.InvTypeTx} {
		for _, notFound := range []bool{false, true} {
			name := "block"
			if invType == wire.InvTypeTx {
				name = "transaction"
			}
			if notFound {
				name += "_notfound"
			} else {
				name += "_disconnect"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				sm, params, tearDown := requestTestManager(t)
				defer tearDown()
				owner, ownerRemote, cleanupOwner :=
					connectSyncTestPeer(t, params, 0)
				defer cleanupOwner()
				backup, backupRemote, cleanupBackup :=
					connectSyncTestPeer(t, params, 1)
				defer cleanupBackup()
				sm.peerStates[owner] = newRequestTestState()
				backupState := newRequestTestState()
				sm.peerStates[backup] = backupState

				hash := chainhash.Hash{0x55}
				iv := wire.NewInvVect(invType, &hash)
				announceInv(t, sm, owner, iv)
				requireGetData(t, ownerRemote, params, hash)
				announceInv(t, sm, backup, iv)

				requests, local := sm.blockRequests, backupState.requestedBlocks
				if invType == wire.InvTypeTx {
					requests, local = sm.txRequests, backupState.requestedTxns
				}
				require.True(t, requests[hash].backup == backup)

				if notFound {
					response := wire.NewHnsMsgNotFound()
					require.NoError(t, response.AddInvVect(iv))
					sm.handleNotFoundMsg(&notFoundMsg{
						notFound: response, peer: owner,
					})
				} else {
					sm.handleDonePeerMsg(owner)
				}

				require.True(t, requests[hash].peer == backup,
					"the second announcer was not asked after owner loss")
				require.Contains(t, local, hash)
				requireGetData(t, backupRemote, params, hash)
			})
		}
	}
}

// TestOwnerLossRetriesDuringStall checks that a stall sample that releases the
// sync peer's block request asks the second announcer for it.
func TestOwnerLossRetriesDuringStall(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, params, 0)
	defer cleanupOwner()
	backup, backupRemote, cleanupBackup := connectSyncTestPeer(t, params, 1)
	defer cleanupBackup()
	sm.peerStates[owner] = newRequestTestState()
	sm.peerStates[backup] = newRequestTestState()

	hash := chainhash.Hash{0x56}
	iv := wire.NewInvVect(wire.InvTypeBlock, &hash)
	announceInv(t, sm, owner, iv)
	requireGetData(t, ownerRemote, params, hash)
	announceInv(t, sm, backup, iv)

	sm.syncPeer = owner
	sm.lastProgressTime = time.Now().Add(-maxStallDuration - time.Minute)
	sm.handleStallSample()

	require.True(t, sm.blockRequests[hash].peer == backup,
		"stall rotation did not ask the second announcer")
	requireGetData(t, backupRemote, params, hash)
}

// TestLateOwnerEventCannotDeleteReplacement checks that a notfound reply or
// disconnect from the old owner cannot erase the request a replacement peer
// now holds after a stall sample released it.
func TestLateOwnerEventCannotDeleteReplacement(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, params, 0)
	defer cleanupOwner()
	honest, honestRemote, cleanupHonest := connectSyncTestPeer(t, params, 1)
	defer cleanupHonest()
	sm.peerStates[owner] = newRequestTestState()
	sm.peerStates[honest] = newRequestTestState()

	hash := chainhash.Hash{0x57}
	iv := wire.NewInvVect(wire.InvTypeBlock, &hash)
	announceInv(t, sm, owner, iv)
	requireGetData(t, ownerRemote, params, hash)
	announceInv(t, sm, honest, iv)
	require.True(t, sm.blockRequests[hash].peer == owner)

	sm.syncPeer = owner
	sm.lastProgressTime = time.Now().Add(-maxStallDuration - time.Minute)
	sm.handleStallSample()
	announceInv(t, sm, honest, iv)
	require.True(t, sm.blockRequests[hash].peer == honest)
	requireGetData(t, honestRemote, params, hash)

	response := wire.NewHnsMsgNotFound()
	require.NoError(t, response.AddInvVect(iv))
	sm.handleNotFoundMsg(&notFoundMsg{notFound: response, peer: owner})
	require.Contains(t, sm.requestedBlocks, hash,
		"a late notfound from the old owner erased the replacement request")
	require.True(t, sm.blockRequests[hash].peer == honest)

	sm.handleDonePeerMsg(owner)
	require.Contains(t, sm.requestedBlocks, hash,
		"a late disconnect of the old owner erased the replacement request")
	require.Contains(t, sm.peerStates[honest].requestedBlocks, hash)
}

// TestOwnerLossDuringIBDDoesNotRetry checks that releasing an owner's request
// while the node is in initial block download does not ask the second
// announcer, the same rule an expired request follows.
func TestOwnerLossDuringIBDDoesNotRetry(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, params, 0)
	defer cleanupOwner()
	backup, _, cleanupBackup := connectSyncTestPeer(t, params, 1)
	defer cleanupBackup()
	sm.peerStates[owner] = newRequestTestState()
	backupState := newRequestTestState()
	sm.peerStates[backup] = backupState

	hash := chainhash.Hash{0x58}
	iv := wire.NewInvVect(wire.InvTypeBlock, &hash)
	announceInv(t, sm, owner, iv)
	requireGetData(t, ownerRemote, params, hash)
	announceInv(t, sm, backup, iv)

	sm.ibdMode = true
	sm.handleDonePeerMsg(owner)

	require.NotContains(t, sm.requestedBlocks, hash)
	require.Empty(t, backupState.requestedBlocks)
	require.Empty(t, backupState.requestQueue)
}

// TestFetchHigherPeersSkipsDisconnectedPeer checks that a peer that has
// disconnected but whose done event is still queued is not offered as a sync
// peer, so rotation cannot select the peer it just dropped.
func TestFetchHigherPeersSkipsDisconnectedPeer(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	departed := newSyncCandidate(t, sm, 5)
	live := newSyncCandidate(t, sm, 5)

	require.ElementsMatch(t, []*peer.Peer{departed, live},
		sm.fetchHigherPeers(0))
	departed.Disconnect()
	got := sm.fetchHigherPeers(0)
	require.Len(t, got, 1)
	require.True(t, got[0] == live,
		"a disconnected peer was offered as a sync candidate")
}

// TestDepartingBackupDoesNotDisplaceNextAnnouncer checks the window after a
// backup disconnects but before its done event removes it from peerStates: a
// later live announcer takes the backup slot and receives the retry.
func TestDepartingBackupDoesNotDisplaceNextAnnouncer(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, params, 0)
	defer cleanupOwner()
	departing, _, cleanupDeparting := connectSyncTestPeer(t, params, 1)
	defer cleanupDeparting()
	honest, honestRemote, cleanupHonest := connectSyncTestPeer(t, params, 2)
	defer cleanupHonest()
	sm.peerStates[owner] = newRequestTestState()
	sm.peerStates[departing] = newRequestTestState()
	honestState := newRequestTestState()
	sm.peerStates[honest] = honestState

	hash := chainhash.Hash{0x59}
	iv := wire.NewInvVect(wire.InvTypeBlock, &hash)
	announceInv(t, sm, owner, iv)
	requireGetData(t, ownerRemote, params, hash)
	announceInv(t, sm, departing, iv)
	require.True(t, sm.blockRequests[hash].backup == departing)

	departing.Disconnect()
	announceInv(t, sm, honest, iv)
	require.True(t, sm.blockRequests[hash].backup == honest,
		"a disconnected backup retained the second-announcer slot")

	response := wire.NewHnsMsgNotFound()
	require.NoError(t, response.AddInvVect(iv))
	sm.handleNotFoundMsg(&notFoundMsg{notFound: response, peer: owner})
	require.True(t, sm.blockRequests[hash].peer == honest,
		"the request was not retried from the live backup")
	require.Contains(t, honestState.requestedBlocks, hash)
	requireGetData(t, honestRemote, params, hash)
}

// TestStalledPeerLateBlockIsIgnored checks that a sync peer kept connected
// after a stall is not disconnected when it delivers a block the stall
// released.
func TestStalledPeerLateBlockIsIgnored(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	// Regression test mode accepts unrequested blocks, so use another name.
	params.Name = "netsync-late-reply"
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	sm.txMemPool = mempool.New(&mempool.Config{})
	tip := addCurrentTip(t, sm, &params, *params.GenesisHash, 0)

	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, &params, 1)
	defer cleanupOwner()
	state := newRequestTestState()
	sm.peerStates[owner] = state

	next := generateTestBlocksFrom(t, &params, *tip.Hash(),
		tip.MsgBlock().Header.Timestamp, 1, 1, 0)[0]
	hash := *next.Hash()
	announceInv(t, sm, owner, wire.NewInvVect(wire.InvTypeBlock, &hash))
	requireGetData(t, ownerRemote, &params, hash)

	sm.syncPeer = owner
	sm.lastProgressTime = time.Now().Add(-maxStallDuration - time.Minute)
	sm.handleStallSample()
	require.True(t, owner.Connected(),
		"a sync peer at our height stays connected after a stall")
	require.NotContains(t, state.requestedBlocks, hash)

	sm.handleBlockMsg(&blockMsg{block: next, peer: owner})
	require.True(t, owner.Connected(),
		"a late reply to a released request must not disconnect the peer")
}

// lateBlockFixture releases a block request from a connected sync peer at our
// height and returns the peer, its state, and the released block.
func lateBlockFixture(t *testing.T) (*SyncManager, *peer.Peer, *peerSyncState,
	*hnsutil.Block, func()) {

	t.Helper()
	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	// Regression test mode accepts unrequested blocks, so use another name.
	params.Name = "netsync-late-reply"
	sm, tearDown := makeMockSyncManager(t, &params)
	sm.txMemPool = mempool.New(&mempool.Config{})
	tip := addCurrentTip(t, sm, &params, *params.GenesisHash, 0)

	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, &params, 1)
	state := newRequestTestState()
	sm.peerStates[owner] = state

	next := generateTestBlocksFrom(t, &params, *tip.Hash(),
		tip.MsgBlock().Header.Timestamp, 1, 1, 0)[0]
	hash := *next.Hash()
	announceInv(t, sm, owner, wire.NewInvVect(wire.InvTypeBlock, &hash))
	requireGetData(t, ownerRemote, &params, hash)

	sm.syncPeer = owner
	sm.lastProgressTime = time.Now().Add(-maxStallDuration - time.Minute)
	sm.handleStallSample()
	require.True(t, owner.Connected())
	require.NotContains(t, state.requestedBlocks, hash)
	require.NotContains(t, sm.requestedBlocks, hash)
	return sm, owner, state, next, func() {
		cleanupOwner()
		tearDown()
	}
}

// TestStalledPeerLateBlockIsProcessedWithoutReplacement checks that a late
// reply is not dropped when no other peer holds the released request.
func TestStalledPeerLateBlockIsProcessedWithoutReplacement(t *testing.T) {
	t.Parallel()

	sm, owner, _, next, cleanup := lateBlockFixture(t)
	defer cleanup()

	sm.handleBlockMsg(&blockMsg{block: next, peer: owner})
	require.True(t, owner.Connected())
	have, err := sm.chain.HaveBlock(next.Hash())
	require.NoError(t, err)
	require.True(t, have,
		"the late reply was the only copy and must be processed")
}

// TestStalledPeerLateBlockIgnoredWhileAnotherPeerHoldsRequest checks that a
// late reply is dropped when a replacement peer already holds the request.
func TestStalledPeerLateBlockIgnoredWhileAnotherPeerHoldsRequest(t *testing.T) {
	t.Parallel()

	sm, owner, _, next, cleanup := lateBlockFixture(t)
	defer cleanup()
	sm.requestedBlocks[*next.Hash()] = struct{}{}

	sm.handleBlockMsg(&blockMsg{block: next, peer: owner})
	require.True(t, owner.Connected())
	have, err := sm.chain.HaveBlock(next.Hash())
	require.NoError(t, err)
	require.False(t, have, "the replacement peer owns the request")
}

// TestRetryKeepsReleasedRequestWhileBackupPending checks that a released
// request is queued for its backup announcer even while that announcer has a
// deferred request batch.
func TestRetryKeepsReleasedRequestWhileBackupPending(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	owner, ownerRemote, cleanupOwner := connectSyncTestPeer(t, params, 0)
	defer cleanupOwner()
	backup, _, cleanupBackup := connectSyncTestPeer(t, params, 1)
	defer cleanupBackup()
	sm.peerStates[owner] = newRequestTestState()
	backupState := newRequestTestState()
	sm.peerStates[backup] = backupState

	hash := chainhash.Hash{0x5d}
	iv := wire.NewInvVect(wire.InvTypeTx, &hash)
	announceInv(t, sm, owner, iv)
	requireGetData(t, ownerRemote, params, hash)
	announceInv(t, sm, backup, iv)
	require.Same(t, backup, sm.txRequests[hash].backup)

	backupState.requestRetryPending = true
	sm.handleDonePeerMsg(owner)

	require.Len(t, backupState.requestQueue, 1,
		"the released request was dropped while the backup was pending")
	require.Equal(t, hash, backupState.requestQueue[0].Hash)
}
