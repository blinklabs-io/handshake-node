// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/mempool"
	"github.com/blinklabs-io/handshake-node/peer"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

func newRequestTestState() *peerSyncState {
	return &peerSyncState{
		requestedTxns:   make(map[chainhash.Hash]struct{}),
		requestedBlocks: make(map[chainhash.Hash]struct{}),
		requestedProofs: make(map[chainhash.Hash]struct{}),
	}
}

func announceInv(t *testing.T, sm *SyncManager, p *peer.Peer,
	ivs ...*wire.InvVect) {

	t.Helper()
	inv := wire.NewHnsMsgInv()
	for _, iv := range ivs {
		require.NoError(t, inv.AddInvVect(iv))
	}
	sm.handleInvMsg(&invMsg{inv: inv, peer: p})
}

func requireGetData(t *testing.T, remote net.Conn, params *chaincfg.Params,
	want ...chainhash.Hash) {

	t.Helper()
	msg := readSyncTestPeerMessage(t, remote, params)
	getData, ok := msg.(*wire.HnsMsgGetData)
	require.True(t, ok, "got %T, want *wire.HnsMsgGetData", msg)
	got := make([]chainhash.Hash, 0, len(getData.Inventory))
	for _, iv := range getData.Inventory {
		got = append(got, iv.InvVect().Hash)
	}
	require.ElementsMatch(t, want, got)
}

func requestTestManager(t *testing.T) (*SyncManager, *chaincfg.Params,
	func()) {

	t.Helper()
	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	sm.txMemPool = mempool.New(&mempool.Config{})
	return sm, &params, tearDown
}

// TestExpireRequestsRetriesFromBackupAnnouncer checks that a block and a
// transaction requested from a peer that never answers are released after
// maxRequestDuration and requested from a later announcer instead.
func TestExpireRequestsRetriesFromBackupAnnouncer(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()

	silent, silentRemote, cleanupSilent := connectSyncTestPeer(t, params, 0)
	defer cleanupSilent()
	backup, backupRemote, cleanupBackup := connectSyncTestPeer(t, params, 1)
	defer cleanupBackup()
	silentState, backupState := newRequestTestState(), newRequestTestState()
	sm.peerStates[silent] = silentState
	sm.peerStates[backup] = backupState

	blockHash := chainhash.Hash{0x0b}
	txHash := chainhash.Hash{0x0c}
	blockIV := wire.NewInvVect(wire.InvTypeBlock, &blockHash)
	txIV := wire.NewInvVect(wire.InvTypeTx, &txHash)

	announceInv(t, sm, silent, blockIV, txIV)
	requireGetData(t, silentRemote, params, blockHash, txHash)

	// The second announcer is not asked while the first request is live.
	announceInv(t, sm, backup, blockIV, txIV)
	require.Empty(t, backupState.requestedBlocks)
	require.Empty(t, backupState.requestedTxns)

	// A request younger than the limit is kept.
	sm.expireRequests(time.Now())
	require.Contains(t, silentState.requestedBlocks, blockHash)
	require.Contains(t, silentState.requestedTxns, txHash)

	sm.expireRequests(time.Now().Add(maxRequestDuration + time.Second))

	require.NotContains(t, silentState.requestedBlocks, blockHash)
	require.NotContains(t, silentState.requestedTxns, txHash)
	require.Contains(t, backupState.requestedBlocks, blockHash)
	require.Contains(t, backupState.requestedTxns, txHash)
	require.Contains(t, sm.requestedBlocks, blockHash)
	require.Contains(t, sm.requestedTxns, txHash)
	require.Same(t, backup, sm.blockRequests[blockHash].peer)
	require.Same(t, backup, sm.txRequests[txHash].peer)
	requireGetData(t, backupRemote, params, blockHash, txHash)
	require.True(t, silent.Connected(),
		"a non-sync peer is not disconnected for an expired request")
}

// TestExpireRequestsWithoutBackupReleasesHash checks that an expired request
// with no other announcer is released so the next announcement requests it.
func TestExpireRequestsWithoutBackupReleasesHash(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()

	silent, silentRemote, cleanupSilent := connectSyncTestPeer(t, params, 0)
	defer cleanupSilent()
	other, otherRemote, cleanupOther := connectSyncTestPeer(t, params, 1)
	defer cleanupOther()
	sm.peerStates[silent] = newRequestTestState()
	sm.peerStates[other] = newRequestTestState()

	txHash := chainhash.Hash{0x0c}
	txIV := wire.NewInvVect(wire.InvTypeTx, &txHash)
	announceInv(t, sm, silent, txIV)
	requireGetData(t, silentRemote, params, txHash)

	sm.expireRequests(time.Now().Add(maxRequestDuration + time.Second))
	require.NotContains(t, sm.requestedTxns, txHash)
	require.NotContains(t, sm.peerStates[silent].requestedTxns, txHash)

	announceInv(t, sm, other, txIV)
	requireGetData(t, otherRemote, params, txHash)
	require.Contains(t, sm.peerStates[other].requestedTxns, txHash)
}

// TestExpireRequestsSyncPeerBlocks checks that a sync peer still delivering
// blocks keeps its requests and one that has gone quiet is disconnected.
func TestExpireRequestsSyncPeerBlocks(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()

	syncPeer, remote, cleanup := connectSyncTestPeer(t, params, 0)
	defer cleanup()
	state := newRequestTestState()
	sm.peerStates[syncPeer] = state
	sm.syncPeer = syncPeer

	blockHash := chainhash.Hash{0x0b}
	announceInv(t, sm, syncPeer, wire.NewInvVect(wire.InvTypeBlock, &blockHash))
	requireGetData(t, remote, params, blockHash)

	expired := time.Now().Add(maxRequestDuration + time.Second)
	sm.lastProgressTime = expired
	sm.expireRequests(expired)
	require.Contains(t, state.requestedBlocks, blockHash)
	require.True(t, syncPeer.Connected())

	sm.lastProgressTime = time.Now()
	sm.expireRequests(expired)
	require.NotContains(t, state.requestedBlocks, blockHash)
	require.NotContains(t, sm.requestedBlocks, blockHash)
	require.False(t, syncPeer.Connected(),
		"a sync peer that stopped delivering must be disconnected")
}

func fillRequests(n int, offset uint32,
	dst ...map[chainhash.Hash]struct{}) []chainhash.Hash {

	hashes := make([]chainhash.Hash, 0, n)
	for i := range n {
		var hash chainhash.Hash
		binary.LittleEndian.PutUint32(hash[:], offset+uint32(i)+1)
		for _, m := range dst {
			m[hash] = struct{}{}
		}
		hashes = append(hashes, hash)
	}
	return hashes
}

func countMissing(m map[chainhash.Hash]struct{},
	hashes []chainhash.Hash) int {

	missing := 0
	for _, hash := range hashes {
		if _, ok := m[hash]; !ok {
			missing++
		}
	}
	return missing
}

// TestRequestCapsDoNotEvict checks that a peer holding its per-peer maximum of
// requests, or a full global map, gets no further requests and that nothing
// already tracked is evicted.
func TestRequestCapsDoNotEvict(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		limit     int
		peerLimit int
		iv        func(*chainhash.Hash) *wire.InvVect
		maps      func(*SyncManager, *peerSyncState) (global, owned map[chainhash.Hash]struct{})
	}{
		{
			name:      "blocks",
			limit:     maxRequestedBlocks,
			peerLimit: maxPeerRequestedBlocks,
			iv: func(h *chainhash.Hash) *wire.InvVect {
				return wire.NewInvVect(wire.InvTypeBlock, h)
			},
			maps: func(sm *SyncManager, s *peerSyncState) (
				map[chainhash.Hash]struct{}, map[chainhash.Hash]struct{}) {

				return sm.requestedBlocks, s.requestedBlocks
			},
		},
		{
			name:      "transactions",
			limit:     maxRequestedTxns,
			peerLimit: maxPeerRequestedTxns,
			iv: func(h *chainhash.Hash) *wire.InvVect {
				return wire.NewInvVect(wire.InvTypeTx, h)
			},
			maps: func(sm *SyncManager, s *peerSyncState) (
				map[chainhash.Hash]struct{}, map[chainhash.Hash]struct{}) {

				return sm.requestedTxns, s.requestedTxns
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name+"/per peer", func(t *testing.T) {
			t.Parallel()

			sm, params, tearDown := requestTestManager(t)
			defer tearDown()
			p, _, cleanup := connectSyncTestPeer(t, params, 0)
			defer cleanup()
			state := newRequestTestState()
			sm.peerStates[p] = state
			global, owned := test.maps(sm, state)
			held := fillRequests(test.peerLimit, 0, global, owned)

			extra := chainhash.Hash{0xff, 0xff, 0xff, 0xff, 0x01}
			announceInv(t, sm, p, test.iv(&extra))

			require.NotContains(t, global, extra)
			require.NotContains(t, owned, extra)
			require.Len(t, global, test.peerLimit)
			require.Len(t, owned, test.peerLimit)
			require.Zero(t, countMissing(global, held),
				"existing requests must not be evicted")

			sm.handleDonePeerMsg(p)
			require.Empty(t, global,
				"disconnect must release every global request the peer owned")
		})

		t.Run(test.name+"/global", func(t *testing.T) {
			t.Parallel()

			sm, params, tearDown := requestTestManager(t)
			defer tearDown()
			p, _, cleanup := connectSyncTestPeer(t, params, 0)
			defer cleanup()
			state := newRequestTestState()
			sm.peerStates[p] = state
			global, owned := test.maps(sm, state)
			held := fillRequests(test.limit, 0, global)

			extra := chainhash.Hash{0xff, 0xff, 0xff, 0xff, 0x01}
			announceInv(t, sm, p, test.iv(&extra))

			require.NotContains(t, global, extra)
			require.Empty(t, owned)
			require.Len(t, global, test.limit)
			require.Zero(t, countMissing(global, held),
				"existing requests must not be evicted")
		})
	}
}

// TestOnePeerCannotFillGlobalRequests checks that a peer cannot take every
// global request slot: once it holds more than its share, its announcements
// are not requested and another peer's still are.
func TestOnePeerCannotFillGlobalRequests(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		invType wire.InvType
		maps    func(*SyncManager, *peerSyncState) (global, owned map[chainhash.Hash]struct{})
	}{
		{
			name:    "blocks",
			invType: wire.InvTypeBlock,
			maps: func(sm *SyncManager, s *peerSyncState) (
				map[chainhash.Hash]struct{}, map[chainhash.Hash]struct{}) {

				return sm.requestedBlocks, s.requestedBlocks
			},
		},
		{
			name:    "transactions",
			invType: wire.InvTypeTx,
			maps: func(sm *SyncManager, s *peerSyncState) (
				map[chainhash.Hash]struct{}, map[chainhash.Hash]struct{}) {

				return sm.requestedTxns, s.requestedTxns
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sm, params, tearDown := requestTestManager(t)
			defer tearDown()
			flooder, _, cleanupFlooder := connectSyncTestPeer(t, params, 0)
			defer cleanupFlooder()
			honest, honestRemote, cleanupHonest := connectSyncTestPeer(t, params, 1)
			defer cleanupHonest()
			flooderState, honestState := newRequestTestState(), newRequestTestState()
			sm.peerStates[flooder] = flooderState
			sm.peerStates[honest] = honestState

			// The flooder already holds all but one global slot.
			global, owned := test.maps(sm, flooderState)
			fillRequests(wire.MaxInvPerMsg-1, 0, global, owned)

			last := chainhash.Hash{0xee, 0xee, 0xee, 0xee, 0x02}
			announceInv(t, sm, flooder, wire.NewInvVect(test.invType, &last))
			_, took := owned[last]
			require.False(t, took,
				"a peer over its share must not take another request slot")

			want := chainhash.Hash{0xee, 0xee, 0xee, 0xee, 0x01}
			announceInv(t, sm, honest, wire.NewInvVect(test.invType, &want))
			_, honestOwned := test.maps(sm, honestState)
			_, requested := honestOwned[want]
			require.True(t, requested,
				"another peer's announcement must still be requested")
			requireGetData(t, honestRemote, params, want)
		})
	}
}

// TestExpireRequestsDoesNotRetryDuringIBD checks that an expired request is
// released during initial block download without asking the backup
// announcer for it.
func TestExpireRequestsDoesNotRetryDuringIBD(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()

	silent, silentRemote, cleanupSilent := connectSyncTestPeer(t, params, 0)
	defer cleanupSilent()
	backup, _, cleanupBackup := connectSyncTestPeer(t, params, 1)
	defer cleanupBackup()
	silentState, backupState := newRequestTestState(), newRequestTestState()
	sm.peerStates[silent] = silentState
	sm.peerStates[backup] = backupState

	blockHash := chainhash.Hash{0x1b}
	txHash := chainhash.Hash{0x1c}
	blockIV := wire.NewInvVect(wire.InvTypeBlock, &blockHash)
	txIV := wire.NewInvVect(wire.InvTypeTx, &txHash)

	announceInv(t, sm, silent, blockIV, txIV)
	requireGetData(t, silentRemote, params, blockHash, txHash)
	announceInv(t, sm, backup, blockIV, txIV)
	require.Same(t, backup, sm.blockRequests[blockHash].backup)
	require.Same(t, backup, sm.txRequests[txHash].backup)

	sm.ibdMode = true
	sm.expireRequests(time.Now().Add(maxRequestDuration + time.Second))

	require.NotContains(t, sm.requestedBlocks, blockHash)
	require.NotContains(t, sm.requestedTxns, txHash)
	require.NotContains(t, silentState.requestedBlocks, blockHash)
	require.NotContains(t, silentState.requestedTxns, txHash)
	require.Empty(t, backupState.requestedBlocks,
		"the backup announcer must not be asked during IBD")
	require.Empty(t, backupState.requestedTxns,
		"the backup announcer must not be asked during IBD")
	require.Empty(t, backupState.requestQueue)
}

// TestExpireRequestsRetriesAtCurrentTipDuringIBD checks that an expired
// request is retried from its backup announcer while IBD is set at an aligned
// current tip, where inventory is requested again.
func TestExpireRequestsRetriesAtCurrentTipDuringIBD(t *testing.T) {
	t.Parallel()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	addCurrentTip(t, sm, params, *params.GenesisHash, 0)

	silent, silentRemote, cleanupSilent := connectSyncTestPeer(t, params, 0)
	defer cleanupSilent()
	backup, backupRemote, cleanupBackup := connectSyncTestPeer(t, params, 1)
	defer cleanupBackup()
	silentState, backupState := newRequestTestState(), newRequestTestState()
	sm.peerStates[silent] = silentState
	sm.peerStates[backup] = backupState

	txHash := chainhash.Hash{0x2c}
	txIV := wire.NewInvVect(wire.InvTypeTx, &txHash)
	announceInv(t, sm, silent, txIV)
	requireGetData(t, silentRemote, params, txHash)
	announceInv(t, sm, backup, txIV)
	require.Same(t, backup, sm.txRequests[txHash].backup)

	sm.ibdMode = true
	require.True(t, sm.current())
	sm.expireRequests(time.Now().Add(maxRequestDuration + time.Second))

	require.Contains(t, backupState.requestedTxns, txHash,
		"the backup announcer must be asked at a current tip")
	requireGetData(t, backupRemote, params, txHash)
}
