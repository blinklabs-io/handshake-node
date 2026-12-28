// Copyright (c) 2013-2017 The btcsuite developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blinklabs-io/handshake-node/blockchain"
	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/database"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/mempool"
	peerpkg "github.com/blinklabs-io/handshake-node/peer"
	"github.com/blinklabs-io/handshake-node/wire"
)

const (
	// minInFlightBlocks is the minimum number of blocks that should be
	// in the request queue for the initial block download mode before
	// requesting more.
	minInFlightBlocks = 10

	// maxInFlightBlocks is the maximum number of blocks to request from
	// the sync peer during initial block download. Keeping this bounded
	// avoids flooding the peer with a full inv-sized request and receiving
	// many far-future blocks before their parents.
	maxInFlightBlocks = 128

	// maxRejectedTxns is the maximum number of rejected transactions
	// hashes to store in memory.
	maxRejectedTxns = 1000

	// maxRejectedBlocks is the maximum number of rejected block hashes to
	// store in memory.
	maxRejectedBlocks = wire.MaxInvPerMsg

	// maxRequestedBlocks is the maximum number of requested block hashes
	// held across all peers.  Requests beyond it are dropped rather than
	// evicting an existing entry.
	maxRequestedBlocks = wire.MaxInvPerMsg

	// maxRequestedTxns is the maximum number of requested transaction
	// hashes held across all peers.  Requests beyond it are dropped rather
	// than evicting an existing entry.
	maxRequestedTxns = wire.MaxInvPerMsg

	// maxPeerRequestedBlocks and maxPeerRequestedTxns cap the requests any
	// one peer may hold.  They are a small share of the global caps so a
	// peer announcing hashes it never serves cannot take every request
	// slot and starve announcements from other peers.
	maxPeerRequestedBlocks = maxRequestedBlocks / 10
	maxPeerRequestedTxns   = maxRequestedTxns / 10

	// maxRequestedProofs is the maximum number of requested claim or
	// airdrop proof hashes to store in memory.
	maxRequestedProofs = wire.MaxInvPerMsg

	// maxStallDuration is the time after which we will disconnect our
	// current sync peer if we haven't made progress.
	maxStallDuration = 3 * time.Minute

	// maxRequestDuration is the longest one peer may hold a block or
	// transaction request without delivering it.
	maxRequestDuration = 3 * time.Minute

	// stallSampleInterval the interval at which we will check to see if our
	// sync has stalled.
	stallSampleInterval = 30 * time.Second
)

// zeroHash is the zero value hash (all zeros).  It is defined as a convenience.
var zeroHash chainhash.Hash

// newPeerMsg signifies a newly connected peer to the block handler.
type newPeerMsg struct {
	peer *peerpkg.Peer
}

// blockMsg packages a bitcoin block message and the peer it came from together
// so the block handler has access to that information.
type blockMsg struct {
	block *hnsutil.Block
	peer  *peerpkg.Peer
	reply chan struct{}
}

// invMsg packages a bitcoin inv message and the peer it came from together
// so the block handler has access to that information.
type invMsg struct {
	inv  *wire.HnsMsgInv
	peer *peerpkg.Peer
}

// headersMsg packages a bitcoin headers message and the peer it came from
// together so the block handler has access to that information.
type headersMsg struct {
	headers *wire.HnsMsgHeaders
	peer    *peerpkg.Peer
}

// notFoundMsg packages a bitcoin notfound message and the peer it came from
// together so the block handler has access to that information.
type notFoundMsg struct {
	notFound *wire.HnsMsgNotFound
	peer     *peerpkg.Peer
}

// donePeerMsg signifies a newly disconnected peer to the block handler.
type donePeerMsg struct {
	peer *peerpkg.Peer
}

// txMsg packages a bitcoin tx message and the peer it came from together
// so the block handler has access to that information.
type txMsg struct {
	tx    *hnsutil.Tx
	peer  *peerpkg.Peer
	reply chan struct{}
}

// coinbaseProofMsg packages a claim or airdrop proof hash and the peer it came
// from so the sync manager can clear pending getdata state.
type coinbaseProofMsg struct {
	hash chainhash.Hash
	peer *peerpkg.Peer
}

// getSyncPeerMsg is a message type to be sent across the message channel for
// retrieving the current sync peer.
type getSyncPeerMsg struct {
	reply chan int32
}

// processBlockResponse is a response sent to the reply channel of a
// processBlockMsg.
type processBlockResponse struct {
	isOrphan bool
	err      error
}

// processBlockMsg is a message type to be sent across the message channel
// for requested a block is processed.  Note this call differs from blockMsg
// above in that blockMsg is intended for blocks that came from peers and have
// extra handling whereas this message essentially is just a concurrent safe
// way to call ProcessBlock on the internal block chain instance.
type processBlockMsg struct {
	block *hnsutil.Block
	flags blockchain.BehaviorFlags
	reply chan processBlockResponse
}

// isCurrentMsg is a message type to be sent across the message channel for
// requesting whether or not the sync manager believes it is synced with the
// currently connected peers.
type isCurrentMsg struct {
	reply chan bool
}

// pauseMsg is a message type to be sent across the message channel for
// pausing the sync manager.  This effectively provides the caller with
// exclusive access over the manager until a receive is performed on the
// unpause channel.
type pauseMsg struct {
	unpause <-chan struct{}
}

// headerNode is used as a node in a list of headers that are linked together
// between checkpoints.
type headerNode struct {
	height int32
	hash   *chainhash.Hash
}

// peerSyncState stores additional information that the SyncManager tracks
// about a peer.
type peerSyncState struct {
	syncCandidate       bool
	requestQueue        []*wire.InvVect
	requestRetryPending bool
	requestedTxns       map[chainhash.Hash]struct{}
	requestedBlocks     map[chainhash.Hash]struct{}
	requestedProofs     map[chainhash.Hash]struct{}

	// releasedBlocks holds the blocks released from this peer by its last
	// request cleanup, so a late reply from a peer that stays connected is
	// ignored instead of treated as unrequested.
	releasedBlocks map[chainhash.Hash]struct{}
}

// inFlightRequest records which peer owes a requested block or transaction,
// when it was asked for, and one other announcer that can be asked instead if
// the owner stays silent.
type inFlightRequest struct {
	peer        *peerpkg.Peer
	requestedAt time.Time
	backup      *peerpkg.Peer
	backupType  wire.InvType
}

type fetchHeadersResult uint8

const (
	fetchHeadersNotStarted fetchHeadersResult = iota
	fetchHeadersQueued
	fetchHeadersBackpressured
	fetchHeadersPeerFailed
)

type deferredSyncRequest struct {
	peer    *peerpkg.Peer
	request string
	retry   func() error
}

// limitAdd is a helper function for maps that require a maximum limit by
// evicting an arbitrary value if adding the new value would cause it to
// overflow the maximum allowed.
func limitAdd(m map[chainhash.Hash]struct{}, hash chainhash.Hash, limit int) {
	if _, ok := m[hash]; ok {
		return
	}

	if len(m) >= limit {
		// The iteration order is not important because an adversary would
		// have to be able to pull off preimage attacks on the hashing
		// function in order to target eviction of specific entries.
		for txHash := range m {
			delete(m, txHash)
			break
		}
	}
	m[hash] = struct{}{}
}

// SyncManager is used to communicate block related messages with peers. The
// SyncManager is started as by executing Start() in a goroutine. Once started,
// it selects peers to sync from and starts the initial block download. Once the
// chain is in sync, the SyncManager handles incoming block and header
// notifications and relays announcements of new blocks to peers.
type SyncManager struct {
	peerNotifier   PeerNotifier
	started        atomic.Int32
	shutdown       atomic.Int32
	chain          *blockchain.BlockChain
	txMemPool      *mempool.TxPool
	chainParams    *chaincfg.Params
	progressLogger *blockProgressLogger
	msgChan        chan any
	wg             sync.WaitGroup
	quit           chan struct{}

	// These fields should only be accessed from the blockHandler thread
	rejectedBlocks  map[chainhash.Hash]struct{}
	rejectedTxns    map[chainhash.Hash]struct{}
	requestedTxns   map[chainhash.Hash]struct{}
	requestedBlocks map[chainhash.Hash]struct{}
	requestedProofs map[chainhash.Hash]struct{}
	// blockRequests and txRequests hold the owner and age of the entries in
	// requestedBlocks and requestedTxns.  They are pruned lazily by
	// expireRequests, so an entry is only meaningful while its hash is in
	// the matching requested map.
	blockRequests    map[chainhash.Hash]inFlightRequest
	txRequests       map[chainhash.Hash]inFlightRequest
	syncPeer         *peerpkg.Peer
	peerStates       map[*peerpkg.Peer]*peerSyncState
	lastProgressTime time.Time
	// deferredSyncRequest is the single exact sync operation rejected by
	// transient aggregate outbound backpressure.  It is retried on the bounded
	// stall cadence without treating the remote peer as faulty.
	deferredSyncRequest *deferredSyncRequest

	latestBlockLocatorByHeader func() (blockchain.BlockLocator, error)

	// The following fields are used for the initial block download mode.
	ibdMode bool

	// An optional fee estimator.
	feeEstimator *mempool.FeeEstimator
}

// findNextHeaderCheckpoint returns the next checkpoint after the passed height.
// It returns nil when there is not one either because the height is already
// later than the final checkpoint or some other reason such as disabled
// checkpoints.
func (sm *SyncManager) findNextHeaderCheckpoint(height int32) *chaincfg.Checkpoint {
	checkpoints := sm.chain.Checkpoints()
	if len(checkpoints) == 0 {
		return nil
	}

	// There is no next checkpoint if the height is already after the final
	// checkpoint.
	finalCheckpoint := &checkpoints[len(checkpoints)-1]
	if height >= finalCheckpoint.Height {
		return nil
	}

	// Find the next checkpoint.
	nextCheckpoint := finalCheckpoint
	for i := len(checkpoints) - 2; i >= 0; i-- {
		if height >= checkpoints[i].Height {
			break
		}
		nextCheckpoint = &checkpoints[i]
	}
	return nextCheckpoint
}

// fetchHigherPeers returns all the peers that are at a higher block than the
// given height.  The peers that are not sync candidates are omitted from the
// returned list.
func (sm *SyncManager) fetchHigherPeers(height int32) []*peerpkg.Peer {
	higherPeers := make([]*peerpkg.Peer, 0, len(sm.peerStates))
	for peer, state := range sm.peerStates {
		// A disconnected peer stays in peerStates until its done event is
		// processed.  Do not select it again during rotation.
		select {
		case <-peer.Done():
			continue
		default:
		}

		if !state.syncCandidate {
			continue
		}

		if peer.LastBlock() <= height {
			continue
		}

		higherPeers = append(higherPeers, peer)
	}

	return higherPeers
}

func highestBlockPeer(peers []*peerpkg.Peer) *peerpkg.Peer {
	if len(peers) == 0 {
		return nil
	}

	bestPeer := peers[0]
	for _, peer := range peers[1:] {
		if peer.LastBlock() > bestPeer.LastBlock() {
			bestPeer = peer
		}
	}
	return bestPeer
}

// isInIBDMode returns true if there's more blocks needed to be downloaded to
// catch up to the latest chain tip.
func (sm *SyncManager) isInIBDMode() bool {
	best := sm.chain.BestSnapshot()
	higherPeers := sm.fetchHigherPeers(best.Height)
	if sm.chain.IsCurrent() && len(higherPeers) == 0 {
		return false
	}

	return true
}

// fetchHeaders picks the peer with the highest advertised header height and
// pushes a getheaders message to it.
func (sm *SyncManager) fetchHeaders() fetchHeadersResult {
	_, height := sm.chain.BestHeader()
	higherPeers := sm.fetchHigherPeers(height)
	if len(higherPeers) == 0 {
		log.Warnf("No sync peer candidates available")
		return fetchHeadersNotStarted
	}
	bestPeer := highestBlockPeer(higherPeers)

	latestBlockLocatorByHeader := sm.latestBlockLocatorByHeader
	if latestBlockLocatorByHeader == nil {
		latestBlockLocatorByHeader = sm.chain.LatestBlockLocatorByHeader
	}
	locator, err := latestBlockLocatorByHeader()
	if err != nil {
		log.Errorf("Failed to get block locator for the "+
			"latest block header: %v", err)
		return fetchHeadersNotStarted
	}

	log.Infof("Downloading headers for blocks %d to "+
		"%d from peer %s", height+1,
		bestPeer.LastBlock(), bestPeer.Addr())

	if err := bestPeer.PushGetHeadersMsg(locator, &zeroHash); err != nil {
		if errors.Is(err, peerpkg.ErrOutboundQueueBudget) {
			sm.failQueuedRequest(bestPeer, "initial getheaders", err)
			return fetchHeadersBackpressured
		}
		sm.failQueuedRequest(bestPeer, "initial getheaders", err)
		return fetchHeadersPeerFailed
	}

	sm.ibdMode = true
	sm.syncPeer = bestPeer
	return fetchHeadersQueued
}

func (sm *SyncManager) failQueuedRequest(peer *peerpkg.Peer,
	request string, err error) bool {

	if peer == nil {
		log.Warnf("Unable to queue %s request: %v", request, err)
		return false
	}
	if errors.Is(err, peerpkg.ErrOutboundQueueBudget) {
		log.Debugf("Deferring %s request to %s because the aggregate "+
			"outbound queue budget is exhausted", request, peer)
		return false
	}
	log.Warnf("Unable to queue %s request to %s: %v", request, peer, err)
	if state := sm.peerStates[peer]; state != nil {
		state.syncCandidate = false
	}
	peer.Disconnect()
	return true
}

func (sm *SyncManager) failActiveQueuedRequest(peer *peerpkg.Peer,
	request string, err error, retry func() error) {

	if peer == nil {
		log.Warnf("Unable to queue active %s request: %v", request, err)
		return
	}
	if !sm.failQueuedRequest(peer, request, err) {
		if errors.Is(err, peerpkg.ErrOutboundQueueBudget) &&
			peer == sm.syncPeer && retry != nil &&
			sm.deferredSyncRequest == nil {

			sm.deferredSyncRequest = &deferredSyncRequest{
				peer: peer, request: request, retry: retry,
			}
		}
		return
	}
	if peer != sm.syncPeer {
		return
	}
	retries := make(map[*peerpkg.Peer][]*wire.InvVect)
	if state := sm.peerStates[peer]; state != nil {
		sm.clearRequestedState(peer, state, retries)
	}
	sm.syncPeer = nil
	sm.deferredSyncRequest = nil
	sm.exitIBDIfAligned()
	sm.startSync()
	sm.retryRequests(retries)
}

func (sm *SyncManager) retryActiveSyncRequest() {
	deferred := sm.deferredSyncRequest
	if deferred == nil || deferred.peer != sm.syncPeer {
		sm.deferredSyncRequest = nil
		return
	}
	if err := deferred.retry(); err != nil {
		if errors.Is(err, peerpkg.ErrOutboundQueueBudget) {
			sm.failQueuedRequest(deferred.peer, deferred.request, err)
			return
		}
		sm.deferredSyncRequest = nil
		sm.failActiveQueuedRequest(deferred.peer, deferred.request, err, nil)
		return
	}

	sm.deferredSyncRequest = nil
	sm.lastProgressTime = time.Now()
}

// startSync will choose the best peer among the available candidate peers to
// download/sync the blockchain from.  When syncing is already running, it
// simply returns.  It also examines the candidates for any which are no longer
// candidates and removes them as needed.
func (sm *SyncManager) startSync() {
	// Return now if we're already syncing.
	if sm.syncPeer != nil {
		return
	}

	// Check to see if we're in the initial block download mode.
	if !sm.isInIBDMode() {
		return
	}

	// If we're in the initial block download mode, check if we have
	// peers that we can download headers from.
	_, bestHeaderHeight := sm.chain.BestHeader()
	higherHeaderPeers := sm.fetchHigherPeers(bestHeaderHeight)
	if len(higherHeaderPeers) != 0 {
		switch sm.fetchHeaders() {
		case fetchHeadersQueued:
			// Reset the last progress time now that we have a
			// non-nil syncPeer to avoid the stall handler firing
			// before any headers have been received.
			sm.lastProgressTime = time.Now()
		case fetchHeadersPeerFailed:
			// The failed candidate was disabled and disconnected above. Try
			// the next candidate immediately instead of waiting for the done
			// notification to restart synchronization.
			sm.startSync()
		case fetchHeadersBackpressured:
			// The stall ticker retries once shared aggregate capacity has
			// had time to drain.  Keep every candidate eligible in the
			// meantime.
		}
		return
	}

	// We don't have any more headers to download at this
	// point so start asking for blocks.
	best := sm.chain.BestSnapshot()
	higherPeers := sm.fetchHigherPeers(best.Height)

	// Pick the peer with the highest advertised block height.
	//
	// TODO(conner): Use a better algorithm to rank peers based on
	// observed metrics and/or sync in parallel.
	var bestPeer *peerpkg.Peer
	if len(higherPeers) > 0 {
		bestPeer = highestBlockPeer(higherPeers)
	}

	if bestPeer == nil {
		log.Warnf("No sync peer candidates available")
		return
	}

	log.Infof("Syncing to block height %d from peer %v",
		bestPeer.LastBlock(), bestPeer.Addr())
	if err := sm.fetchHeaderBlocks(bestPeer); err != nil {
		if sm.failQueuedRequest(bestPeer, "initial block", err) {
			sm.startSync()
		}
		return
	}

	sm.syncPeer = bestPeer
	sm.ibdMode = true
	// Reset the last progress time only after the initial request was
	// accepted, so a failed enqueue cannot create a phantom active sync.
	sm.lastProgressTime = time.Now()
}

// isSyncCandidate returns whether or not the peer is a candidate to consider
// syncing from.
func (sm *SyncManager) isSyncCandidate(peer *peerpkg.Peer) bool {
	// Typically a peer is not a candidate for sync if it's not a full node,
	// however regression test is special in that the regression tool is
	// not a full node and still needs to be considered a sync candidate.
	switch sm.chainParams.Name {
	case chaincfg.RegressionNetParams.Name:
		// In regtest mode, any peer is a valid sync candidate
		// regardless of its address or service flags. This allows
		// syncing from peers on non-localhost networks such as Docker
		// bridge networks.
		return true
	}

	var (
		nodeServices = peer.Services()
		fullNode     = nodeServices.HasFlag(wire.SFNodeNetwork)
		prunedNode   = nodeServices.HasFlag(wire.SFNodeNetworkLimited)
	)

	switch {
	case fullNode:
		// Node is a sync candidate if it has all the blocks.

	case prunedNode:
		// Even if the peer is pruned, if they have the node network
		// limited flag, they are able to serve 2 days worth of blocks
		// from the current tip. Therefore, check if our chaintip is
		// within that range.
		bestHeight := sm.chain.BestSnapshot().Height
		peerLastBlock := peer.LastBlock()

		// bestHeight+1 as we need the peer to serve us the next block,
		// not the one we already have.
		if bestHeight+1 <=
			peerLastBlock-wire.NodeNetworkLimitedBlockThreshold {

			return false
		}

	default:
		// If the peer isn't an archival node, and it's not signaling
		// NODE_NETWORK_LIMITED, we can't sync off of this node.
		return false
	}

	// Candidate if all checks passed.
	return true
}

// handleNewPeerMsg deals with new peers that have signalled they may
// be considered as a sync peer (they have already successfully negotiated).  It
// also starts syncing if needed.  It is invoked from the syncHandler goroutine.
func (sm *SyncManager) handleNewPeerMsg(peer *peerpkg.Peer) {
	// Ignore if in the process of shutting down.
	if sm.shutdown.Load() != 0 {
		return
	}

	log.Infof("New valid peer %s (%s)", peer, peer.UserAgent())

	// Initialize the peer state.
	isSyncCandidate := sm.isSyncCandidate(peer)
	sm.peerStates[peer] = &peerSyncState{
		syncCandidate:   isSyncCandidate,
		requestedTxns:   make(map[chainhash.Hash]struct{}),
		requestedBlocks: make(map[chainhash.Hash]struct{}),
		requestedProofs: make(map[chainhash.Hash]struct{}),
	}

	// Start syncing by choosing the best candidate if needed.
	if isSyncCandidate && sm.syncPeer == nil {
		sm.startSync()
	}
}

// handleStallSample will switch to a new sync peer if the current one has
// stalled. This is detected when by comparing the last progress timestamp with
// the current time, and disconnecting the peer if we stalled before reaching
// their highest advertised block.
func (sm *SyncManager) handleStallSample() {
	if sm.shutdown.Load() != 0 {
		return
	}
	sm.expireRequests(time.Now())
	for peer, state := range sm.peerStates {
		if state.requestRetryPending && peer.Connected() {
			sm.requestQueuedInventory(peer, state)
		}
	}

	// A previous initial request might have been deferred by aggregate
	// outbound backpressure.  Retry on the bounded stall cadence so sync does
	// not depend on another peer event to make progress.
	if sm.syncPeer == nil {
		sm.startSync()
		return
	}
	if sm.deferredSyncRequest != nil {
		sm.retryActiveSyncRequest()
		return
	}

	// If the stall timeout has not elapsed, exit early.
	if time.Since(sm.lastProgressTime) <= maxStallDuration {
		return
	}

	// Check to see that the peer's sync state exists.
	state, exists := sm.peerStates[sm.syncPeer]
	if !exists {
		return
	}

	retries := make(map[*peerpkg.Peer][]*wire.InvVect)
	sm.clearRequestedState(sm.syncPeer, state, retries)

	disconnectSyncPeer := sm.shouldDCStalledSyncPeer()
	sm.updateSyncPeer(disconnectSyncPeer)
	sm.retryRequests(retries)
}

// expireRequests releases block and transaction requests that their owner has
// held longer than maxRequestDuration, so a connected peer that never answers
// cannot pin a hash.  A peer that announced the same hash while it was in
// flight is asked for it instead.
func (sm *SyncManager) expireRequests(now time.Time) {
	retries := make(map[*peerpkg.Peer][]*wire.InvVect)
	collect := func(info map[chainhash.Hash]inFlightRequest,
		requested map[chainhash.Hash]struct{}, isBlock bool) {

		for hash, request := range info {
			if _, ok := requested[hash]; !ok {
				delete(info, hash)
				continue
			}
			if now.Sub(request.requestedAt) <= maxRequestDuration {
				continue
			}

			// A sync peer that is still delivering blocks may take longer
			// than the timeout to serve a large batch.
			owner := request.peer
			if isBlock && owner == sm.syncPeer &&
				now.Sub(sm.lastProgressTime) <= maxRequestDuration {

				continue
			}

			delete(info, hash)
			delete(requested, hash)
			if state := sm.peerStates[owner]; state != nil {
				if isBlock {
					delete(state.requestedBlocks, hash)
				} else {
					delete(state.requestedTxns, hash)
				}
			}
			if isBlock && owner == sm.syncPeer {
				owner.Disconnect()
			}
			addRequestRetry(retries, hash, request)
		}
	}
	collect(sm.blockRequests, sm.requestedBlocks, true)
	collect(sm.txRequests, sm.requestedTxns, false)
	sm.retryRequests(retries)
}

// addRequestRetry records the backup announcer of a released request as the
// peer to ask for the hash instead.
func addRequestRetry(retries map[*peerpkg.Peer][]*wire.InvVect,
	hash chainhash.Hash, request inFlightRequest) {

	if request.backup == nil {
		return
	}
	retries[request.backup] = append(retries[request.backup],
		wire.NewInvVect(request.backupType, &hash))
}

// retryRequests asks each backup announcer for the inventory released from its
// owner.
func (sm *SyncManager) retryRequests(retries map[*peerpkg.Peer][]*wire.InvVect) {
	// Inventory learned during IBD is not requested from announcers until
	// the verified header chain and validated chain agree, as in
	// handleInvMsg.
	if sm.ibdMode && !sm.current() {
		return
	}
	for peer, invVects := range retries {
		// A peer with a deferred batch still queues the released
		// requests; the loop below sends nothing while it is pending.
		state := sm.peerStates[peer]
		if state == nil {
			continue
		}
		for _, iv := range invVects {
			if len(state.requestQueue) >= wire.MaxInvPerMsg {
				break
			}
			if haveInv, err := sm.haveInventory(iv); err != nil || haveInv {
				continue
			}
			if _, rejected := sm.rejectedTxns[iv.Hash]; rejected &&
				iv.Type == wire.InvTypeTx {

				continue
			}
			state.requestQueue = append(state.requestQueue, iv)
		}
		for len(state.requestQueue) > 0 && !state.requestRetryPending {
			sm.requestQueuedInventory(peer, state)
		}
	}
}

// trackRequest records the owner and age of a newly requested block or
// transaction.
func trackRequest(info *map[chainhash.Hash]inFlightRequest,
	hash chainhash.Hash, peer *peerpkg.Peer) {

	if *info == nil {
		*info = make(map[chainhash.Hash]inFlightRequest)
	}
	(*info)[hash] = inFlightRequest{peer: peer, requestedAt: time.Now()}
}

// backupAvailable reports whether a backup announcer is still registered and
// has not started disconnecting.  Its done event can arrive after its Done
// channel closes, and until then the peer stays in peerStates.
func (sm *SyncManager) backupAvailable(backup *peerpkg.Peer) bool {
	if backup == nil || sm.peerStates[backup] == nil {
		return false
	}
	select {
	case <-backup.Done():
		return false
	default:
		return true
	}
}

// noteBackupAnnouncer remembers peer as a retry source for a request that
// another peer owns.  A backup that has disconnected or is disconnecting is
// replaced.
func (sm *SyncManager) noteBackupAnnouncer(
	info map[chainhash.Hash]inFlightRequest, iv *wire.InvVect,
	peer *peerpkg.Peer) {

	request, ok := info[iv.Hash]
	if !ok || request.peer == peer {
		return
	}
	if sm.backupAvailable(request.backup) {
		return
	}
	request.backup = peer
	request.backupType = iv.Type
	info[iv.Hash] = request
}

// shouldDCStalledSyncPeer determines whether or not we should disconnect a
// stalled sync peer. If the peer has stalled and its reported height is greater
// than our own best height, we will disconnect it. Otherwise, we will keep the
// peer connected in case we are already at tip.
func (sm *SyncManager) shouldDCStalledSyncPeer() bool {
	lastBlock := sm.syncPeer.LastBlock()
	startHeight := sm.syncPeer.StartingHeight()

	var peerHeight int32
	peerHeight = max(lastBlock, startHeight)

	// If we've stalled out yet the sync peer reports having more blocks for
	// us we will disconnect them. This allows us at tip to not disconnect
	// peers when we are equal or they temporarily lag behind us.
	best := sm.chain.BestSnapshot()
	return peerHeight > best.Height
}

// handleDonePeerMsg deals with peers that have signalled they are done.  It
// removes the peer as a candidate for syncing and in the case where it was
// the current sync peer, attempts to select a new best peer to sync from.  It
// is invoked from the syncHandler goroutine.
func (sm *SyncManager) handleDonePeerMsg(peer *peerpkg.Peer) {
	state, exists := sm.peerStates[peer]
	if !exists {
		log.Warnf("Received done peer message for unknown peer %s", peer)
		return
	}

	// Remove the peer from the list of candidate peers.
	delete(sm.peerStates, peer)

	log.Infof("Lost peer %s", peer)

	retries := make(map[*peerpkg.Peer][]*wire.InvVect)
	sm.clearRequestedState(peer, state, retries)

	if peer == sm.syncPeer {
		// Update the sync peer. The server has already disconnected the
		// peer before signaling to the sync manager.
		sm.updateSyncPeer(false)
	}
	sm.retryRequests(retries)
}

// releaseRequest drops a global request and records its backup announcer in
// retries.  A request without an owner entry has no backup to ask.
func (sm *SyncManager) releaseRequest(hash chainhash.Hash,
	global map[chainhash.Hash]struct{},
	info map[chainhash.Hash]inFlightRequest,
	retries map[*peerpkg.Peer][]*wire.InvVect) {

	request, tracked := info[hash]
	delete(global, hash)
	delete(info, hash)
	if tracked {
		addRequestRetry(retries, hash, request)
	}
}

// clearRequestedState empties a peer's requested maps and releases the matching
// global requests so another peer can be asked for them.  Emptying the peer's
// own maps matters as much as the global ones: a late notfound from this peer
// must find nothing to release once a replacement peer holds the request.  The
// backup announcer of each released request is recorded in retries.
func (sm *SyncManager) clearRequestedState(peer *peerpkg.Peer,
	state *peerSyncState, retries map[*peerpkg.Peer][]*wire.InvVect) {

	for txHash := range state.requestedTxns {
		delete(state.requestedTxns, txHash)
		sm.releaseRequest(txHash, sm.requestedTxns, sm.txRequests,
			retries)
	}
	var released map[chainhash.Hash]struct{}
	if len(state.requestedBlocks) > 0 {
		released = make(map[chainhash.Hash]struct{},
			len(state.requestedBlocks))
	}
	for blockHash := range state.requestedBlocks {
		delete(state.requestedBlocks, blockHash)
		released[blockHash] = struct{}{}
		sm.releaseRequest(blockHash, sm.requestedBlocks,
			sm.blockRequests, retries)
	}
	state.releasedBlocks = released

	// Remove requested claim and airdrop proofs from the global map so that
	// they will be fetched from elsewhere next time we get an inv.
	for proofHash := range state.requestedProofs {
		delete(state.requestedProofs, proofHash)
		delete(sm.requestedProofs, proofHash)
	}
}

// resetRequestedBlocksForPeer clears all block requests tracked under the
// peer's sync state and the matching global request entries.
func (sm *SyncManager) resetRequestedBlocksForPeer(state *peerSyncState) {
	for blockHash := range state.requestedBlocks {
		delete(sm.requestedBlocks, blockHash)
		delete(state.requestedBlocks, blockHash)
	}
}

// updateSyncPeer choose a new sync peer to replace the current one. If
// dcSyncPeer is true, this method will also disconnect the current sync peer.
// If we are in header first mode, any header state related to prefetching is
// also reset in preparation for the next sync peer.
func (sm *SyncManager) updateSyncPeer(dcSyncPeer bool) {
	log.Debugf("Updating sync peer, no progress for: %v",
		time.Since(sm.lastProgressTime))

	// First, disconnect the current sync peer if requested.
	if dcSyncPeer {
		if state := sm.peerStates[sm.syncPeer]; state != nil {
			state.syncCandidate = false
		}
		sm.syncPeer.Disconnect()
	}

	sm.syncPeer = nil
	sm.deferredSyncRequest = nil
	sm.exitIBDIfAligned()
	sm.startSync()
}

// exitIBDIfAligned clears IBD after the sync peer is dropped.  A direct block
// can put the best chain ahead of its header view.  Clear IBD only when the
// header tip lies on the validated chain; otherwise a known header still needs
// its block and IBD continues until startSync selects another peer.
func (sm *SyncManager) exitIBDIfAligned() {
	if sm.current() {
		sm.ibdMode = false
	}
}

// handleTxMsg handles transaction messages from all peers.
func (sm *SyncManager) handleTxMsg(tmsg *txMsg) {
	peer := tmsg.peer
	state, exists := sm.peerStates[peer]
	if !exists {
		log.Warnf("Received tx message from unknown peer %s", peer)
		return
	}

	// NOTE:  BitcoinJ, and possibly other wallets, don't follow the spec of
	// sending an inventory message and allowing the remote peer to decide
	// whether or not they want to request the transaction via a getdata
	// message.  Unfortunately, the reference implementation permits
	// unrequested data, so it has allowed wallets that don't follow the
	// spec to proliferate.  While this is not ideal, there is no check here
	// to disconnect peers for sending unsolicited transactions to provide
	// interoperability.
	txHash := tmsg.tx.Hash()

	// Ignore transactions that we have already rejected.  Do not
	// send a reject message here because if the transaction was already
	// rejected, the transaction was unsolicited.
	if _, exists = sm.rejectedTxns[*txHash]; exists {
		log.Debugf("Ignoring unsolicited previously rejected "+
			"transaction %v from %s", txHash, peer)
		return
	}

	// Process the transaction to include validation, insertion in the
	// memory pool, orphan handling, etc.
	if sm.txMemPool == nil {
		log.Debugf("Ignoring transaction %v from %s: no mempool "+
			"configured", txHash, peer)
		delete(state.requestedTxns, *txHash)
		delete(sm.requestedTxns, *txHash)
		return
	}

	acceptedTxs, err := sm.txMemPool.ProcessTransaction(tmsg.tx,
		true, true, mempool.Tag(peer.ID()))

	// Remove transaction from request maps. Either the mempool/chain
	// already knows about it and as such we shouldn't have any more
	// instances of trying to fetch it, or we failed to insert and thus
	// we'll retry next time we get an inv.
	delete(state.requestedTxns, *txHash)
	delete(sm.requestedTxns, *txHash)

	if err != nil {
		// Do not request this transaction again until a new block
		// has been processed.
		limitAdd(sm.rejectedTxns, *txHash, maxRejectedTxns)

		// When the error is a rule error, it means the transaction was
		// simply rejected as opposed to something actually going wrong,
		// so log it as such.  Otherwise, something really did go wrong,
		// so log it as an actual error.
		if _, ok := err.(mempool.RuleError); ok {
			log.Debugf("Rejected transaction %v from %s: %v",
				txHash, peer, err)
		} else {
			log.Errorf("Failed to process transaction %v: %v",
				txHash, err)
		}

		// Convert the error into an appropriate reject message and
		// send it.
		code, reason := mempool.ErrToRejectErr(err)
		peer.PushRejectMsg(wire.HnsMsgTypeTx, code, reason, txHash, false)
		return
	}

	sm.peerNotifier.AnnounceNewTransactions(acceptedTxs)
}

// current returns true when the validated chain is recent and the best header
// chain has no unconnected or divergent blocks.
func (sm *SyncManager) current() bool {
	if !sm.chain.IsCurrent() {
		return false
	}

	// A peer's unverified version height cannot make the validated tip
	// non-current.  A known header branch can, even after its peer leaves.
	_, headerHeight := sm.chain.BestHeader()
	return sm.chain.BestChainHeaderForkHeight() == headerHeight
}

func shouldMarkRejectedBlockInvalid(ruleErr blockchain.RuleError) bool {
	switch ruleErr.ErrorCode {
	case blockchain.ErrDuplicateBlock,
		blockchain.ErrTimeTooNew,
		blockchain.ErrPreviousBlockUnknown,
		blockchain.ErrInvalidAncestorBlock,
		blockchain.ErrPrevBlockNotBest,
		blockchain.ErrKnownInvalidBlock:
		return false
	default:
		return true
	}
}

// checkHeadersList checks if the sync manager is in the initial block download
// mode and returns if the given block hash is a checkpointed block and the
// behavior flags for this block.  If the block is still under the checkpoint,
// then it's given the fast-add flag.
func (sm *SyncManager) checkHeadersList(blockHash *chainhash.Hash) (
	bool, blockchain.BehaviorFlags) {

	// Always return false and BFNone if we're not in ibd mode.
	if !sm.ibdMode {
		return false, blockchain.BFNone
	}

	isCheckpointBlock := false
	behaviorFlags := blockchain.BFNone

	// If we don't already know this is a valid header, return false and
	// BFNone.
	if !sm.chain.IsValidHeader(blockHash) {
		return false, blockchain.BFNone
	}

	height, err := sm.chain.HeaderHeightByHash(*blockHash)
	if err != nil {
		return false, blockchain.BFNone
	}

	// Since findNextHeaderCheckpoint returns the next checkpoint after the
	// passed height, we do a -1 to include the current block.
	checkpoint := sm.findNextHeaderCheckpoint(height - 1)
	if checkpoint == nil {
		return false, blockchain.BFNone
	}

	// A checkpoint can only prove the validity of blocks on its ancestor path.
	// Since IsValidHeader requires a header to be in the linear best-header
	// view, requiring both the block and checkpoint to be in that view proves
	// the block is an ancestor of the checkpoint.  Do not fast-add while the
	// future checkpoint is still unknown, since a peer could otherwise end a
	// valid-PoW header chain before the checkpoint and supply invalid block
	// bodies that bypass full validation.
	if !sm.chain.IsValidHeader(checkpoint.Hash) {
		return false, blockchain.BFNone
	}

	behaviorFlags |= blockchain.BFFastAdd
	if blockHash.IsEqual(checkpoint.Hash) {
		isCheckpointBlock = true
	}

	return isCheckpointBlock, behaviorFlags
}

// handleBlockMsg handles block messages from all peers.
func (sm *SyncManager) handleBlockMsg(bmsg *blockMsg) {
	peer := bmsg.peer
	state, exists := sm.peerStates[peer]
	if !exists {
		log.Warnf("Received block message from unknown peer %s", peer)
		return
	}

	// If we didn't ask for this block then the peer is misbehaving.
	blockHash := bmsg.block.Hash()
	if _, exists = state.requestedBlocks[*blockHash]; !exists {
		// A late reply to a request released from this peer is ignored
		// only while another peer holds the request or the chain already
		// has the block.  Otherwise this reply is the only copy, so it is
		// processed like a requested block.
		if _, released := state.releasedBlocks[*blockHash]; released {
			delete(state.releasedBlocks, *blockHash)
			_, held := sm.requestedBlocks[*blockHash]
			if !held {
				haveBlock, err := sm.chain.HaveBlock(blockHash)
				held = err != nil || haveBlock
			}
			if held {
				log.Debugf("Ignoring released block %v from %s",
					blockHash, peer)
				return
			}
			exists = true
		}

		// The regression test intentionally sends some blocks twice
		// to test duplicate block insertion fails.  Don't disconnect
		// the peer or ignore the block when we're in regression test
		// mode in this case so the chain code is actually fed the
		// duplicate blocks.
		if !exists && sm.chainParams.Name != chaincfg.RegressionNetParams.Name {
			log.Warnf("Got unrequested block %v from %s -- "+
				"disconnecting", blockHash, peer.Addr())
			peer.Disconnect()
			return
		}
	}

	// Check if the block is eligible for less validation since the headers
	// have already been verified to link together and are valid up to the
	// next checkpoint.
	isCheckpointBlock, behaviorFlags := sm.checkHeadersList(blockHash)

	// Remove block from request maps. Either chain will know about it and
	// so we shouldn't have any more instances of trying to fetch it, or we
	// will fail the insert and thus we'll retry next time we get an inv.
	delete(state.requestedBlocks, *blockHash)
	delete(sm.requestedBlocks, *blockHash)

	// Process the block to include validation, best chain selection, orphan
	// handling, etc.
	_, isOrphan, err := sm.chain.ProcessBlock(bmsg.block, behaviorFlags)
	if err != nil {
		// When the error is a rule error, it means the block was simply
		// rejected as opposed to something actually going wrong, so log
		// it as such.  Otherwise, something really did go wrong, so log
		// it as an actual error.
		if ruleErr, ok := err.(blockchain.RuleError); ok {
			log.Infof("Rejected block %v from %s: %v", blockHash,
				peer, err)
			if shouldMarkRejectedBlockInvalid(ruleErr) {
				haveBlock, haveErr := sm.chain.HaveBlock(blockHash)
				if haveErr != nil {
					log.Debugf("Unable to determine whether rejected block %v "+
						"has stored data: %v", blockHash, haveErr)
				} else if haveBlock {
					limitAdd(sm.rejectedBlocks, *blockHash, maxRejectedBlocks)
					if invalidateErr := sm.chain.InvalidateBlock(blockHash); invalidateErr != nil {
						log.Debugf("Unable to mark rejected block %v invalid: %v",
							blockHash, invalidateErr)
					}
				} else {
					log.Debugf("Rejected block %v did not store block data; "+
						"leaving header valid for retry from other peers", blockHash)
				}
				state.syncCandidate = false
				sm.resetRequestedBlocksForPeer(state)
				if peer == sm.syncPeer {
					sm.updateSyncPeer(true)
				} else {
					peer.Disconnect()
				}
			}
		} else {
			log.Errorf("Failed to process block %v: %v",
				blockHash, err)
		}
		if dbErr, ok := err.(database.Error); ok && dbErr.ErrorCode ==
			database.ErrCorruption {
			panic(dbErr)
		}

		// Convert the error into an appropriate reject message and
		// send it.
		code, reason := mempool.ErrToRejectErr(err)
		peer.PushRejectMsg(wire.HnsMsgTypeBlock, code, reason, blockHash, false)
		return
	}

	// Meta-data about the new block this peer is reporting. We use this
	// below to update this peer's latest block height and the heights of
	// other peers based on their last announced block hash. This allows us
	// to dynamically update the block heights of peers, avoiding stale
	// heights when looking for a new sync peer. Upon acceptance of a block
	// we also use this information to update the block heights over other
	// peers whose invs may have been ignored while syncing.
	var heightUpdate int32
	var blkHashUpdate *chainhash.Hash

	// Request the parents for the orphan block from the peer that sent it.
	if isOrphan {
		orphanRoot := sm.chain.GetOrphanRoot(blockHash)
		locator, err := sm.chain.LatestBlockLocator()
		if err != nil {
			log.Warnf("Failed to get block locator for the "+
				"latest block: %v", err)
		} else {
			if err := peer.PushGetBlocksMsg(locator, orphanRoot); err != nil {
				retry := func() error {
					return peer.PushGetBlocksMsg(locator, orphanRoot)
				}
				sm.failActiveQueuedRequest(
					peer, "orphan-parent getblocks", err, retry,
				)
			}
		}
	} else {
		if peer == sm.syncPeer {
			sm.lastProgressTime = time.Now()
		}

		// When the block is not an orphan, log information about it and
		// update the chain state.
		sm.progressLogger.LogBlockHeight(bmsg.block, sm.chain)

		// Update this peer's latest block height, for future
		// potential sync node candidacy.
		best := sm.chain.BestSnapshot()
		heightUpdate = best.Height
		blkHashUpdate = &best.Hash

		// Clear the rejected transactions.
		sm.rejectedTxns = make(map[chainhash.Hash]struct{})
	}

	// Update the block height for this peer. But only send a message to
	// the server for updating peer heights if our chain is "current". An
	// orphan's coinbase height has not been checked against its parent, so
	// it is never used. This avoids sending a spammy amount of messages
	// while syncing.
	if blkHashUpdate != nil && heightUpdate != 0 {
		peer.UpdateLastBlockHeight(heightUpdate)
		if sm.current() {
			go sm.peerNotifier.UpdatePeerHeights(blkHashUpdate, heightUpdate,
				peer)
		}
	}

	// If we are not in the initial block download mode, it's a good time to
	// periodically flush the blockchain cache because we don't expect new
	// blocks immediately.  After that, there is nothing more to do.
	if !sm.ibdMode {
		if err := sm.chain.FlushUtxoCache(blockchain.FlushPeriodic); err != nil {
			log.Errorf("Error while flushing the blockchain cache: %v", err)
		}
		return
	}

	// If we're on a checkpointed block, check if we still have checkpoints
	// to let the user know if we're switching to normal mode.
	if isCheckpointBlock {
		log.Infof("Continuing IBD, on checkpoint block %v(%v)",
			bmsg.block.Hash(), bmsg.block.Height())
		nextCheckpoint := sm.findNextHeaderCheckpoint(bmsg.block.Height())
		if nextCheckpoint == nil {
			log.Infof("Reached the final checkpoint -- " +
				"switching to normal mode")
		}
	}

	// Fetch more blocks if we're still not caught up to the best header and
	// the number of in-flight blocks has dropped below the minimum threshold.
	_, lastHeight := sm.chain.BestHeader()
	if bmsg.block.Height() < lastHeight &&
		len(state.requestedBlocks) < minInFlightBlocks {
		syncPeer := sm.syncPeer
		if err := sm.fetchHeaderBlocks(syncPeer); err != nil {
			retry := func() error { return sm.fetchHeaderBlocks(syncPeer) }
			sm.failActiveQueuedRequest(syncPeer, "block refill", err, retry)
		}
		return
	}

	if bmsg.block.Height() >= lastHeight {
		log.Infof("Finished the initial block download and "+
			"caught up to block %v(%v) -- now listening to blocks.",
			bmsg.block.Hash(), bmsg.block.Height())
		sm.ibdMode = false
	}
}

// fetchHeaderBlocks creates and sends a request to the given peer for the next
// list of blocks to be downloaded based on the current list of headers.
func (sm *SyncManager) fetchHeaderBlocks(peer *peerpkg.Peer) error {
	if peer == nil {
		log.Warnf("fetchHeaderBlocks called with a nil peer")
		return errors.New("cannot fetch header blocks from a nil peer")
	}

	gdmsg := sm.buildBlockRequest(peer)
	if len(gdmsg.Inventory) > 0 {
		if err := peer.TryQueueMessage(gdmsg, nil); err != nil {
			sm.rollbackRequestedInventory(peer, gdmsg.InvVects())
			return err
		}

		// Headers can restart a checkpointed download after IBD ended at
		// an earlier checkpoint.  Resume the block refill loop so the
		// next range is requested once this one connects.
		if !sm.ibdMode && (sm.syncPeer == nil || sm.syncPeer == peer) &&
			sm.findNextHeaderCheckpoint(
				sm.chain.BestSnapshot().Height) != nil {

			sm.syncPeer = peer
			sm.ibdMode = true
			sm.lastProgressTime = time.Now()
		}
	}
	return nil
}

func (sm *SyncManager) rollbackRequestedInventory(peer *peerpkg.Peer,
	inventory []*wire.InvVect) {

	state := sm.peerStates[peer]
	if state == nil {
		return
	}
	for _, iv := range inventory {
		if iv == nil {
			continue
		}
		switch iv.Type {
		case wire.InvTypeBlock, wire.InvTypeWitnessBlock:
			delete(state.requestedBlocks, iv.Hash)
			delete(sm.requestedBlocks, iv.Hash)
		case wire.InvTypeTx, wire.InvTypeWitnessTx:
			delete(state.requestedTxns, iv.Hash)
			delete(sm.requestedTxns, iv.Hash)
		case wire.InvTypeClaim, wire.InvTypeAirDrop:
			delete(state.requestedProofs, iv.Hash)
			delete(sm.requestedProofs, iv.Hash)
		}
	}
}

// buildBlockRequest builds a getdata message for blocks that need to be
// downloaded based on the current list of headers.
//
// Start fetching from the fork point between the best chain and
// the best header chain rather than from the best chain height.
// When the best header chain has diverged (e.g. due to a reorg),
// blocks between the fork point and the current height on the new
// chain are different and must also be downloaded.
func (sm *SyncManager) buildBlockRequest(peer *peerpkg.Peer) *wire.HnsMsgGetData {
	// Return early if the peer is nil.
	if peer == nil {
		return wire.NewHnsMsgGetDataSizeHint(0)
	}

	_, bestHeaderHeight := sm.chain.BestHeader()

	// Download through a checkpoint only after the best header chain proves
	// it, and do not queue blocks beyond that checkpoint in the same batch.
	checkpoint := sm.findNextHeaderCheckpoint(sm.chain.BestSnapshot().Height)
	if checkpoint != nil {
		hash, err := sm.chain.HeaderHashByHeight(checkpoint.Height)
		if err != nil || !hash.IsEqual(checkpoint.Hash) {
			return wire.NewHnsMsgGetDataSizeHint(0)
		}
		bestHeaderHeight = min(bestHeaderHeight, checkpoint.Height)
	}

	forkHeight := sm.chain.BestChainHeaderForkHeight()
	if bestHeaderHeight < forkHeight {
		// Should never happen but we're guarding against the uint cast
		// that happens below.
		return wire.NewHnsMsgGetDataSizeHint(0)
	}
	length := bestHeaderHeight - forkHeight
	gdmsg := wire.NewHnsMsgGetDataSizeHint(uint(length))
	peerState := sm.peerStates[peer]
	if peerState == nil {
		log.Warnf("fetching header blocks for unknown peer %v", peer)
		return gdmsg
	}
	remainingSlots := maxInFlightBlocks - len(peerState.requestedBlocks)
	if remainingSlots <= 0 {
		return gdmsg
	}

	numRequested := 0
	for h := forkHeight + 1; h <= bestHeaderHeight; h++ {
		hash, err := sm.chain.HeaderHashByHeight(h)
		if err != nil {
			log.Warnf("error while fetching the block hash for height %v -- %v",
				h, err)
			return gdmsg
		}
		if !sm.chain.IsValidHeader(hash) {
			continue
		}

		iv := wire.NewInvVect(wire.InvTypeBlock, hash)
		haveInv, err := sm.haveInventory(iv)
		if err != nil {
			log.Warnf("Unexpected failure when checking for "+
				"existing inventory during header block "+
				"fetch: %v", err)
		}
		if !haveInv {
			// Skip blocks that are already in-flight to avoid
			// sending duplicate getdata requests. Duplicates
			// cause the peer to send the block twice; the second
			// copy arrives after the first has been processed and
			// removed from requestedBlocks, triggering an
			// "unrequested block" disconnect.
			if _, exists := sm.requestedBlocks[*hash]; exists {
				continue
			}

			sm.requestedBlocks[*hash] = struct{}{}
			peerState.requestedBlocks[*hash] = struct{}{}
			trackRequest(&sm.blockRequests, *hash, peer)

			gdmsg.AddInvVect(iv)
			numRequested++
		}

		if numRequested >= remainingSlots || numRequested >= wire.MaxInvPerMsg {
			break
		}
	}
	return gdmsg
}

// handleHeadersMsg handles block header messages from all peers.  Headers are
// requested when performing the ibd and are propagated by peers once the ibd
// is complete.
func (sm *SyncManager) handleHeadersMsg(hmsg *headersMsg) {
	peer := hmsg.peer
	_, exists := sm.peerStates[peer]
	if !exists {
		log.Warnf("Received headers message from unknown peer %s", peer)
		return
	}

	// Nothing to do for an empty headers message.
	msg := hmsg.headers
	numHeaders := len(msg.Headers)
	if numHeaders == 0 {
		return
	}

	prevBestHash, prevBestHeight := sm.chain.BestHeader()
	for _, blockHeader := range msg.Headers {
		_, err := sm.chain.ProcessBlockHeader(
			blockHeader, blockchain.BFNone, false,
		)
		if err != nil {
			log.Warnf("Received block header from peer %v "+
				"failed header verification: %v -- disconnecting",
				peer.Addr(), err)
			peer.Disconnect()
			return
		}
	}

	lastHeader := msg.Headers[numHeaders-1]
	lastHeaderHash := lastHeader.BlockHash()
	if headerHeight, err := sm.chain.HeaderHeightByHash(lastHeaderHash); err == nil {
		peer.UpdateLastAnnouncedBlock(&lastHeaderHash)
		if !sm.ibdMode || headerHeight > peer.LastBlock() {
			peer.UpdateLastBlockHeight(headerHeight)
		}
	}

	bestHash, bestHeight := sm.chain.BestHeader()
	targetHeaderHeight := max(bestHeight, peer.LastBlock())
	sm.progressLogger.LogHeaderProgress(
		numHeaders, bestHeight, targetHeaderHeight,
	)
	if sm.ibdMode {
		if sm.syncPeer == nil {
			// Return if we've disconnected from the syncPeer.
			return
		}

		// Only an advancing best header is progress.  A peer replaying
		// headers we already have must not keep the stall timer fresh.
		bestAdvanced := bestHeight != prevBestHeight ||
			!bestHash.IsEqual(&prevBestHash)
		if peer == sm.syncPeer && bestAdvanced {
			sm.lastProgressTime = time.Now()
		}

		// A full batch that did not advance the best header continues
		// even when the peer's advertised height is not above it, so a
		// lower-work fork beyond this batch can still be found.
		// Only the sync peer's batches continue: a replay from another
		// peer must not make the sync peer walk known headers again.
		fullLowerWorkBatch := peer == sm.syncPeer && !bestAdvanced &&
			numHeaders == wire.MaxBlockHeadersPerMsg
		if bestHeight < sm.syncPeer.LastBlock() || fullLowerWorkBatch {
			var locator blockchain.BlockLocator
			switch {
			case bestAdvanced:
				var err error
				locator, err = sm.chain.LatestBlockLocatorByHeader()
				if err != nil {
					log.Errorf("Failed to get block locator for the "+
						"latest block header: %v", err)
					return
				}

			case fullLowerWorkBatch:
				// Continue a lower-work fork from its last header without
				// counting the known headers as progress.
				lastHash := msg.Headers[numHeaders-1].BlockHash()
				locator = sm.chain.BlockLocatorFromHash(&lastHash)

			default:
				return
			}

			syncPeer := sm.syncPeer
			if err := syncPeer.PushGetHeadersMsg(
				locator, &zeroHash,
			); err != nil {
				retry := func() error {
					return syncPeer.PushGetHeadersMsg(locator, &zeroHash)
				}
				sm.failActiveQueuedRequest(
					syncPeer, "continuation getheaders", err, retry,
				)
			}
			return
		}
	}

	// Continue a full header batch even when the peer's advertised height is
	// stale.  Continue from the received branch so a lower-work fork can
	// advance.  Block requests still wait for the next checkpoint.
	if numHeaders == wire.MaxBlockHeadersPerMsg {
		checkpoint := sm.findNextHeaderCheckpoint(
			sm.chain.BestSnapshot().Height)
		if checkpoint != nil && sm.findNextHeaderCheckpoint(bestHeight) != nil {
			lastHash := msg.Headers[numHeaders-1].BlockHash()
			locator := sm.chain.BlockLocatorFromHash(&lastHash)
			if err := peer.PushGetHeadersMsg(
				locator, &zeroHash,
			); err != nil {
				retry := func() error {
					return peer.PushGetHeadersMsg(locator, &zeroHash)
				}
				sm.failActiveQueuedRequest(
					peer, "checkpoint continuation getheaders", err, retry,
				)
				return
			}

			// A full batch can cross one checkpoint and stop before the
			// next.  Download the proven blocks while the next batch of
			// headers is in flight.
			if bestHeight < checkpoint.Height {
				return
			}
		}
	}

	bestHeaderHash, bestHeaderHeight := sm.chain.BestHeader()
	log.Infof("downloaded headers to %v(%v) from peer %v "+
		"-- now fetching blocks",
		bestHeaderHash, bestHeaderHeight, hmsg.peer.String())
	blockPeer := peer
	if sm.ibdMode {
		// Header announcements can arrive from every connected peer while
		// initial sync is active.  Keep block downloads on the selected sync
		// peer so blocks arrive in one bounded, ordered pipeline instead of
		// filling a separate pipeline for every announcing peer.
		blockPeer = sm.syncPeer
	}
	if err := sm.fetchHeaderBlocks(blockPeer); err != nil {
		retry := func() error { return sm.fetchHeaderBlocks(blockPeer) }
		sm.failActiveQueuedRequest(blockPeer, "header block", err, retry)
	}
}

// handleNotFoundMsg handles notfound messages from all peers.
func (sm *SyncManager) handleNotFoundMsg(nfmsg *notFoundMsg) {
	peer := nfmsg.peer
	state, exists := sm.peerStates[peer]
	if !exists {
		log.Warnf("Received notfound message from unknown peer %s", peer)
		return
	}
	sm.ensureRequestedProofMaps(state)

	retries := make(map[*peerpkg.Peer][]*wire.InvVect)
	missingSyncBlock := false
	for _, inv := range nfmsg.notFound.InvVects() {
		// verify the hash was actually announced by the peer
		// before deleting from the global requested maps.
		switch inv.Type {
		case wire.InvTypeWitnessBlock:
			fallthrough
		case wire.InvTypeBlock:
			if _, exists := state.requestedBlocks[inv.Hash]; exists {
				delete(state.requestedBlocks, inv.Hash)
				sm.releaseRequest(inv.Hash, sm.requestedBlocks,
					sm.blockRequests, retries)
				if sm.ibdMode && peer == sm.syncPeer {
					missingSyncBlock = true
				}
			}

		case wire.InvTypeWitnessTx:
			fallthrough
		case wire.InvTypeTx:
			if _, exists := state.requestedTxns[inv.Hash]; exists {
				delete(state.requestedTxns, inv.Hash)
				sm.releaseRequest(inv.Hash, sm.requestedTxns, sm.txRequests,
					retries)
			}

		case wire.InvTypeClaim:
			fallthrough
		case wire.InvTypeAirDrop:
			if _, exists := state.requestedProofs[inv.Hash]; exists {
				delete(state.requestedProofs, inv.Hash)
				delete(sm.requestedProofs, inv.Hash)
			}
		}
	}

	sm.retryRequests(retries)

	if missingSyncBlock {
		log.Warnf("Sync peer %s could not provide a requested "+
			"block; selecting a replacement peer", peer)
		state.syncCandidate = false
		sm.resetRequestedBlocksForPeer(state)
		sm.updateSyncPeer(false)
	}
}

// haveInventory returns whether or not the inventory represented by the passed
// inventory vector is known.  This includes checking all of the various places
// inventory can be when it is in different states such as blocks that are part
// of the main chain, on a side chain, in the orphan pool, and transactions that
// are in the memory pool (either the main pool or orphan pool).
func (sm *SyncManager) haveInventory(invVect *wire.InvVect) (bool, error) {
	switch invVect.Type {
	case wire.InvTypeWitnessBlock:
		fallthrough
	case wire.InvTypeBlock:
		// Ask chain if the block is known to it in any form (main
		// chain, side chain, or orphan).
		if _, exists := sm.rejectedBlocks[invVect.Hash]; exists {
			return true, nil
		}
		return sm.chain.HaveBlock(&invVect.Hash)

	case wire.InvTypeWitnessTx:
		fallthrough
	case wire.InvTypeTx:
		// Ask the transaction memory pool if the transaction is known
		// to it in any form (main pool or orphan).
		if sm.txMemPool != nil && sm.txMemPool.HaveTransaction(&invVect.Hash) {
			return true, nil
		}

		// Check if the transaction exists from the point of view of the
		// end of the main chain.  Note that this is only a best effort
		// since it is expensive to check existence of every output and
		// the only purpose of this check is to avoid downloading
		// already known transactions.  Only the first two outputs are
		// checked because the vast majority of transactions consist of
		// two outputs where one is some form of "pay-to-somebody-else"
		// and the other is a change output.
		prevOut := wire.OutPoint{Hash: invVect.Hash}
		for i := range uint32(2) {
			prevOut.Index = i
			entry, err := sm.chain.FetchUtxoEntry(prevOut)
			if err != nil {
				return false, err
			}
			if entry != nil && !entry.IsSpent() {
				return true, nil
			}
		}

		return false, nil

	case wire.InvTypeClaim:
		fallthrough
	case wire.InvTypeAirDrop:
		return sm.txMemPool != nil &&
			sm.txMemPool.HaveCoinbaseProof(&invVect.Hash), nil
	}

	// The requested inventory is an unsupported type, so just claim
	// it is known to avoid requesting it.
	return true, nil
}

// handleInvMsg handles inv messages from all peers.
// We examine the inventory advertised by the remote peer and act accordingly.
func (sm *SyncManager) handleInvMsg(imsg *invMsg) {
	peer := imsg.peer
	state, exists := sm.peerStates[peer]
	if !exists {
		log.Warnf("Received inv message from unknown peer %s", peer)
		return
	}
	sm.ensureRequestedProofMaps(state)
	current := sm.current()

	// Attempt to find the final block in the inventory list.  There may
	// not be one.
	lastBlock := -1
	invVects := imsg.inv.InvVects()
	for i, invVect := range slices.Backward(invVects) {
		if invVect.Type == wire.InvTypeBlock {
			lastBlock = i
			break
		}
	}

	// If this inv contains a block announcement, and this isn't coming from
	// our current sync peer or we're current, then update the last
	// announced block for this peer. We'll use this information later to
	// update the heights of peers based on blocks we've accepted that they
	// previously announced.
	if lastBlock != -1 && (peer != sm.syncPeer || current) {
		peer.UpdateLastAnnouncedBlock(&invVects[lastBlock].Hash)
	}

	// Ignore invs from peers that aren't the sync peer if we are not
	// current. Helps prevent fetching a mass of orphans. When syncPeer
	// is nil, accept invs from any peer.
	if sm.syncPeer != nil && peer != sm.syncPeer && !current {
		return
	}

	// Until the final checkpoint connects, a block announcement asks for
	// headers instead of blocks, even if the selected peer ended IBD at an
	// earlier checkpoint.
	checkpointPending := sm.findNextHeaderCheckpoint(
		sm.chain.BestSnapshot().Height) != nil
	if checkpointPending && !sm.ibdMode {
		for _, iv := range invVects {
			if iv.Type != wire.InvTypeBlock &&
				iv.Type != wire.InvTypeWitnessBlock {

				continue
			}

			locator, err := sm.chain.LatestBlockLocatorByHeader()
			if err == nil {
				if err := peer.PushGetHeadersMsg(
					locator, &zeroHash,
				); err != nil {
					retry := func() error {
						return peer.PushGetHeadersMsg(locator, &zeroHash)
					}
					sm.failActiveQueuedRequest(
						peer, "checkpoint getheaders", err, retry,
					)
					return
				}
			}
			break
		}
	}

	// If our chain is current and a peer announces a block we already
	// know of, then update their current block height.
	if lastBlock != -1 && current {
		blkHeight, err := sm.chain.BlockHeightByHash(&invVects[lastBlock].Hash)
		if err == nil {
			peer.UpdateLastBlockHeight(blkHeight)
		}
	}

	// Request the advertised inventory if we don't already have it.  Also,
	// request parent blocks of orphans if we receive one we already have.
	// Finally, attempt to detect potential stalls due to long side chains
	// we already have and request more blocks to prevent them.
	for i, iv := range invVects {
		// Ignore unsupported inventory types.
		switch iv.Type {
		case wire.InvTypeBlock:
		case wire.InvTypeTx:
		case wire.InvTypeClaim:
		case wire.InvTypeAirDrop:
		case wire.InvTypeWitnessBlock:
		case wire.InvTypeWitnessTx:
		default:
			continue
		}

		// Add the inventory to the cache of known inventory
		// for the peer.
		peer.AddKnownInventory(iv)

		// Do not fetch block inventory before the final checkpoint is
		// connected, even if the selected peer ended IBD at an earlier
		// one.  Ignore inventory in the initial block download mode until
		// the verified header chain and validated chain agree.
		if sm.ibdMode && !current || checkpointPending &&
			(iv.Type == wire.InvTypeBlock ||
				iv.Type == wire.InvTypeWitnessBlock) {

			continue
		}

		// Request the inventory if we don't already have it.
		haveInv, err := sm.haveInventory(iv)
		if err != nil {
			log.Warnf("Unexpected failure when checking for "+
				"existing inventory during inv message "+
				"processing: %v", err)
			continue
		}
		if !haveInv {
			// Keep at most one wire-sized deferred batch per peer while
			// aggregate outbound capacity is unavailable.  The deferred
			// batch is retried explicitly below and by the stall ticker.
			if state.requestRetryPending {
				continue
			}
			if iv.Type == wire.InvTypeTx {
				// Skip the transaction if it has already been
				// rejected.
				if _, exists := sm.rejectedTxns[iv.Hash]; exists {
					continue
				}
			}

			// Add it to the request queue.
			state.requestQueue = append(state.requestQueue, iv)
			continue
		}

		if iv.Type == wire.InvTypeBlock {
			// The block is an orphan block that we already have.
			// When the existing orphan was processed, it requested
			// the missing parent blocks.  When this scenario
			// happens, it means there were more blocks missing
			// than are allowed into a single inventory message.  As
			// a result, once this peer requested the final
			// advertised block, the remote peer noticed and is now
			// resending the orphan block as an available block
			// to signal there are more missing blocks that need to
			// be requested.
			if sm.chain.IsKnownOrphan(&iv.Hash) {
				// Request blocks starting at the latest known
				// up to the root of the orphan that just came
				// in.
				orphanRoot := sm.chain.GetOrphanRoot(&iv.Hash)
				locator, err := sm.chain.LatestBlockLocator()
				if err != nil {
					log.Errorf("PEER: Failed to get block "+
						"locator for the latest block: "+
						"%v", err)
					continue
				}
				if err := peer.PushGetBlocksMsg(locator, orphanRoot); err != nil {
					retry := func() error {
						return peer.PushGetBlocksMsg(locator, orphanRoot)
					}
					sm.failActiveQueuedRequest(
						peer, "known-orphan getblocks", err, retry,
					)
					return
				}
				continue
			}

			// We already have the final block advertised by this
			// inventory message, so force a request for more.  This
			// should only happen if we're on a really long side
			// chain.
			if i == lastBlock {
				// Request blocks after this one up to the
				// final one the remote peer knows about (zero
				// stop hash).
				locator := sm.chain.BlockLocatorFromHash(&iv.Hash)
				if err := peer.PushGetBlocksMsg(locator, &zeroHash); err != nil {
					retry := func() error {
						return peer.PushGetBlocksMsg(locator, &zeroHash)
					}
					sm.failActiveQueuedRequest(
						peer, "side-chain continuation getblocks", err, retry,
					)
					return
				}
			}
		}
	}

	sm.requestQueuedInventory(peer, state)
}

// requestQueuedInventory requests one bounded batch from a peer's deferred
// inventory queue.  Aggregate budget failures restore the exact rejected
// batch at the front so order and retryability are preserved.
func (sm *SyncManager) requestQueuedInventory(peer *peerpkg.Peer,
	state *peerSyncState) {

	if peer == nil || state == nil {
		return
	}
	// Request as much as possible at once.  A remainder stays bounded and is
	// retried by the stall ticker without requiring another announcement.
	numRequested := 0
	gdmsg := wire.NewHnsMsgGetData()
	requestQueue := state.requestQueue
	for len(requestQueue) != 0 {
		iv := requestQueue[0]
		requestQueue[0] = nil
		requestQueue = requestQueue[1:]

		switch iv.Type {
		case wire.InvTypeWitnessBlock:
			fallthrough
		case wire.InvTypeBlock:
			// Request the block if there is not already a pending
			// request.
			if _, exists := sm.requestedBlocks[iv.Hash]; !exists {
				// Never evict: the peer map must stay a superset of the
				// global entries it owns so that its disconnect releases
				// them all.
				if len(state.requestedBlocks) >= maxPeerRequestedBlocks ||
					len(sm.requestedBlocks) >= maxRequestedBlocks {

					continue
				}
				sm.requestedBlocks[iv.Hash] = struct{}{}
				state.requestedBlocks[iv.Hash] = struct{}{}
				trackRequest(&sm.blockRequests, iv.Hash, peer)

				gdmsg.AddInvVect(iv)
				numRequested++
			} else {
				sm.noteBackupAnnouncer(sm.blockRequests, iv, peer)
			}

		case wire.InvTypeWitnessTx:
			fallthrough
		case wire.InvTypeTx:
			// Request the transaction if there is not already a
			// pending request.
			if _, exists := sm.requestedTxns[iv.Hash]; !exists {
				if len(state.requestedTxns) >= maxPeerRequestedTxns ||
					len(sm.requestedTxns) >= maxRequestedTxns {

					continue
				}
				sm.requestedTxns[iv.Hash] = struct{}{}
				state.requestedTxns[iv.Hash] = struct{}{}
				trackRequest(&sm.txRequests, iv.Hash, peer)

				gdmsg.AddInvVect(iv)
				numRequested++
			} else {
				sm.noteBackupAnnouncer(sm.txRequests, iv, peer)
			}

		case wire.InvTypeClaim:
			fallthrough
		case wire.InvTypeAirDrop:
			if _, exists := sm.requestedProofs[iv.Hash]; !exists {
				if err := gdmsg.AddInvVect(iv); err != nil {
					log.Warnf("Unable to add coinbase proof inventory "+
						"to getdata message: %v", err)
					continue
				}
				limitAdd(sm.requestedProofs, iv.Hash,
					maxRequestedProofs)
				limitAdd(state.requestedProofs, iv.Hash,
					maxRequestedProofs)

				numRequested++
			}
		}

		if numRequested >= wire.MaxInvPerMsg {
			break
		}
	}
	state.requestQueue = requestQueue
	state.requestRetryPending = len(requestQueue) > 0
	if len(gdmsg.Inventory) > 0 {
		if err := peer.TryQueueMessage(gdmsg, nil); err != nil {
			rejectedInventory := gdmsg.InvVects()
			sm.rollbackRequestedInventory(peer, rejectedInventory)
			log.Warnf("Unable to queue inventory request to %s: %v", peer, err)
			if errors.Is(err, peerpkg.ErrOutboundQueueBudget) {
				retryQueue := make([]*wire.InvVect, 0,
					len(rejectedInventory)+len(state.requestQueue))
				retryQueue = append(retryQueue, rejectedInventory...)
				retryQueue = append(retryQueue, state.requestQueue...)
				state.requestQueue = retryQueue
				state.requestRetryPending = true
				return
			}
			state.requestRetryPending = false
			peer.Disconnect()
		}
	}
}

func (sm *SyncManager) handleCoinbaseProofMsg(pmsg *coinbaseProofMsg) {
	state, exists := sm.peerStates[pmsg.peer]
	if !exists {
		log.Warnf("Received proof message from unknown peer %s",
			pmsg.peer)
		return
	}
	sm.ensureRequestedProofMaps(state)

	delete(state.requestedProofs, pmsg.hash)
	delete(sm.requestedProofs, pmsg.hash)
}

func (sm *SyncManager) ensureRequestedProofMaps(state *peerSyncState) {
	if sm.requestedProofs == nil {
		sm.requestedProofs = make(map[chainhash.Hash]struct{})
	}
	if state.requestedProofs == nil {
		state.requestedProofs = make(map[chainhash.Hash]struct{})
	}
}

// blockHandler is the main handler for the sync manager.  It must be run as a
// goroutine.  It processes block and inv messages in a separate goroutine
// from the peer handlers so the block (MsgBlock) messages are handled by a
// single thread without needing to lock memory data structures.  This is
// important because the sync manager controls which blocks are needed and how
// the fetching should proceed.
func (sm *SyncManager) blockHandler() {
	stallTicker := time.NewTicker(stallSampleInterval)
	defer stallTicker.Stop()

out:
	for {
		select {
		case m := <-sm.msgChan:
			switch msg := m.(type) {
			case *newPeerMsg:
				sm.handleNewPeerMsg(msg.peer)

			case *txMsg:
				sm.handleTxMsg(msg)
				msg.reply <- struct{}{}

			case *coinbaseProofMsg:
				sm.handleCoinbaseProofMsg(msg)

			case *blockMsg:
				sm.handleBlockMsg(msg)
				msg.reply <- struct{}{}

			case *invMsg:
				sm.handleInvMsg(msg)

			case *headersMsg:
				sm.handleHeadersMsg(msg)

			case *notFoundMsg:
				sm.handleNotFoundMsg(msg)

			case *donePeerMsg:
				sm.handleDonePeerMsg(msg.peer)

			case getSyncPeerMsg:
				var peerID int32
				if sm.syncPeer != nil {
					peerID = sm.syncPeer.ID()
				}
				msg.reply <- peerID

			case processBlockMsg:
				sm.handleProcessBlockMsg(&msg)

			case isCurrentMsg:
				msg.reply <- sm.current()

			case pauseMsg:
				// Wait until the sender unpauses the manager.
				<-msg.unpause

			default:
				log.Warnf("Invalid message type in block "+
					"handler: %T", msg)
			}

		case <-stallTicker.C:
			sm.handleStallSample()

		case <-sm.quit:
			break out
		}
	}

	log.Debug("Block handler shutting down: flushing blockchain caches...")
	if err := sm.chain.FlushUtxoCache(blockchain.FlushRequired); err != nil {
		log.Errorf("Error while flushing blockchain caches: %v", err)
	}

	log.Trace("Block handler done")
	sm.wg.Done()
}

func (sm *SyncManager) handleProcessBlockMsg(msg *processBlockMsg) {
	_, isOrphan, err := sm.chain.ProcessBlock(msg.block, msg.flags)
	msg.reply <- processBlockResponse{
		isOrphan: isOrphan,
		err:      err,
	}
}

// handleBlockchainNotification handles notifications from blockchain.  It does
// things such as request orphan block parents and relay accepted blocks to
// connected peers.
func (sm *SyncManager) handleBlockchainNotification(notification *blockchain.Notification) {
	switch notification.Type {
	// A block has been accepted into the block chain.  Relay it to other
	// peers.
	case blockchain.NTBlockAccepted:
		// Don't relay if we are not current. Other peers that are
		// current should already know about it.
		if !sm.current() {
			return
		}

		block, ok := notification.Data.(*hnsutil.Block)
		if !ok {
			log.Warnf("Chain accepted notification is not a block.")
			break
		}

		// Generate the inventory vector and relay it.
		iv := wire.NewInvVect(wire.InvTypeBlock, block.Hash())
		sm.peerNotifier.RelayInventory(iv, block.MsgBlock().Header)

	// A block has been connected to the main block chain.
	case blockchain.NTBlockConnected:
		// A disconnect can repopulate the pool before we catch up, and
		// a claim or airdrop proof or a local submission can sit in it,
		// so only an empty pool lets us skip the cleanup.  Known headers
		// ahead of the tip do not count: their blocks connect one at a
		// time.  The fee estimator is useless unless we're caught up.
		isCurrent := sm.chain.IsCurrent()
		if !isCurrent && (sm.txMemPool == nil || sm.txMemPool.IsEmpty()) {
			return
		}

		block, ok := notification.Data.(*hnsutil.Block)
		if !ok {
			log.Warnf("Chain connected notification is not a block.")
			break
		}

		if sm.txMemPool != nil {
			if txs := block.Transactions(); len(txs) > 0 {
				removedProofs := sm.txMemPool.RemoveCoinbaseProofs(
					txs[0],
				)
				if removedProofs > 0 {
					log.Debugf("Removed %d mined coinbase "+
						"proofs from mempool", removedProofs)
				}
			}

			// Remove all of the transactions (except the coinbase) in the
			// connected block from the transaction pool.  Secondly, remove any
			// transactions which are now double spends as a result of these
			// new transactions.  Finally, remove any transaction that is
			// no longer an orphan. Transactions which depend on a confirmed
			// transaction are NOT removed recursively because they are still
			// valid.
			for _, tx := range block.Transactions()[1:] {
				sm.txMemPool.RemoveTransaction(tx, false)
				sm.txMemPool.RemoveDoubleSpends(tx)
				sm.txMemPool.RemoveNameConflicts(tx)
				sm.txMemPool.RemoveOrphan(tx)
				sm.peerNotifier.TransactionConfirmed(tx)
				acceptedTxs := sm.txMemPool.ProcessOrphans(tx)
				sm.peerNotifier.AnnounceNewTransactions(acceptedTxs)
			}
			removedNameTxs := sm.txMemPool.PruneInvalidNameTransactions()
			if len(removedNameTxs) > 0 {
				log.Debugf("Removed %d stale name transactions from "+
					"mempool", len(removedNameTxs))
			}
			removedProofs, err := sm.txMemPool.PruneCoinbaseProofs()
			if err != nil {
				log.Warnf("Unable to prune stale coinbase proofs: %v",
					err)
			} else if removedProofs > 0 {
				log.Debugf("Removed %d stale coinbase proofs from "+
					"mempool", removedProofs)
			}
		}

		// Register block with the fee estimator, if it exists.
		if isCurrent && sm.feeEstimator != nil {
			err := sm.feeEstimator.RegisterBlock(block)

			// If an error is somehow generated then the fee estimator
			// has entered an invalid state. Since it doesn't know how
			// to recover, create a new one.
			if err != nil {
				sm.feeEstimator = mempool.NewFeeEstimator(
					mempool.DefaultEstimateFeeMaxRollback,
					mempool.DefaultEstimateFeeMinRegisteredBlocks)
			}
		}

	// A block has been disconnected from the main block chain.
	case blockchain.NTBlockDisconnected:
		block, ok := notification.Data.(*hnsutil.Block)
		if !ok {
			log.Warnf("Chain disconnected notification is not a block.")
			break
		}

		if sm.txMemPool != nil {
			// Reinsert all of the transactions (except the coinbase) into
			// the transaction pool.
			for _, tx := range block.Transactions()[1:] {
				sm.txMemPool.RemoveNameConflicts(tx)
				_, _, err := sm.txMemPool.MaybeAcceptTransaction(tx,
					false, false)
				if err != nil {
					// Remove the transaction and all transactions
					// that depend on it if it wasn't accepted into
					// the transaction pool.
					sm.txMemPool.RemoveTransaction(tx, true)
				}
			}
		}

		// Rollback previous block recorded by the fee estimator.
		if sm.feeEstimator != nil {
			sm.feeEstimator.Rollback(block.Hash())
		}
	}
}

// NewPeer informs the sync manager of a newly active peer.
func (sm *SyncManager) NewPeer(peer *peerpkg.Peer) {
	// Ignore if we are shutting down.
	if sm.shutdown.Load() != 0 {
		return
	}
	sm.msgChan <- &newPeerMsg{peer: peer}
}

// QueueTx adds the passed transaction message and peer to the block handling
// queue. Responds to the done channel argument after the tx message is
// processed.
func (sm *SyncManager) QueueTx(tx *hnsutil.Tx, peer *peerpkg.Peer, done chan struct{}) {
	// Don't accept more transactions if we're shutting down.
	if sm.shutdown.Load() != 0 {
		done <- struct{}{}
		return
	}

	sm.msgChan <- &txMsg{tx: tx, peer: peer, reply: done}
}

// QueueCoinbaseProof marks a requested claim or airdrop proof as received.
func (sm *SyncManager) QueueCoinbaseProof(hash *chainhash.Hash,
	peer *peerpkg.Peer) {

	if sm.shutdown.Load() != 0 || hash == nil {
		return
	}

	sm.msgChan <- &coinbaseProofMsg{hash: *hash, peer: peer}
}

// QueueBlock adds the passed block message and peer to the block handling
// queue. Responds to the done channel argument after the block message is
// processed.
func (sm *SyncManager) QueueBlock(block *hnsutil.Block, peer *peerpkg.Peer, done chan struct{}) {
	// Don't accept more blocks if we're shutting down.
	if sm.shutdown.Load() != 0 {
		done <- struct{}{}
		return
	}

	sm.msgChan <- &blockMsg{block: block, peer: peer, reply: done}
}

// QueueInv adds the passed inv message and peer to the block handling queue.
func (sm *SyncManager) QueueInv(inv *wire.HnsMsgInv, peer *peerpkg.Peer) {
	// No channel handling here because peers do not need to block on inv
	// messages.
	if sm.shutdown.Load() != 0 {
		return
	}

	sm.msgChan <- &invMsg{inv: inv, peer: peer}
}

// QueueHeaders adds the passed headers message and peer to the block handling
// queue.
func (sm *SyncManager) QueueHeaders(headers *wire.HnsMsgHeaders, peer *peerpkg.Peer) {
	// No channel handling here because peers do not need to block on
	// headers messages.
	if sm.shutdown.Load() != 0 {
		return
	}

	sm.msgChan <- &headersMsg{headers: headers, peer: peer}
}

// QueueNotFound adds the passed notfound message and peer to the block handling
// queue.
func (sm *SyncManager) QueueNotFound(notFound *wire.HnsMsgNotFound, peer *peerpkg.Peer) {
	// No channel handling here because peers do not need to block on
	// reject messages.
	if sm.shutdown.Load() != 0 {
		return
	}

	sm.msgChan <- &notFoundMsg{notFound: notFound, peer: peer}
}

// DonePeer informs the blockmanager that a peer has disconnected.
func (sm *SyncManager) DonePeer(peer *peerpkg.Peer) {
	// Ignore if we are shutting down.
	if sm.shutdown.Load() != 0 {
		return
	}

	sm.msgChan <- &donePeerMsg{peer: peer}
}

// Start begins the core block handler which processes block and inv messages.
func (sm *SyncManager) Start() {
	// Already started?
	if sm.started.Add(1) != 1 {
		return
	}

	log.Trace("Starting sync manager")
	sm.wg.Add(1)
	go sm.blockHandler()
}

// Stop gracefully shuts down the sync manager by stopping all asynchronous
// handlers and waiting for them to finish.
func (sm *SyncManager) Stop() error {
	if sm.shutdown.Add(1) != 1 {
		log.Warnf("Sync manager is already in the process of " +
			"shutting down")
		return nil
	}

	log.Infof("Sync manager shutting down")
	close(sm.quit)
	sm.wg.Wait()
	return nil
}

// SyncPeerID returns the ID of the current sync peer, or 0 if there is none.
func (sm *SyncManager) SyncPeerID() int32 {
	reply := make(chan int32)
	sm.msgChan <- getSyncPeerMsg{reply: reply}
	return <-reply
}

// ProcessBlock makes use of ProcessBlock on an internal instance of a block
// chain.
func (sm *SyncManager) ProcessBlock(block *hnsutil.Block, flags blockchain.BehaviorFlags) (bool, error) {
	reply := make(chan processBlockResponse, 1)
	sm.msgChan <- processBlockMsg{block: block, flags: flags, reply: reply}
	response := <-reply
	return response.isOrphan, response.err
}

// IsCurrent returns whether or not the sync manager believes it is synced with
// the connected peers.
func (sm *SyncManager) IsCurrent() bool {
	reply := make(chan bool)
	sm.msgChan <- isCurrentMsg{reply: reply}
	return <-reply
}

// Pause pauses the sync manager until the returned channel is closed.
//
// Note that while paused, all peer and block processing is halted.  The
// message sender should avoid pausing the sync manager for long durations.
func (sm *SyncManager) Pause() chan<- struct{} {
	c := make(chan struct{})
	sm.msgChan <- pauseMsg{c}
	return c
}

// New constructs a new SyncManager. Use Start to begin processing asynchronous
// block, tx, and inv updates.
func New(config *Config) (*SyncManager, error) {
	sm := SyncManager{
		peerNotifier:               config.PeerNotifier,
		chain:                      config.Chain,
		latestBlockLocatorByHeader: config.Chain.LatestBlockLocatorByHeader,
		txMemPool:                  config.TxMemPool,
		chainParams:                config.ChainParams,
		rejectedBlocks:             make(map[chainhash.Hash]struct{}),
		rejectedTxns:               make(map[chainhash.Hash]struct{}),
		requestedTxns:              make(map[chainhash.Hash]struct{}),
		requestedBlocks:            make(map[chainhash.Hash]struct{}),
		requestedProofs:            make(map[chainhash.Hash]struct{}),
		peerStates:                 make(map[*peerpkg.Peer]*peerSyncState),
		progressLogger:             newBlockProgressLogger("Processed", log),
		msgChan:                    make(chan any, config.MaxPeers*3),
		quit:                       make(chan struct{}),
		feeEstimator:               config.FeeEstimator,
	}

	if config.DisableCheckpoints {
		log.Info("Checkpoints are disabled")
	}

	sm.chain.Subscribe(sm.handleBlockchainNotification)

	return &sm, nil
}
