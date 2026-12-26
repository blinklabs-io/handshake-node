// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"testing"

	"github.com/blinklabs-io/handshake-node/blockchain"
	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/stretchr/testify/require"
)

// overpayingBlock returns a copy of block whose coinbase claims one more unit
// than the subsidy allows, re-solved so it still passes the sanity checks.
func overpayingBlock(t *testing.T, params *chaincfg.Params,
	block *hnsutil.Block) *hnsutil.Block {

	t.Helper()
	msg := block.MsgBlock().Copy()
	msg.Transactions[0].TxOut[0].Value++
	txs := []*hnsutil.Tx{hnsutil.NewTx(msg.Transactions[0])}
	msg.Header.MerkleRoot = blockchain.CalcMerkleRoot(txs, false)
	msg.Header.WitnessRoot = blockchain.CalcMerkleRoot(txs, true)
	require.True(t, solveTestBlock(&msg.Header, params))
	return hnsutil.NewBlock(msg)
}

// TestUnverifiedFastAddFlagDoesNotSkipValidation verifies that a caller
// cannot skip block connection checks by passing BFFastAdd for a block that no
// verified checkpoint covers.
func TestUnverifiedFastAddFlagDoesNotSkipValidation(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	params.Checkpoints = nil
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	block := overpayingBlock(t, &params,
		generateTestBlocks(t, &params, 1)[0])
	_, _, err := sm.chain.ProcessBlock(block, blockchain.BFFastAdd)
	require.Error(t, err)
	require.Equal(t, int32(0), sm.chain.BestSnapshot().Height)
}

// TestVerifiedCheckpointStillFastAdds is the control for the test above: a
// block that is the verified checkpoint keeps the fast-add behavior.
func TestVerifiedCheckpointStillFastAdds(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	block := overpayingBlock(t, &params,
		generateTestBlocks(t, &params, 1)[0])
	params.Checkpoints = []chaincfg.Checkpoint{{
		Height: 1, Hash: block.Hash(),
	}}
	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()

	_, err := sm.chain.ProcessBlockHeader(
		&block.MsgBlock().Header, blockchain.BFNone, false)
	require.NoError(t, err)
	_, _, err = sm.chain.ProcessBlock(block, blockchain.BFFastAdd)
	require.NoError(t, err)
	require.Equal(t, int32(1), sm.chain.BestSnapshot().Height)
}

// TestFastAddDoesNotPropagatePastCheckpointToOrphan verifies that an orphan
// processed after a fast-added parent is fully validated, since the
// checkpoint does not prove the orphan.
func TestFastAddDoesNotPropagatePastCheckpointToOrphan(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	blocks := generateTestBlocks(t, &params, 3)
	params.Checkpoints = []chaincfg.Checkpoint{{
		Height: 2, Hash: blocks[1].Hash(),
	}}
	child := overpayingBlock(t, &params, blocks[2])

	sm, tearDown := makeMockSyncManager(t, &params)
	defer tearDown()
	sm.ibdMode = true
	for _, block := range []*hnsutil.Block{blocks[0], blocks[1], child} {
		_, err := sm.chain.ProcessBlockHeader(
			&block.MsgBlock().Header, blockchain.BFNone, false)
		require.NoError(t, err)
	}

	_, isOrphan, err := sm.chain.ProcessBlock(child, blockchain.BFNone)
	require.NoError(t, err)
	require.True(t, isOrphan)

	for _, block := range blocks[:2] {
		_, flags := sm.checkHeadersList(block.Hash())
		require.Equal(t, blockchain.BFFastAdd, flags)
		_, _, err = sm.chain.ProcessBlock(block, flags)
		require.NoError(t, err)
	}
	require.Equal(t, int32(2), sm.chain.BestSnapshot().Height,
		"the unproven orphan must not be connected")
	require.False(t, sm.chain.IsKnownOrphan(child.Hash()))
}
