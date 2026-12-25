// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/blockchain/internal/testhelper"
	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

// mineOrphanTestBlock returns a solved coinbase-only block at the given height
// on top of the previous block hash.  The extra nonce makes otherwise
// identical blocks distinct.
func mineOrphanTestBlock(t *testing.T, prev chainhash.Hash, height int32,
	ts time.Time, extraNonce uint64, params *chaincfg.Params) *hnsutil.Block {

	t.Helper()

	coinbase := testhelper.CreateCoinbaseTx(
		height, CalcBlockSubsidy(height, params),
	)
	script, err := testhelper.StandardCoinbaseScript(height, extraNonce)
	require.NoError(t, err)
	coinbase.TxIn[0].Witness = wire.TxWitness{script}
	payload := make([]byte, 8)
	binary.LittleEndian.PutUint64(payload, extraNonce)
	coinbase.AddTxOut(wire.NewTxOut(0,
		wire.Address{Version: 1, Hash: payload}, wire.Covenant{}))
	txs := []*hnsutil.Tx{hnsutil.NewTx(coinbase)}

	header := wire.BlockHeader{
		Version:     2,
		PrevBlock:   prev,
		MerkleRoot:  CalcMerkleRoot(txs, false),
		WitnessRoot: CalcMerkleRoot(txs, true),
		Bits:        params.PowLimitBits,
		Timestamp:   ts,
	}
	require.True(t, testhelper.SolveBlock(&header))

	msgBlock := wire.MsgBlock{Header: header}
	for _, tx := range txs {
		require.NoError(t, msgBlock.AddTransaction(tx.MsgTx()))
	}
	return hnsutil.NewBlock(&msgBlock)
}

// TestInvalidOrphanDoesNotStrandSiblings ensures an orphan that fails a
// consensus rule does not keep a valid sibling, or that sibling's own orphan
// child, from connecting once their shared parent is accepted.
func TestInvalidOrphanDoesNotStrandSiblings(t *testing.T) {
	t.Parallel()

	params := chaincfg.RegressionNetParams
	chain, tearDown, err := chainSetup(t.Name(), &params)
	require.NoError(t, err)
	t.Cleanup(tearDown)

	ts := time.Unix(time.Now().Unix(), 0)
	parent := mineOrphanTestBlock(t, *params.GenesisHash, 1, ts, 1, &params)

	// The bad sibling's timestamp is not after the median time past.
	bad := mineOrphanTestBlock(t, *parent.Hash(), 2, ts, 2, &params)
	good := mineOrphanTestBlock(
		t, *parent.Hash(), 2, ts.Add(10*time.Second), 3, &params,
	)
	grandchild := mineOrphanTestBlock(
		t, *good.Hash(), 3, ts.Add(20*time.Second), 4, &params,
	)

	// The invalid orphan is queued first so it is processed before the
	// valid one.
	for _, orphan := range []*hnsutil.Block{bad, good, grandchild} {
		isMain, isOrphan, err := chain.ProcessBlock(orphan, BFNone)
		require.NoError(t, err)
		require.False(t, isMain)
		require.True(t, isOrphan)
	}

	// The parent connects.  The invalid orphan's rule error is not reported
	// for the parent, which is valid: callers would otherwise treat the
	// accepted parent as rejected.
	isMain, isOrphan, err := chain.ProcessBlock(parent, BFNone)
	require.NoError(t, err)
	require.True(t, isMain)
	require.False(t, isOrphan)

	best := chain.BestSnapshot()
	require.Equal(t, int32(3), best.Height)
	require.Equal(t, *grandchild.Hash(), best.Hash)
	require.False(t, chain.IsKnownOrphan(bad.Hash()))
	require.False(t, chain.IsKnownOrphan(good.Hash()))
	require.False(t, chain.IsKnownOrphan(grandchild.Hash()))
}
