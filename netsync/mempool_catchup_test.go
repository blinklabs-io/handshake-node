// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package netsync

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/blockchain"
	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/mempool"
	"github.com/blinklabs-io/handshake-node/mining"
	"github.com/blinklabs-io/handshake-node/wire"
	"github.com/stretchr/testify/require"
)

// confirmedNotifier records the transactions reported as confirmed.
type confirmedNotifier struct {
	noopPeerNotifier

	confirmed []chainhash.Hash
}

// TransactionConfirmed records the confirmed transaction's hash for the test
// assertions.
func (n *confirmedNotifier) TransactionConfirmed(tx *hnsutil.Tx) {
	n.confirmed = append(n.confirmed, *tx.Hash())
}

// airdropProofWitness returns the smallest airdrop proof the mempool accepts
// for addr.
func airdropProofWitness(t *testing.T, addr wire.Address, value,
	fee uint64) []byte {

	t.Helper()

	var key bytes.Buffer
	key.WriteByte(4) // ADDRESS airdrop key.
	key.WriteByte(addr.Version)
	key.WriteByte(byte(len(addr.Hash)))
	key.Write(addr.Hash)
	var scratch [8]byte
	binary.LittleEndian.PutUint64(scratch[:], value)
	key.Write(scratch[:])
	key.WriteByte(0)

	var proof bytes.Buffer
	var index [4]byte
	proof.Write(index[:])
	proof.WriteByte(0)
	proof.WriteByte(0)
	proof.WriteByte(0)
	require.NoError(t, wire.WriteVarInt(&proof, 0, uint64(key.Len())))
	proof.Write(key.Bytes())
	proof.WriteByte(addr.Version)
	proof.WriteByte(byte(len(addr.Hash)))
	proof.Write(addr.Hash)
	require.NoError(t, wire.WriteVarInt(&proof, 0, fee))
	require.NoError(t, wire.WriteVarInt(&proof, 0, 0))
	return proof.Bytes()
}

// mempoolCatchUpCase is one connected-block case for
// TestBlockConnectedMempoolDuringCatchUp.
type mempoolCatchUpCase struct {
	name          string
	current       bool
	withProof     bool
	wantConfirm   bool
	wantProofGone bool
	wantFee       bool
}

// TestBlockConnectedMempoolDuringCatchUp checks which connected blocks update
// the mempool while the validated chain is behind.  A pool holding anything,
// including only a claim or airdrop proof left by a reorg or a local
// submission, must still drop what the block confirms; an empty pool skips the
// work.  Fee estimation stays off until the node is current.
func TestBlockConnectedMempoolDuringCatchUp(t *testing.T) {
	t.Parallel()

	tests := []mempoolCatchUpCase{
		{name: "catch-up empty pool"},
		{
			name: "catch-up pool holding a proof", withProof: true,
			wantConfirm: true, wantProofGone: true,
		},
		{
			name: "current empty pool", current: true,
			wantConfirm: true, wantFee: true,
		},
		{
			name: "current pool holding a proof", current: true,
			withProof: true, wantConfirm: true, wantProofGone: true,
			wantFee: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			runMempoolCatchUpCase(t, test)
		})
	}
}

// runMempoolCatchUpCase connects one block for test and checks the mempool
// and fee estimator.
func runMempoolCatchUpCase(t *testing.T, test mempoolCatchUpCase) {
	t.Helper()

	sm, params, tearDown := requestTestManager(t)
	defer tearDown()
	notifier := &confirmedNotifier{}
	sm.peerNotifier = notifier
	// Catching up means a stale validated tip: the genesis block
	// is far older than the current-tip window.
	if test.current {
		addCurrentTip(t, sm, params, *params.GenesisHash, 0)
	}

	// The estimator starts after the tip so the connected tip does
	// not register with it.
	sm.feeEstimator = mempool.NewFeeEstimator(
		mempool.DefaultEstimateFeeMaxRollback,
		mempool.DefaultEstimateFeeMinRegisteredBlocks,
	)
	require.Equal(t, test.current, sm.chain.IsCurrent())

	addr := wire.Address{Version: 0, Hash: make([]byte, 20)}
	witness := airdropProofWitness(t, addr, 100, 10)
	output := wire.NewTxOut(90, addr, wire.Covenant{})
	proofHash := blockchain.RawProofHash(witness)
	if test.withProof {
		_, err := sm.txMemPool.AddCoinbaseProof(
			mining.CoinbaseProof{
				Witness: witness, Output: output, Fee: 10,
			})
		require.NoError(t, err)
		require.True(t, sm.txMemPool.HaveCoinbaseProof(&proofHash))
		require.False(t, sm.txMemPool.IsEmpty())
	} else {
		require.True(t, sm.txMemPool.IsEmpty())
	}

	// The block's coinbase mines the proof and it carries one
	// ordinary transaction.
	coinbase := createTestCoinbase(t, 5, params)
	coinbase.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{
			Hash: chainhash.Hash{}, Index: wire.MaxPrevOutIndex,
		},
		Sequence: wire.MaxTxInSequenceNum,
		Witness:  wire.TxWitness{witness},
	})
	coinbase.AddTxOut(output)
	spend := wire.NewMsgTx(wire.TxVersion)
	spend.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{
			Hash: chainhash.Hash{0x77}, Index: 0,
		},
		Sequence: wire.MaxTxInSequenceNum,
	})
	spend.AddTxOut(wire.NewTxOut(1, addr, wire.Covenant{}))
	block := hnsutil.NewBlock(&wire.MsgBlock{
		Header:       wire.BlockHeader{Timestamp: time.Now()},
		Transactions: []*wire.MsgTx{coinbase, spend},
	})
	block.SetHeight(5)

	sm.handleBlockchainNotification(&blockchain.Notification{
		Type: blockchain.NTBlockConnected, Data: block,
	})

	if test.wantConfirm {
		require.Equal(t, []chainhash.Hash{spend.TxHash()},
			notifier.confirmed,
			"the connected block was not applied to the pool")
	} else {
		require.Empty(t, notifier.confirmed,
			"an empty pool should skip connected-block cleanup")
	}
	if test.withProof {
		require.Equal(t, test.wantProofGone,
			!sm.txMemPool.HaveCoinbaseProof(&proofHash),
			"mined proof removal")
	}
	if test.wantFee {
		require.Equal(t, int32(5),
			sm.feeEstimator.LastKnownHeight())
	} else {
		require.Equal(t, int32(mining.UnminedHeight),
			sm.feeEstimator.LastKnownHeight(),
			"fee estimation must wait until the node is current")
	}
}
