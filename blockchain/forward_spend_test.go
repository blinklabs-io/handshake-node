// Copyright (c) 2026 The handshake-node developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package blockchain

import (
	"bytes"
	"testing"
	"time"

	"github.com/blinklabs-io/handshake-node/blockchain/internal/testhelper"
	"github.com/blinklabs-io/handshake-node/chaincfg"
	"github.com/blinklabs-io/handshake-node/hnsutil"
	"github.com/blinklabs-io/handshake-node/wire"
)

// forwardSpendFixture is a funded regtest chain plus helpers for building a
// block on top of the genesis tip whose transactions spend one funding
// output held in the UTXO cache.
type forwardSpendFixture struct {
	chain   *BlockChain
	params  *chaincfg.Params
	funding wire.OutPoint
	value   int64
}

func newForwardSpendFixture(t *testing.T) *forwardSpendFixture {
	t.Helper()

	chain, params, tearDown := utxoCacheTestChain(t.Name())
	t.Cleanup(tearDown)

	f := &forwardSpendFixture{
		chain:   chain,
		params:  params,
		funding: outpointFromInt(1),
		value:   10000,
	}
	txOut := &wire.TxOut{
		Value:   f.value,
		Address: wire.Address{Hash: getValidP2PKHScript()},
	}
	if err := chain.utxoCache.addTxOut(f.funding, txOut, false, 1); err != nil {
		t.Fatal(err)
	}
	return f
}

// spend returns a transaction spending input into one output per value.
func (f *forwardSpendFixture) spend(input wire.OutPoint, values ...int64) *wire.MsgTx {
	tx := wire.NewMsgTx(1)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: input,
		Sequence:         wire.MaxTxInSequenceNum,
	})
	for _, value := range values {
		tx.AddTxOut(&wire.TxOut{
			Value:   value,
			Address: wire.Address{Hash: getValidP2PKHScript()},
		})
	}
	return tx
}

// check runs checkConnectBlock for a block at height 1 holding the supplied
// transactions after a coinbase, against a fresh view of the genesis tip.
// Script validation is skipped so the outcome depends only on input
// availability and amounts.
func (f *forwardSpendFixture) check(t *testing.T, txs ...*wire.MsgTx) error {
	t.Helper()

	tip := f.chain.bestChain.Tip()
	coinbase := testhelper.CreateCoinbaseTx(1,
		CalcBlockSubsidy(1, f.params))
	all := []*hnsutil.Tx{hnsutil.NewTx(coinbase)}
	for _, tx := range txs {
		all = append(all, hnsutil.NewTx(tx))
	}
	header := wire.BlockHeader{
		Version:     2,
		PrevBlock:   tip.hash,
		MerkleRoot:  CalcMerkleRoot(all, false),
		WitnessRoot: CalcMerkleRoot(all, true),
		Bits:        f.params.PowLimitBits,
		Timestamp:   time.Unix(tip.timestamp, 0).Add(time.Second),
	}
	block := hnsutil.NewBlock(&wire.MsgBlock{
		Header:       header,
		Transactions: msgTxs(all),
	})
	block.SetHeight(1)

	node := newBlockNode(&header, tip)
	f.chain.assumeValid = &node.hash
	f.chain.assumeValidNode = node

	view := NewUtxoViewpoint()
	view.SetBestHash(&tip.hash)
	var stxos []SpentTxOut
	return f.chain.checkConnectBlock(node, block, view, &stxos)
}

func msgTxs(txs []*hnsutil.Tx) []*wire.MsgTx {
	out := make([]*wire.MsgTx, len(txs))
	for i, tx := range txs {
		out[i] = tx.MsgTx()
	}
	return out
}

func requireMissingTxOut(t *testing.T, err error) {
	t.Helper()
	ruleErr, ok := err.(RuleError)
	if !ok {
		t.Fatalf("got %v (%T), want RuleError", err, err)
	}
	if ruleErr.ErrorCode != ErrMissingTxOut {
		t.Fatalf("got error code %v (%v), want %v", ruleErr.ErrorCode,
			ruleErr, ErrMissingTxOut)
	}
}

// TestForwardSpendRejectedInBlockOrder checks that a transaction spending an
// output created by a later transaction in the same block is rejected with
// ErrMissingTxOut, that outputs of the rejected block never reach the UTXO
// cache, and that the same transactions in dependency order are accepted.
func TestForwardSpendRejectedInBlockOrder(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	f := newForwardSpendFixture(t)

	parent := f.spend(f.funding, f.value)
	later := f.spend(wire.OutPoint{Hash: parent.TxHash(), Index: 0},
		f.value/2, f.value/2)
	forward := f.spend(wire.OutPoint{Hash: later.TxHash(), Index: 0},
		f.value/2)
	// last spends a different output of later.  Its position after later
	// makes the block-wide input prefetch treat later's outputs as
	// available, which must not leak to the earlier forward spend.
	last := f.spend(wire.OutPoint{Hash: later.TxHash(), Index: 1},
		f.value/2)

	// Control: dependency order is accepted, including a chained spend of an
	// output created earlier in the same block.
	if err := f.check(t, parent, later, forward, last); err != nil {
		t.Fatalf("in-order chained spends rejected: %v", err)
	}

	// The forward spend places forward before later.
	cacheBefore := f.chain.utxoCache.cachedEntries.length()
	err := f.check(t, parent, forward, later, last)
	requireMissingTxOut(t, err)
	if !bytes.Contains([]byte(err.Error()), []byte(later.TxHash().String())) {
		t.Fatalf("error %q does not name the forward-spent output", err)
	}

	for _, tx := range []*wire.MsgTx{parent, later, forward, last} {
		op := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
		entry, err := f.chain.FetchUtxoEntry(op)
		if err != nil {
			t.Fatal(err)
		}
		if entry != nil {
			t.Fatalf("rejected block left %v in the utxo set", op)
		}
	}
	if got := f.chain.utxoCache.cachedEntries.length(); got != cacheBefore {
		t.Fatalf("cache entries after rejection: got %d, want %d", got,
			cacheBefore)
	}
}

// TestForwardSpendCannotConnectToCache checks the connection path that fast
// add and known-valid blocks take, which skips checkConnectBlock: connecting
// a forward spend to the UTXO cache in block order fails because the spent
// output does not exist yet.
func TestForwardSpendCannotConnectToCache(t *testing.T) {
	// Not t.Parallel: chainSetup synchronizes a clock on deployment starters
	// shared through chaincfg.RegressionNetParams, and its teardown removes
	// the shared testdbs root.

	f := newForwardSpendFixture(t)

	parent := f.spend(f.funding, f.value)
	later := f.spend(wire.OutPoint{Hash: parent.TxHash(), Index: 0}, f.value)
	forward := f.spend(wire.OutPoint{Hash: later.TxHash(), Index: 0}, f.value)

	coinbase := testhelper.CreateCoinbaseTx(1, CalcBlockSubsidy(1, f.params))
	block := hnsutil.NewBlock(&wire.MsgBlock{
		Transactions: []*wire.MsgTx{coinbase, parent, forward, later},
	})
	block.SetHeight(1)

	err := f.chain.utxoCache.connectTransactions(block, nil)
	if err == nil {
		t.Fatal("cache connected a block with a forward spend")
	}
	if _, ok := err.(AssertError); !ok {
		t.Fatalf("got %v (%T), want AssertError for the missing input", err, err)
	}
}
