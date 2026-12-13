package legacypool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/luxfi/crypto"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/evm/params"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/pqbind"
	"github.com/luxfi/geth/core/tracing"
	"github.com/luxfi/geth/core/types"
)

func pqPool(t *testing.T, bound bool) (*LegacyPool, common.Address, *mldsa.PrivateKey, func(uint64) *types.Transaction) {
	cfg := params.Copy(params.TestChainConfig)
	zero := uint64(0)
	cfg.PQAccountTime = &zero
	pool, key := setupPoolWithConfig(cfg)
	t.Cleanup(func() { _ = pool.Close() })
	from := common.Address(crypto.PubkeyToAddress(key.PublicKey))
	priv, err := mldsa.GenerateKey(nil, mldsa.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	testAddBalance(pool, from, big.NewInt(1e18))
	if bound {
		pool.mu.Lock()
		pool.currentState.SetCode(pqbind.Address, []byte{1}, tracing.CodeChangeUnspecified)
		pqbind.Write(pool.currentState, from, pqbind.Binding{
			PubKeyHash: types.NewTx(&types.PQAccountTx{PubKey: priv.PublicKey.Bytes()}).PQKeyHash(), ActiveFrom: 0, Nonce: 1})
		pool.mu.Unlock()
	}
	pq := func(nonce uint64) *types.Transaction {
		to := common.Address{1}
		tx, err := types.SignPQAccountTx(&types.PQAccountTx{From: from, Nonce: nonce, Gas: 400_000, GasTipCap: big.NewInt(1),
			GasFeeCap: big.NewInt(1e12), To: &to, Value: big.NewInt(1)}, cfg.ChainID, priv)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	_ = key
	return pool, from, priv, pq
}

func TestPoolRefusesClassicalTxFromBoundAccount(t *testing.T) {
	cfg := params.Copy(params.TestChainConfig)
	zero := uint64(0)
	cfg.PQAccountTime = &zero
	p, k := setupPoolWithConfig(cfg)
	defer func() { _ = p.Close() }()
	from := common.Address(crypto.PubkeyToAddress(k.PublicKey))
	testAddBalance(p, from, big.NewInt(1e18))
	tx := dynamicFeeTx(0, 100000, big.NewInt(1e12), big.NewInt(1), k)

	if err := p.addRemoteSync(tx); err != nil {
		t.Fatalf("unbound account must be accepted: %v", err)
	}
	p.mu.Lock()
	p.currentState.SetCode(pqbind.Address, []byte{1}, tracing.CodeChangeUnspecified)
	pqbind.Write(p.currentState, from, pqbind.Binding{PubKeyHash: common.Hash{1}, ActiveFrom: 0, Nonce: 1})
	p.mu.Unlock()
	next := dynamicFeeTx(1, 100000, big.NewInt(1e12), big.NewInt(1), k)
	if err := p.addRemoteSync(next); !errors.Is(err, pqbind.ErrBoundClassical) {
		t.Fatalf("clause bound-active classical in pool: got %v", err)
	}
}

func TestPoolAcceptsPQAccountTxOfBoundAccountOnly(t *testing.T) {
	pool, _, _, pq := pqPool(t, true)
	if err := pool.addRemoteSync(pq(0)); err != nil {
		t.Fatalf("bound account pq tx: %v", err)
	}
	unbound, _, _, pqU := pqPool(t, false)
	if err := unbound.addRemoteSync(pqU(0)); !errors.Is(err, pqbind.ErrNotBound) {
		t.Fatalf("clause unbound pq tx: got %v", err)
	}
}

func TestPoolChargesVerifyGas(t *testing.T) {
	pool, from, priv, _ := pqPool(t, true)
	to := common.Address{1}
	low, err := types.SignPQAccountTx(&types.PQAccountTx{From: from, Gas: 21000 + pqbind.TxGas - 1, GasTipCap: big.NewInt(1),
		GasFeeCap: big.NewInt(1e12), To: &to, Value: big.NewInt(1)}, params.TestChainConfig.ChainID, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.addRemoteSync(low); err == nil {
		t.Fatal("clause intrinsic gas includes ML-DSA verify: underfunded pq tx accepted")
	}
}

func TestPoolRefusesPQAccountTxBeforeFork(t *testing.T) {
	pool, k := setupPool()
	defer func() { _ = pool.Close() }()
	priv, _ := mldsa.GenerateKey(nil, mldsa.MLDSA65)
	from := common.Address(crypto.PubkeyToAddress(k.PublicKey))
	to := common.Address{1}
	tx, err := types.SignPQAccountTx(&types.PQAccountTx{From: from, Gas: 400_000, GasTipCap: big.NewInt(1),
		GasFeeCap: big.NewInt(1e12), To: &to}, params.TestChainConfig.ChainID, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.addRemoteSync(tx); err == nil {
		t.Fatal("clause fork nil = off: pool accepted 0x43")
	}
}

func TestFilterRoutesPQAccountTxToThePool(t *testing.T) {
	pool, _ := setupPool()
	defer func() { _ = pool.Close() }()
	if !pool.Filter(types.NewTx(&types.PQAccountTx{})) {
		t.Fatal("0x43 never reaches the pool: the subpool router filters it out")
	}
}

func TestPoolEvictsClassicalTxWhenBindingActivates(t *testing.T) {
	cfg := params.Copy(params.TestChainConfig)
	zero := uint64(0)
	cfg.PQAccountTime = &zero
	p, k := setupPoolWithConfig(cfg)
	defer func() { _ = p.Close() }()
	from := common.Address(crypto.PubkeyToAddress(k.PublicKey))
	testAddBalance(p, from, big.NewInt(1e18))
	tx := dynamicFeeTx(0, 100000, big.NewInt(1e12), big.NewInt(1), k)
	if err := p.addRemoteSync(tx); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.currentState.SetCode(pqbind.Address, []byte{1}, tracing.CodeChangeUnspecified)
	pqbind.Write(p.currentState, from, pqbind.Binding{PubKeyHash: common.Hash{1}, ActiveFrom: 0, Nonce: 1})
	p.demoteUnexecutables()
	p.mu.Unlock()
	if p.Has(tx.Hash()) {
		t.Fatal("clause: a pooled classical tx must be evicted once its sender's binding is active")
	}
	if len(p.pending) != 0 || len(p.queue) != 0 || p.all.Slots() != 0 {
		t.Fatalf("clause: eviction must go through pool accounting: pending=%d queue=%d slots=%d", len(p.pending), len(p.queue), p.all.Slots())
	}
}
