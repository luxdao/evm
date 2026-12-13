package core

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/holiman/uint256"
	"github.com/luxfi/crypto"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/evm/params"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/common/hexutil"
	"github.com/luxfi/geth/core/pqbind"
	"github.com/luxfi/geth/core/state"
	"github.com/luxfi/geth/core/tracing"
	"github.com/luxfi/geth/core/types"
	"github.com/luxfi/geth/core/vm"
	gethparams "github.com/luxfi/geth/params"
)

func u64p(v uint64) *uint64 { return &v }

type pqEnv struct {
	cfg  *params.ChainConfig
	db   *state.StateDB
	priv *mldsa.PrivateKey
	from common.Address
}

func newPQEnv(t *testing.T, bindActiveFrom uint64) *pqEnv {
	t.Helper()
	cfg := params.Copy(params.TestChainConfig)
	cfg.ChainID = big.NewInt(7)
	cfg.PQAccountTime = u64p(0)
	db, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	priv, err := mldsa.GenerateKey(nil, mldsa.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	from := common.HexToAddress("0xa11ce")
	db.SetBalance(from, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	db.SetCode(pqbind.Address, []byte{1}, tracing.CodeChangeUnspecified)
	if bindActiveFrom != 0 {
		k := types.NewTx(&types.PQAccountTx{PubKey: priv.PublicKey.Bytes()}).PQKeyHash()
		pqbind.Write(db, from, pqbind.Binding{PubKeyHash: k, ActiveFrom: bindActiveFrom, Nonce: 1})
	}
	return &pqEnv{cfg, db, priv, from}
}

func (e *pqEnv) apply(t *testing.T, msg *Message, block uint64) (*ExecutionResult, error) {
	t.Helper()
	bc := vm.BlockContext{
		CanTransfer: CanTransfer, Transfer: Transfer,
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		BlockNumber: new(big.Int).SetUint64(block), Time: block, Difficulty: new(big.Int),
		GasLimit: 30_000_000, BaseFee: new(big.Int),
	}
	evm := vm.NewEVM(bc, e.db, e.cfg, vm.Config{NoBaseFee: true})
	gp := new(GasPool).AddGas(bc.GasLimit)
	return ApplyMessage(evm, msg, gp)
}

func (e *pqEnv) msgOf(t *testing.T, tx *types.Transaction) *Message {
	t.Helper()
	m, err := TransactionToMessage(tx, types.MakeSigner(e.cfg, big.NewInt(1), 1), new(big.Int))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (e *pqEnv) pqTx(t *testing.T, gas uint64) *types.Transaction {
	to := common.HexToAddress("0xb0b")
	tx, err := types.SignPQAccountTx(&types.PQAccountTx{From: e.from, Gas: gas, GasTipCap: new(big.Int), GasFeeCap: new(big.Int),
		To: &to, Value: big.NewInt(5)}, e.cfg.ChainID, e.priv)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func (e *pqEnv) classicalTx(t *testing.T, key []byte) *types.Transaction {
	to := common.HexToAddress("0xb0b")
	prv, _ := crypto.ToECDSA(key)
	e.from = common.Address(crypto.PubkeyToAddress(prv.PublicKey))
	e.db.SetBalance(e.from, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	return types.MustSignNewTx(prv, types.LatestSigner(e.cfg), &types.DynamicFeeTx{
		ChainID: e.cfg.ChainID, Gas: 21000, GasFeeCap: new(big.Int), GasTipCap: new(big.Int), To: &to, Value: big.NewInt(1)})
}

var testKey = common.FromHex("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")

// A builder that includes a classical tx from a bound account in a block is
// refused by the state transition, not only by the pool.
func TestBoundAccountClassicalTxRefusedInBlockExecution(t *testing.T) {
	e := newPQEnv(t, 0)
	tx := e.classicalTx(t, testKey)
	pqbind.Write(e.db, e.from, pqbind.Binding{PubKeyHash: common.Hash{1}, ActiveFrom: 10, Nonce: 1})
	if _, err := e.apply(t, e.msgOf(t, tx), 10); !errors.Is(err, pqbind.ErrBoundClassical) {
		t.Fatalf("clause bound-active classical: got %v", err)
	}
	if _, err := e.apply(t, e.msgOf(t, tx), 9); err != nil {
		t.Fatalf("clause timelock window keeps the account classical: %v", err)
	}
}

func TestPQAccountTxExecutesAndPaysVerifyGas(t *testing.T) {
	e := newPQEnv(t, 5)
	intrinsic := uint64(21000) + pqbind.TxGas
	if _, err := e.apply(t, e.msgOf(t, e.pqTx(t, intrinsic-1)), 5); !errors.Is(err, ErrIntrinsicGas) {
		t.Fatalf("clause intrinsic gas includes ML-DSA verify: got %v", err)
	}
	res, err := e.apply(t, e.msgOf(t, e.pqTx(t, intrinsic)), 5)
	if err != nil || res.Failed() {
		t.Fatalf("pq tx: %v %v", err, res)
	}
	if res.UsedGas != intrinsic {
		t.Fatalf("gas used %d want %d", res.UsedGas, intrinsic)
	}
	if e.db.GetNonce(e.from) != 1 {
		t.Fatal("pq tx must use the account's own nonce")
	}
}

func TestPQAccountTxRefusedBeforeActivation(t *testing.T) {
	e := newPQEnv(t, 50)
	if _, err := e.apply(t, e.msgOf(t, e.pqTx(t, 400_000)), 49); !errors.Is(err, pqbind.ErrNotBound) {
		t.Fatalf("clause pending binding does not authorise pq tx: got %v", err)
	}
}

func TestPQAccountTxWithAnotherKeyRefused(t *testing.T) {
	e := newPQEnv(t, 5)
	other, _ := mldsa.GenerateKey(nil, mldsa.MLDSA65)
	e.priv = other
	if _, err := e.apply(t, e.msgOf(t, e.pqTx(t, 400_000)), 5); !errors.Is(err, pqbind.ErrKeyMismatch) {
		t.Fatalf("clause key mismatch: got %v", err)
	}
}

func TestPQAccountTxReplayAcrossChainsAndTamper(t *testing.T) {
	e := newPQEnv(t, 5)
	tx := e.pqTx(t, 400_000)
	other := types.LatestSigner(&gethparams.ChainConfig{ChainID: big.NewInt(8), PQAccountTime: u64p(0)})
	if _, err := types.Sender(other, tx); err == nil {
		t.Fatal("clause chain id: a tx signed for chain 7 recovered a sender on chain 8")
	}
	// Re-pointing the declared From to a victim must invalidate the signature.
	raw, _ := tx.MarshalBinary()
	var dec types.Transaction
	if err := dec.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	forged := types.NewTx(&types.PQAccountTx{ChainID: e.cfg.ChainID, From: common.HexToAddress("0xdead"), Gas: dec.Gas(),
		GasTipCap: new(big.Int), GasFeeCap: new(big.Int), To: dec.To(), Value: dec.Value(),
		PubKey: e.priv.PublicKey.Bytes(), Sig: pqSig(&dec)})
	if _, err := types.Sender(types.LatestSigner(e.cfg), forged); err == nil {
		t.Fatal("clause From is covered by the signature: forged From accepted")
	}
}

func pqSig(tx *types.Transaction) []byte {
	j, _ := tx.MarshalJSON()
	var v struct {
		Signature hexutil.Bytes `json:"signature"`
	}
	_ = json.Unmarshal(j, &v)
	return v.Signature
}

func TestSignerOffWhenForkUnset(t *testing.T) {
	e := newPQEnv(t, 5)
	tx := e.pqTx(t, 400_000)
	cfg := *e.cfg
	cfg.PQAccountTime = nil
	if _, err := types.Sender(types.LatestSigner(&cfg), tx); err == nil {
		t.Fatal("clause fork nil = off: 0x43 recovered a sender")
	}
	if _, err := types.Sender(types.MakeSigner(&cfg, big.NewInt(1), 1), tx); err == nil {
		t.Fatal("clause fork nil = off (MakeSigner)")
	}
}

func TestLegacyCutoffInStateTransition(t *testing.T) {
	e := newPQEnv(t, 0)
	e.cfg.PQLegacyCutoffTime = u64p(0)
	tx := e.classicalTx(t, testKey)
	if _, err := e.apply(t, e.msgOf(t, tx), 1); !errors.Is(err, pqbind.ErrLegacyCutoff) {
		t.Fatalf("clause legacy cutoff: got %v", err)
	}
	// Escape hatch: a bind call from the unbound account is accepted.
	bindTo := pqbind.Address
	m := e.msgOf(t, tx)
	m.To = &bindTo
	if _, err := e.apply(t, m, 1); err != nil {
		t.Fatalf("clause bind escape hatch: %v", err)
	}
}

func TestEIP7702BoundAuthorityRefused(t *testing.T) {
	e := newPQEnv(t, 0)
	tx := e.classicalTx(t, testKey)
	m := e.msgOf(t, tx)
	victim := common.HexToAddress("0x7702")
	pqbind.Write(e.db, victim, pqbind.Binding{PubKeyHash: common.Hash{1}, ActiveFrom: 1, Nonce: 1})
	m.Authorities = []common.Address{victim}
	if _, err := e.apply(t, m, 2); !errors.Is(err, pqbind.ErrBoundAuthority) {
		t.Fatalf("clause 7702 authority: got %v", err)
	}
}

func TestPQAccountTxWireRoundTrip(t *testing.T) {
	e := newPQEnv(t, 5)
	tx := e.pqTx(t, 400_000)
	raw, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var viaRLP, viaJSON types.Transaction
	if err := viaRLP.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	j, err := tx.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := viaJSON.UnmarshalJSON(j); err != nil {
		t.Fatal(err)
	}
	signer := types.LatestSigner(e.cfg)
	for name, got := range map[string]*types.Transaction{"rlp": &viaRLP, "json": &viaJSON} {
		if got.Hash() != tx.Hash() {
			t.Errorf("%s: hash changed", name)
		}
		if from, err := types.Sender(signer, got); err != nil || from != e.from {
			t.Errorf("%s: sender %v %v", name, from, err)
		}
	}
}
