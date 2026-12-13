package ethapi

import (
	"math/big"
	"testing"

	"github.com/luxfi/evm/core"
	"github.com/luxfi/geth/common/hexutil"
	"github.com/luxfi/geth/core/pqbind"
)

func TestToMessageCarriesPQKeyHash(t *testing.T) {
	key := hexutil.Bytes{1, 2, 3}
	plain, err := (&TransactionArgs{}).ToMessage(0, big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	if plain.PQKeyHash != ([32]byte{}) {
		t.Fatal("clause: no pqPublicKey means a classical message")
	}
	pq, err := (&TransactionArgs{PQPublicKey: &key}).ToMessage(0, big.NewInt(1))
	if err != nil {
		t.Fatal(err)
	}
	if pq.PQKeyHash == ([32]byte{}) {
		t.Fatal("clause: pqPublicKey must set PQKeyHash so estimateGas adds pqbind.TxGas")
	}
	_ = core.Message{}
	_ = pqbind.TxGas
}
