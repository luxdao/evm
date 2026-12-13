// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"

	"github.com/luxfi/crypto"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/crypto/slhdsa"
	"github.com/luxfi/evm/consensus/dummy"
	"github.com/luxfi/evm/params"
	"github.com/luxfi/evm/params/extras"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/pqbind"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
	pqpre "github.com/luxfi/precompile/pqbind"
	"github.com/stretchr/testify/require"

	_ "github.com/luxfi/evm/precompile/registry"
)

// The whole path on a real chain: the binding precompile (module active from
// genesis) takes a signed bind inside a block, the timelock elapses on block
// time, then the state processor refuses the account's classical tx and runs its
// 0x43 tx. Blocks are replayed through InsertChain on a second database.
func TestPQBindThroughRealEVM(t *testing.T) {
	sender, _ := headPinFixtures()
	secp, _ := crypto.HexToECDSA(senderHexKey)
	gspec := poaiGenesisWith(t, "", `"pqbindConfig":{"blockTimestamp":0}`, sender)
	zero, tl := uint64(0), uint64(60)
	gspec.Config.PQAccountTime = &zero
	gspec.Config.PQBindTimelock, gspec.Config.PQRecoveryTimelock = &tl, &tl
	gspec.Config.PQInstance = common.Hash{0x31} // a blockchain id
	params.GetExtra(gspec.Config).UpgradeConfig.PQAccount = &extras.PQAccount{AccountTime: &zero, BindTimelock: &tl, RecoveryTimelock: &tl}
	require.NoError(t, params.GetExtra(gspec.Config).Verify())

	ml, err := mldsa.GenerateKey(nil, mldsa.MLDSA65)
	require.NoError(t, err)
	slh, err := slhdsa.GenerateKey(nil, slhdsa.SHAKE_192s)
	require.NoError(t, err)
	prm := pqbind.Params{ChainID: gspec.Config.ChainID, Instance: gspec.Config.PQInstance, BindTimelock: &tl, RecoveryTimelock: &tl}

	pub := ml.PublicKey.Bytes()
	keyHash := common.Hash(sha256sum(pub))
	recovery := common.Hash(sha256sum(slh.PublicKey.Bytes()))
	deadline := poaiT0 + 1000
	d := pqbind.BindDigest(prm, sender, keyHash, recovery, 0, deadline)
	msig, err := ml.SignCtxDeterministic(d[:], pqbind.CtxMLDSA)
	require.NoError(t, err)
	ssig, err := crypto.Sign(d[:], secp)
	require.NoError(t, err)
	ssig[64] += 27
	bindData, err := pqpre.Pack("bind", sender, pub, [32]byte(recovery), uint64(0), deadline, msig, ssig)
	require.NoError(t, err)

	classical := func(gen *BlockGen, to common.Address, data []byte, value int64) {
		tx, err := types.SignTx(types.NewTransaction(gen.TxNonce(sender), to, big.NewInt(value), 1_000_000, big.NewInt(poaiGasPx), data),
			types.NewLondonSigner(gspec.Config.ChainID), secp)
		require.NoError(t, err)
		gen.AddTx(tx)
	}
	var bindBlock, refused, minedPQ = uint64(0), error(nil), false
	_, blocks, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), 9, 10, func(i int, gen *BlockGen) {
		switch {
		case i == 0:
			classical(gen, common.Address{0xCC}, nil, 1) // unbound: classical still works
			classical(gen, pqbind.Address, bindData, 0)
			bindBlock = gen.Timestamp()
		case i == 7: // block time is bind + 70s: active
			func() {
				defer func() {
					if r := recover(); r != nil {
						refused = fmt.Errorf("%v", r)
					}
				}()
				classical(gen, common.Address{0xCC}, nil, 1)
			}()
		case i == 8:
			to := common.Address{0xDD}
			tx, err := types.SignPQAccountTx(&types.PQAccountTx{From: sender, Nonce: gen.TxNonce(sender), Gas: 21000 + pqbind.TxGas,
				GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(poaiGasPx), To: &to, Value: big.NewInt(7)}, gspec.Config.ChainID, ml)
			require.NoError(t, err)
			gen.AddTx(tx)
			minedPQ = true
		}
	})
	require.NoError(t, err)
	require.NotZero(t, bindBlock)
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][0].Status)
	require.Equal(t, types.ReceiptStatusSuccessful, receipts[0][1].Status, "bind must mine through the real EVM")
	require.NotEmpty(t, receipts[0][1].Logs, "bind emits its event")
	require.Error(t, refused, "clause: the processor refuses a bound account's classical tx")
	require.Contains(t, refused.Error(), pqbind.ErrBoundClassical.Error())
	require.True(t, minedPQ)
	last := receipts[8]
	require.Len(t, last, 1)
	require.Equal(t, types.ReceiptStatusSuccessful, last[0].Status)
	require.Equal(t, uint8(types.PQAccountTxType), last[0].Type)
	require.GreaterOrEqual(t, last[0].GasUsed, 21000+pqbind.TxGas, "clause: verify gas is charged")

	// Replay the same blocks through InsertChain on a fresh database.
	bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range blocks {
		require.NoError(t, insertAccept(t, bc, b))
	}
	sdb, err := bc.StateAt(bc.CurrentHeader().Root)
	require.NoError(t, err)
	require.Equal(t, uint64(2+1), sdb.GetNonce(sender), "classical, bind, then the 0x43 tx advance one nonce")
	require.Equal(t, big.NewInt(7), sdb.GetBalance(common.Address{0xDD}).ToBig())
	rec := pqbind.Read(sdb, sender)
	require.Equal(t, keyHash, rec.PubKeyHash)
	require.Equal(t, bindBlock+60, rec.ActiveFrom)
}

func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }

// bind refuses an account that carries code (a contract or an EIP-7702
// delegation); the host's state database must expose it to the precompile.
func TestPQBindRefusedForAccountWithCode(t *testing.T) {
	sender, other := headPinFixtures()
	secp2, _ := crypto.HexToECDSA(recipientHexKey)
	secp, _ := crypto.HexToECDSA(senderHexKey)
	gspec := poaiGenesisWith(t, "", `"pqbindConfig":{"blockTimestamp":0}`, sender)
	zero, tl := uint64(0), uint64(60)
	gspec.Config.PQAccountTime = &zero
	gspec.Config.PQBindTimelock, gspec.Config.PQRecoveryTimelock = &tl, &tl
	gspec.Config.PQInstance = common.Hash{0x31} // a blockchain id
	params.GetExtra(gspec.Config).UpgradeConfig.PQAccount = &extras.PQAccount{AccountTime: &zero, BindTimelock: &tl, RecoveryTimelock: &tl}
	gspec.Alloc[other] = types.Account{Balance: big.NewInt(1), Code: append([]byte{0xef, 0x01, 0x00}, make([]byte, 20)...)}

	ml, err := mldsa.GenerateKey(nil, mldsa.MLDSA65)
	require.NoError(t, err)
	prm := pqbind.Params{ChainID: gspec.Config.ChainID, Instance: gspec.Config.PQInstance, BindTimelock: &tl, RecoveryTimelock: &tl}
	pub := ml.PublicKey.Bytes()
	recovery := common.Hash{9}
	d := pqbind.BindDigest(prm, other, common.Hash(sha256sum(pub)), recovery, 0, poaiT0+1000)
	msig, err := ml.SignCtxDeterministic(d[:], pqbind.CtxMLDSA)
	require.NoError(t, err)
	ssig, err := crypto.Sign(d[:], secp2)
	require.NoError(t, err)
	ssig[64] += 27
	data, err := pqpre.Pack("bind", other, pub, [32]byte(recovery), uint64(0), poaiT0+1000, msig, ssig)
	require.NoError(t, err)
	_, _, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), 1, 10, func(i int, gen *BlockGen) {
		tx, err := types.SignTx(types.NewTransaction(gen.TxNonce(sender), pqbind.Address, new(big.Int), 1_000_000, big.NewInt(poaiGasPx), data),
			types.NewLondonSigner(gspec.Config.ChainID), secp)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	require.Equal(t, types.ReceiptStatusFailed, receipts[0][0].Status, "clause: an account with code cannot bind")
}
