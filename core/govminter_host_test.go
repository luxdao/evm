// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	_ "embed"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/luxfi/crypto"
	cryptocommon "github.com/luxfi/crypto/common"
	"github.com/luxfi/evm/consensus/dummy"
	"github.com/luxfi/geth/accounts/abi"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
	"github.com/stretchr/testify/require"
)

// GovMinter (luxfi/standard v1.16.4) on the real host: depositCollateral mints Gov 1:1 for an
// 18-decimal collateral, and withdrawCollateral is refused until MIN_COLLATERAL_HOLD = 1 day
// after the deposit, then burns Gov and returns the collateral. Collateral and Gov are minimal
// ERC-20 mocks (Gov: mint restricted to the minter, burnFrom spends allowance).

var (
	//go:embed testdata/govminter-v1.16.4.hex
	govMinterHex string
	//go:embed testdata/mocklux.hex
	mockLuxHex string
	//go:embed testdata/mockgov.hex
	mockGovHex string
)

func TestGovMinterHost_DepositWithdrawHold(t *testing.T) {
	dec := func(h string) []byte {
		b, err := hex.DecodeString(strings.TrimSpace(h))
		require.NoError(t, err)
		return b
	}
	sender, _ := headPinFixtures()
	key, _ := crypto.HexToECDSA(senderHexKey)
	at := func(nonce uint64) common.Address {
		return common.Address(crypto.CreateAddress(cryptocommon.Address(sender), nonce))
	}
	lux, gov, minter := at(0), at(1), at(2)

	addrTy, _ := abi.NewType("address", "", nil)
	u256, _ := abi.NewType("uint256", "", nil)
	pack := func(sig string, ts []abi.Type, vals ...any) []byte {
		args := make(abi.Arguments, len(ts))
		for i, ty := range ts {
			args[i] = abi.Argument{Type: ty}
		}
		b, err := args.Pack(vals...)
		require.NoError(t, err)
		return append(crypto.Keccak256([]byte(sig))[:4], b...)
	}
	ctor := func(ts []abi.Type, vals ...any) []byte {
		args := make(abi.Arguments, len(ts))
		for i, ty := range ts {
			args[i] = abi.Argument{Type: ty}
		}
		b, err := args.Pack(vals...)
		require.NoError(t, err)
		return b
	}
	e18 := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

	type step struct {
		to    *common.Address // nil: contract creation
		data  []byte
		later bool // a day and a second after the previous block
		ok    bool
	}
	zero := common.Address{}
	steps := []step{
		{nil, dec(mockLuxHex), false, true},                                              // nonce 0
		{nil, append(dec(mockGovHex), ctor([]abi.Type{addrTy}, minter)...), false, true}, // nonce 1
		{nil, append(dec(govMinterHex), ctor([]abi.Type{addrTy, addrTy, addrTy, addrTy, addrTy, addrTy},
			gov, lux, sender, sender, sender, zero)...), false, true}, // nonce 2
		{&lux, pack("mint(address,uint256)", []abi.Type{addrTy, u256}, sender, e18(1000)), false, true},
		{&lux, pack("approve(address,uint256)", []abi.Type{addrTy, u256}, minter, e18(1000)), false, true},
		{&minter, pack("depositCollateral(uint256)", []abi.Type{u256}, e18(100)), false, true},
		{&minter, pack("withdrawCollateral(uint256)", []abi.Type{u256}, e18(40)), false, false}, // inside the hold: CollateralLocked
		{&gov, pack("approve(address,uint256)", []abi.Type{addrTy, u256}, minter, e18(100)), false, true},
		{&minter, pack("withdrawCollateral(uint256)", []abi.Type{u256}, e18(40)), true, true},   // after the hold
		{&minter, pack("withdrawCollateral(uint256)", []abi.Type{u256}, e18(61)), false, false}, // more than the 60 left
	}
	gspec := poaiGenesis(t, "", sender)
	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), len(steps), 10, func(i int, gen *BlockGen) {
		st := steps[i]
		if st.later {
			gen.OffsetTime(24*3600 + 1)
		}
		var tx *types.Transaction
		if st.to == nil {
			tx = types.NewContractCreation(gen.TxNonce(sender), big.NewInt(0), 6_000_000, big.NewInt(poaiGasPx), st.data)
		} else {
			tx = types.NewTransaction(gen.TxNonce(sender), *st.to, big.NewInt(0), 2_000_000, big.NewInt(poaiGasPx), st.data)
		}
		tx, err := types.SignTx(tx, signer, key)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	for i, st := range steps {
		require.Equal(t, st.ok, receipts[i][0].Status == types.ReceiptStatusSuccessful, "step %d", i)
	}

	bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	balance := func(token common.Address) *big.Int {
		return new(big.Int).SetBytes(poaiStaticCall(t, bc, sender, token, pack("balanceOf(address)", []abi.Type{addrTy}, sender)))
	}
	require.Equal(t, e18(60), balance(gov), "100 Gov minted, 40 burned")
	require.Equal(t, e18(940), balance(lux), "1000 - 100 deposited + 40 returned")
	require.Equal(t, e18(60), balance2(t, bc, sender, lux, minter), "60 collateral still held")
}

func balance2(t *testing.T, bc *BlockChain, from, token, holder common.Address) *big.Int {
	addrTy, _ := abi.NewType("address", "", nil)
	b, err := abi.Arguments{{Type: addrTy}}.Pack(holder)
	require.NoError(t, err)
	return new(big.Int).SetBytes(poaiStaticCall(t, bc, from, token, append(crypto.Keccak256([]byte("balanceOf(address)"))[:4], b...)))
}
