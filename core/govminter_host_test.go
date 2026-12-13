// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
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

// GovMinter (luxfi/standard v1.16.5) on the real host: depositCollateral mints Gov 1:1 for an
// 18-decimal collateral, and withdrawCollateral is refused until MIN_COLLATERAL_HOLD = 1 day
// after the deposit, then burns Gov and returns the collateral. Collateral and Gov are minimal
// ERC-20 mocks (Gov: mint restricted to the minter, burnFrom spends allowance).

var (
	//go:embed testdata/govminter-v1.16.5.hex
	govMinterHex string
	//go:embed testdata/mocklux.hex
	mockLuxHex string
	//go:embed testdata/mockgov.hex
	mockGovHex string
	// The 36962 genesis state of hanzoai/contracts genesis-v1.16 (sha256 prefix 9a49050b): every system
	// contract with its code and storage, as the chain starts.
	//go:embed testdata/hanzo-genesis-state-36962.json
	genesisState36962 string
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

// The daily mint cap bounds NET issuance: a burn frees its own room under the cap, and the first action of a
// new day (here a burn) opens that day's counters before it is credited, so the credit lands on the day it
// happens in. Day 1 mints the whole 10,000 Gov allowance; day 2 burns 6,000 first and can then mint 16,000.
func TestGovMinterHost_NetIssuanceCapAcrossMidnight(t *testing.T) {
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
	dep := func(n *big.Int) []byte { return pack("depositCollateral(uint256)", []abi.Type{u256}, n) }
	wd := func(n *big.Int) []byte { return pack("withdrawCollateral(uint256)", []abi.Type{u256}, n) }

	type step struct {
		name  string
		to    *common.Address // nil: contract creation
		data  []byte
		later bool // a day and a second after the previous block
		ok    bool
	}
	zero := common.Address{}
	steps := []step{
		{"deploy LUX", nil, dec(mockLuxHex), false, true},
		{"deploy Gov", nil, append(dec(mockGovHex), ctor([]abi.Type{addrTy}, minter)...), false, true},
		{"deploy GovMinter", nil, append(dec(govMinterHex), ctor([]abi.Type{addrTy, addrTy, addrTy, addrTy, addrTy, addrTy},
			gov, lux, sender, sender, sender, zero)...), false, true},
		{"mint LUX", &lux, pack("mint(address,uint256)", []abi.Type{addrTy, u256}, sender, e18(30000)), false, true},
		{"approve LUX", &lux, pack("approve(address,uint256)", []abi.Type{addrTy, u256}, minter, e18(30000)), false, true},
		{"day 1: mint the whole 10,000 allowance", &minter, dep(e18(10000)), false, true},
		{"day 1: one more is over the cap", &minter, dep(e18(1)), false, false},
		{"approve Gov for the burn", &gov, pack("approve(address,uint256)", []abi.Type{addrTy, u256}, minter, e18(6000)), false, true},
		{"day 2: first action burns 6,000", &minter, wd(e18(6000)), true, true},
		{"day 2: 16,000 fits under cap + burned", &minter, dep(e18(16000)), false, true},
		{"day 2: one more is over", &minter, dep(e18(1)), false, false},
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
		require.Equal(t, st.ok, receipts[i][0].Status == types.ReceiptStatusSuccessful, "step %d: %s", i, st.name)
	}
	bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	word := func(sig string) *big.Int {
		return new(big.Int).SetBytes(poaiStaticCall(t, bc, sender, minter, crypto.Keccak256([]byte(sig))[:4]))
	}
	require.Equal(t, e18(6000), word("capBurned()"), "day 2's burn is credited to day 2")
	require.Equal(t, e18(16000), word("capMinted()"))
	require.Equal(t, e18(10000), word("capSupply()"), "day 2's snapshot is the pre-burn supply")
	require.Zero(t, word("mintCapRemaining()").Sign(), "10,000 cap + 6,000 burned - 16,000 minted")
	require.Equal(t, e18(20000), balance2(t, bc, sender, gov, sender), "10,000 - 6,000 + 16,000")
}

// The same net-issuance cycle against the GovMinter, Gov (SI) and collateral (WAI) exactly as the 36962 genesis
// state carries them: the real code, constructor immutables and storage. The collateral is wrapped native, so
// the user wraps AI first; the burn path needs SI to accept this GovMinter as minter and burner.
func TestGovMinterHost_FromGenesisState36962(t *testing.T) {
	var state map[string]struct {
		Nonce   string            `json:"nonce"`
		Balance string            `json:"balance"`
		Code    string            `json:"code"`
		Storage map[string]string `json:"storage"`
	}
	require.NoError(t, json.Unmarshal([]byte(genesisState36962), &state))

	sender, _ := headPinFixtures()
	key, _ := crypto.HexToECDSA(senderHexKey)
	gspec := poaiGenesis(t, "", sender)
	for a, acc := range state {
		code, err := hex.DecodeString(strings.TrimPrefix(acc.Code, "0x"))
		require.NoError(t, err)
		storage := map[common.Hash]common.Hash{}
		for k, v := range acc.Storage {
			storage[common.HexToHash(k)] = common.HexToHash(v)
		}
		gspec.Alloc[common.HexToAddress(a)] = types.Account{Code: code, Storage: storage, Nonce: new(big.Int).SetBytes(common.FromHex(acc.Nonce)).Uint64(), Balance: new(big.Int)}
	}
	minter := common.HexToAddress("0x65ab6AB13aA15cF5F6bE54C8659ae458B00FC82F")
	gov := common.HexToAddress("0xEeC3Aa8Ab4656E06E1bd0824C2E2D33929973709") // SI
	wai := common.HexToAddress("0x0167D15BA5fAfB7138047963aE17baDA3B4A0a06")
	ether := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }
	gspec.Alloc[sender] = types.Account{Balance: ether(100_000)}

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
	dep := func(n *big.Int) []byte { return pack("depositCollateral(uint256)", []abi.Type{u256}, n) }
	wd := func(n *big.Int) []byte { return pack("withdrawCollateral(uint256)", []abi.Type{u256}, n) }
	type step struct {
		name  string
		to    common.Address
		value *big.Int
		data  []byte
		later bool
		ok    bool
	}
	approve := func(n *big.Int) []byte { return pack("approve(address,uint256)", []abi.Type{addrTy, u256}, minter, n) }
	steps := []step{
		{"wrap 30,000 AI", wai, ether(30000), crypto.Keccak256([]byte("deposit()"))[:4], false, true},
		{"approve WAI", wai, new(big.Int), approve(ether(30000)), false, true},
		{"day 1: mint the whole 10,000 allowance", minter, new(big.Int), dep(ether(10000)), false, true},
		{"day 1: one more is over the cap", minter, new(big.Int), dep(ether(1)), false, false},
		{"approve SI for the burn", gov, new(big.Int), approve(ether(6000)), false, true},
		{"day 2: first action burns 6,000", minter, new(big.Int), wd(ether(6000)), true, true},
		{"day 2: 16,000 fits under cap + burned", minter, new(big.Int), dep(ether(16000)), false, true},
		{"day 2: one more is over", minter, new(big.Int), dep(ether(1)), false, false},
	}
	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), len(steps), 10, func(i int, gen *BlockGen) {
		st := steps[i]
		if st.later {
			gen.OffsetTime(24*3600 + 1)
		}
		tx := types.NewTransaction(gen.TxNonce(sender), st.to, st.value, 2_000_000, big.NewInt(poaiGasPx), st.data)
		tx, err := types.SignTx(tx, signer, key)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	for i, st := range steps {
		require.Equal(t, st.ok, receipts[i][0].Status == types.ReceiptStatusSuccessful, "step %d: %s", i, st.name)
	}
	bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	defer bc.Stop()
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	word := func(sig string) *big.Int {
		return new(big.Int).SetBytes(poaiStaticCall(t, bc, sender, minter, crypto.Keccak256([]byte(sig))[:4]))
	}
	require.Equal(t, ether(6000), word("capBurned()"))
	require.Equal(t, ether(16000), word("capMinted()"))
	require.Zero(t, word("mintCapRemaining()").Sign())
	require.Equal(t, ether(20000), balance2(t, bc, sender, gov, sender), "10,000 - 6,000 + 16,000 SI")
}
