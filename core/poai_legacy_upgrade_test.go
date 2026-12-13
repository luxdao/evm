// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//go:build !cevm

package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto"
	"github.com/luxfi/evm/consensus/dummy"
	"github.com/luxfi/evm/params"
	"github.com/luxfi/evm/params/extras"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
)

// Mainnet's upgrade.json activates aiMiningConfig with a timestamp and nothing else. The chain must boot
// with that entry in its schedule, mine across it, and take a later disable + full entry on top of it.

const poaiLegacyAt = poaiT0 + 25 // activates in the third block (block times are +10s)

func poaiLegacyChain(t *testing.T, entries string, blocks int) (*Genesis, []*types.Block, *BlockChain) {
	sender, _ := headPinFixtures()
	key, _ := crypto.HexToECDSA(senderHexKey)
	gspec := poaiGenesis(t, "", sender)

	// upgradeBytes as the VM decodes them: strict, into the chain config's UpgradeConfig.
	var u extras.UpgradeConfig
	dec := json.NewDecoder(bytes.NewReader([]byte(`{"precompileUpgrades":[` + entries + `]}`)))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&u))
	ex := params.GetExtra(gspec.Config)
	ex.UpgradeConfig = u
	require.NoError(t, ex.Verify())

	signer := types.NewLondonSigner(new(big.Int).SetUint64(poaiChain))
	_, chain, receipts, err := GenerateChainWithGenesis(gspec, dummy.NewCoinbaseFaker(), blocks, 10, func(i int, gen *BlockGen) {
		to := poaiAddr
		tx := types.NewTransaction(gen.TxNonce(sender), to, big.NewInt(0), 500_000, big.NewInt(poaiGasPx), []byte{0x07, 0, 0, 0, 1})
		tx, err := types.SignTx(tx, signer, key)
		require.NoError(t, err)
		gen.AddTx(tx)
	})
	require.NoError(t, err)
	require.Len(t, receipts, blocks)
	bc, err := createBlockChain(rawdb.NewMemoryDatabase(), headPinConfig(), gspec, common.Hash{})
	require.NoError(t, err)
	t.Cleanup(bc.Stop)
	for _, b := range chain {
		require.NoError(t, insertAccept(t, bc, b))
	}
	return gspec, chain, bc
}

func TestPoAILegacy_BareEntryBoots(t *testing.T) {
	_, chain, bc := poaiLegacyChain(t, fmt.Sprintf(`{"aiMiningConfig":{"blockTimestamp":%d}}`, poaiLegacyAt), 5)
	require.Greater(t, chain[len(chain)-1].Time(), uint64(poaiLegacyAt), "the head is past the entry")
	require.Equal(t, uint64(5), bc.CurrentBlock().Number.Uint64())
}

func TestPoAILegacy_BareThenDisableThenFull(t *testing.T) {
	disableAt, fullAt := uint64(poaiLegacyAt+10), uint64(poaiLegacyAt+11)
	entries := fmt.Sprintf(`{"aiMiningConfig":{"blockTimestamp":%d}},`, poaiLegacyAt) +
		fmt.Sprintf(`{"aiMiningConfig":{"blockTimestamp":%d,"disable":true}},`, disableAt) +
		`{"aiMiningConfig":` + aiBody(t, "native", fullAt) + `}`
	gspec, chain, bc := poaiLegacyChain(t, entries, 6)
	head := chain[len(chain)-1]
	require.Greater(t, head.Time(), fullAt, "the head is past the full entry")
	ex := params.GetExtra(gspec.Config)
	require.Contains(t, ex.EnabledStatefulPrecompiles(head.Time()), "aiMiningConfig")
	require.Equal(t, uint64(6), bc.CurrentBlock().Number.Uint64())
}

// Two enabled entries for one key are refused: the schedule must disable in between.
func TestPoAILegacy_BareThenFullWithoutDisableRefused(t *testing.T) {
	sender, _ := headPinFixtures()
	gspec := poaiGenesis(t, "", sender)
	var u extras.UpgradeConfig
	require.NoError(t, json.Unmarshal([]byte(`{"precompileUpgrades":[`+
		fmt.Sprintf(`{"aiMiningConfig":{"blockTimestamp":%d}},`, poaiLegacyAt)+
		`{"aiMiningConfig":`+aiBody(t, "native", poaiLegacyAt+11)+`}]}`), &u))
	ex := params.GetExtra(gspec.Config)
	ex.UpgradeConfig = u
	require.Error(t, ex.Verify())
}
