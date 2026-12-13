package core

import (
	"encoding/json"
	"github.com/luxfi/evm/params/extras"
	_ "github.com/luxfi/evm/precompile/registry"
	"github.com/luxfi/ids"
	"github.com/luxfi/runtime"
	"math/big"
	"testing"

	"github.com/luxfi/evm/params"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/geth/core/rawdb"
	"github.com/luxfi/geth/core/types"
	ethparams "github.com/luxfi/geth/params"
	"github.com/luxfi/geth/trie"
	"github.com/luxfi/geth/triedb"
	"github.com/stretchr/testify/require"
)

func pqGenesis() *Genesis {
	config := params.Copy(params.TestChainConfig)
	return &Genesis{
		Config:   config,
		Alloc:    types.GenesisAlloc{{1}: {Balance: big.NewInt(1)}},
		GasLimit: params.GetExtra(config).FeeConfig.GasLimit.Uint64(),
	}
}

// A changed PQ fork time stops startup even when an unrelated fork conflict, which
// CheckCompatible reports first and a restart tolerates, is present too.
func TestPQScheduleChangeRefusesToStart(t *testing.T) {
	account := uint64(50)
	g := pqGenesis()
	g.Config.PQAccountTime = &account
	db := rawdb.NewMemoryDatabase()
	tdb := triedb.NewDatabase(db, triedb.HashDefaults)
	genesisBlock := g.MustCommit(db, tdb)
	_, _, err := SetupGenesisBlock(db, tdb, g, genesisBlock.Hash(), false)
	require.NoError(t, err)

	head := types.NewBlock(&types.Header{ParentHash: common.Hash{1}, Number: big.NewInt(100), GasLimit: 8_000_000, Time: 100},
		nil, nil, trie.NewStackTrie(nil))
	rawdb.WriteBlock(db, head)
	_, _, err = SetupGenesisBlock(db, tdb, g, head.Hash(), false)
	require.NoError(t, err, "an unchanged schedule starts")

	later := uint64(300)
	moved := pqGenesis()
	moved.Config.PQAccountTime = &later
	_, _, err = SetupGenesisBlock(db, tdb, moved, head.Hash(), false)
	var ce *ethparams.ConfigCompatError
	require.ErrorAs(t, err, &ce, "clause a PQ fork time moved after activation")
	require.Equal(t, "PQAccount fork timestamp", ce.What)

	masked := pqGenesis()
	masked.Config.PQAccountTime = &later
	masked.Config.MuirGlacierBlock = nil
	_, _, err = SetupGenesisBlock(db, tdb, masked, head.Hash(), false)
	require.ErrorAs(t, err, &ce, "clause the PQ change is not hidden by another fork conflict")
	require.Equal(t, "PQAccount fork timestamp", ce.What)
}

// A chain config opened from a database (no genesis file) takes the blockchain id from the
// runtime, and one that schedules the binding precompile without an id is refused at load.
func TestBindPQInstanceAtLoad(t *testing.T) {
	c := params.Copy(params.TestChainConfig)
	id := ids.ID{5}
	require.NoError(t, bindPQInstance(c, &runtime.Runtime{ChainID: id}))
	require.Equal(t, common.Hash(id), c.PQInstance)

	var up extras.UpgradeConfig
	require.NoError(t, json.Unmarshal([]byte(`{"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":100}}]}`), &up))
	s := params.Copy(params.TestChainConfig)
	params.GetExtra(s).UpgradeConfig.PrecompileUpgrades = up.PrecompileUpgrades
	require.Error(t, bindPQInstance(s, nil), "clause scheduled binding, no blockchain id")
	require.Error(t, bindPQInstance(s, &runtime.Runtime{}), "clause scheduled binding, empty blockchain id")
	require.NoError(t, bindPQInstance(params.Copy(params.TestChainConfig), nil), "clause no binding scheduled: nothing to bind")
}
