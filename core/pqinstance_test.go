package core

import (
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

func pqGenesis(balance int64) *Genesis {
	config := params.Copy(params.TestChainConfig)
	return &Genesis{
		Config:   config,
		Alloc:    types.GenesisAlloc{{1}: {Balance: big.NewInt(balance)}},
		GasLimit: params.GetExtra(config).FeeConfig.GasLimit.Uint64(),
	}
}

// The binding salt is the stored block 0, whatever genesis file the node was started with.
func TestPQInstanceIsStoredBlockZero(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	tdb := triedb.NewDatabase(db, triedb.HashDefaults)
	stored := pqGenesis(1).MustCommit(db, tdb)
	other := pqGenesis(2)
	require.NotEqual(t, stored.Hash(), other.ToBlock().Hash(), "the two genesis files differ")

	cfg, hash, err := SetupGenesisBlock(db, tdb, other, common.Hash{}, false)
	require.NoError(t, err)
	require.Equal(t, stored.Hash(), hash)
	require.Equal(t, stored.Hash(), cfg.PQInstance, "salt follows the stored chain, not the file")

	cfg, _, err = SetupGenesisBlock(db, tdb, nil, common.Hash{}, false)
	require.NoError(t, err)
	require.Equal(t, stored.Hash(), cfg.PQInstance, "salt is set when no genesis file is given")

	fresh := rawdb.NewMemoryDatabase()
	g := pqGenesis(3)
	cfg, _, err = SetupGenesisBlock(fresh, triedb.NewDatabase(fresh, triedb.HashDefaults), g, common.Hash{}, false)
	require.NoError(t, err)
	require.Equal(t, g.ToBlock().Hash(), cfg.PQInstance, "fresh chain: salt is the block 0 just written")
}

// A timelock changed after the schedule took effect stops startup.
func TestPQTimelockChangeRefusesToStart(t *testing.T) {
	set := func(c *ethparams.ChainConfig, bind uint64) {
		a, r, fork := uint64(50), uint64(3600), uint64(50)
		c.PQAccountTime, c.PQTimelockTime, c.PQBindTimelock, c.PQRecoveryTimelock = &a, &fork, &bind, &r
	}
	g := pqGenesis(1)
	set(g.Config, 3600)
	db := rawdb.NewMemoryDatabase()
	tdb := triedb.NewDatabase(db, triedb.HashDefaults)
	genesisBlock := g.MustCommit(db, tdb)
	_, _, err := SetupGenesisBlock(db, tdb, g, genesisBlock.Hash(), false)
	require.NoError(t, err)

	head := types.NewBlock(&types.Header{ParentHash: common.Hash{1}, Number: big.NewInt(100), GasLimit: 8_000_000, Time: 100},
		nil, nil, trie.NewStackTrie(nil))
	rawdb.WriteBlock(db, head)

	_, _, err = SetupGenesisBlock(db, tdb, g, head.Hash(), false)
	require.NoError(t, err, "unchanged timelocks start")

	changed := pqGenesis(1)
	set(changed.Config, 60)
	_, _, err = SetupGenesisBlock(db, tdb, changed, head.Hash(), false)
	var ce *ethparams.ConfigCompatError
	require.ErrorAs(t, err, &ce)
	require.Equal(t, ethparams.PQTimelocksFrozen, ce.What)
}
