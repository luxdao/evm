package evm

import (
	"context"
	"testing"

	"github.com/luxfi/evm/params"
	"github.com/luxfi/geth/common"
	"github.com/luxfi/ids"
	"github.com/luxfi/runtime"
	"github.com/stretchr/testify/require"
)

func pqCfg() *params.ChainConfig {
	c := params.Copy(params.TestChainConfig)
	account, tl := uint64(100), uint64(3600)
	c.PQAccountTime, c.PQBindTimelock, c.PQRecoveryTimelock = &account, &tl, &tl
	return c
}

// A schedule carried only by the genesis config is verified like one from upgrade.json.
func TestGenesisOnlyPQScheduleIsVerified(t *testing.T) {
	c := pqCfg()
	extra := params.GetExtra(c)
	require.NoError(t, applyPQInstance(context.Background(), c, extra))
	got := extra.PQAccount()
	require.NotNil(t, got, "clause the genesis schedule is mirrored into the upgrade config")
	require.EqualValues(t, 100, *got.AccountTime)
	require.EqualValues(t, 3600, *got.BindTimelock)
	require.Error(t, extra.Verify(), "clause an account fork with no pqbindConfig scheduled is refused")

	low := pqCfg()
	tl := uint64(1)
	low.PQBindTimelock = &tl
	lowExtra := params.GetExtra(low)
	require.NoError(t, applyPQInstance(context.Background(), low, lowExtra))
	require.Error(t, lowExtra.Verify(), "clause a timelock under the floor is refused")
}

// The salt is the blockchain id, and a scheduled binding precompile without it is refused at start.
func TestPQInstanceIsBlockchainID(t *testing.T) {
	id := ids.ID{7, 7, 7}
	ctx := runtime.WithContext(context.Background(), &runtime.Runtime{ChainID: id})
	c := pqCfg()
	require.NoError(t, applyPQInstance(ctx, c, params.GetExtra(c)))
	require.Equal(t, common.Hash(id), c.PQInstance)
}

func TestReplayGenesisRefusesPQSchedule(t *testing.T) {
	_, err := parseGenesis(context.Background(), []byte(`{"replay":true,"config":{"chainId":1,"pqAccountTime":5}}`), nil, "", "")
	require.Error(t, err)
	_, err = parseGenesis(context.Background(), []byte(`{"replay":true,"config":{"chainId":1}}`), nil, "", "")
	require.NoError(t, err)
}
