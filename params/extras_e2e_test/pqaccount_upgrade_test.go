package extras_e2e_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/evm/params/extras"
	_ "github.com/luxfi/evm/precompile/registry"
)

// The flat upgrade.json form activates the binding precompile and schedules the
// migration; the strict decoder used by the VM must accept it and refuse typos.
func TestPQAccountUpgradeFlatFormStrictDecode(t *testing.T) {
	good := []byte(`{"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":0}}],
		"pqAccount":{"accountTime":0,"bindTimelock":5,"recoveryTimelock":10}}`)
	var cfg extras.UpgradeConfig
	dec := json.NewDecoder(bytes.NewReader(good))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&cfg))
	require.Len(t, cfg.PrecompileUpgrades, 1)
	require.Equal(t, "pqbindConfig", cfg.PrecompileUpgrades[0].Config.Key())
	require.EqualValues(t, 5, *cfg.PQAccount.BindTimelock)
	require.Nil(t, cfg.PQAccount.LegacyCutoffTime, "unset cutoff stays unset")

	typo := []byte(`{"pqAccount":{"acountTime":0}}`)
	dec = json.NewDecoder(bytes.NewReader(typo))
	dec.DisallowUnknownFields()
	require.Error(t, dec.Decode(&cfg), "a misspelled field must fail parsing, not silently disable the rule")
}
