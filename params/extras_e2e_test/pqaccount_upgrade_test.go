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
		"pqAccount":{"accountTime":0,"ecrecoverTime":100,"bindTimelock":60,"recoveryTimelock":120}}`)
	var cfg extras.UpgradeConfig
	dec := json.NewDecoder(bytes.NewReader(good))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&cfg))
	require.Len(t, cfg.PrecompileUpgrades, 1)
	require.Equal(t, "pqbindConfig", cfg.PrecompileUpgrades[0].Config.Key())
	require.EqualValues(t, 60, *cfg.PQAccount.BindTimelock)
	require.EqualValues(t, 100, *cfg.PQAccount.EcrecoverTime)
	require.Nil(t, cfg.PQAccount.LegacyCutoffTime, "unset cutoff stays unset")

	typo := []byte(`{"pqAccount":{"acountTime":0}}`)
	dec = json.NewDecoder(bytes.NewReader(typo))
	dec.DisallowUnknownFields()
	require.Error(t, dec.Decode(&cfg), "a misspelled field must fail parsing, not silently disable the rule")
}

// A schedule that would strand accounts or leave a switch inert is refused when the
// chain config is verified, before any block is built.
func TestPQAccountScheduleVerify(t *testing.T) {
	load := func(body string) error {
		var up extras.UpgradeConfig
		require.NoError(t, json.Unmarshal([]byte(body), &up))
		c := &extras.ChainConfig{UpgradeConfig: up}
		return c.PQAccount().Verify(c)
	}
	const pre = `"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":100}}]`
	require.NoError(t, load(`{`+pre+`,"pqAccount":{"accountTime":100,"legacyCutoffTime":200,"ecrecoverTime":200,"bindTimelock":60,"recoveryTimelock":60}}`))
	require.NoError(t, load(`{"pqAccount":{}}`), "an empty schedule is off")
	require.NoError(t, load(`{`+pre+`,"pqAccount":{"bindTimelock":60,"recoveryTimelock":60}}`), "timelocks alone are valid")
	for name, body := range map[string]string{
		"timelock above ceiling":      `{` + pre + `,"pqAccount":{"accountTime":100,"bindTimelock":99999999999,"recoveryTimelock":60}}`,
		"timelocks only below floor":  `{` + pre + `,"pqAccount":{"bindTimelock":1,"recoveryTimelock":60}}`,
		"zero timelock":               `{` + pre + `,"pqAccount":{"accountTime":100,"bindTimelock":0,"recoveryTimelock":60}}`,
		"timelock below floor":        `{` + pre + `,"pqAccount":{"accountTime":100,"bindTimelock":59,"recoveryTimelock":60}}`,
		"timelocks unset":             `{` + pre + `,"pqAccount":{"accountTime":100}}`,
		"cutoff without account time": `{` + pre + `,"pqAccount":{"legacyCutoffTime":200,"bindTimelock":60,"recoveryTimelock":60}}`,
		"ecrecover without account":   `{` + pre + `,"pqAccount":{"ecrecoverTime":200,"bindTimelock":60,"recoveryTimelock":60}}`,
		"cutoff before account time":  `{` + pre + `,"pqAccount":{"accountTime":200,"legacyCutoffTime":100,"bindTimelock":60,"recoveryTimelock":60}}`,
		"no precompile scheduled":     `{"pqAccount":{"accountTime":100,"bindTimelock":60,"recoveryTimelock":60}}`,
		"precompile after account":    `{"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":300}}],"pqAccount":{"accountTime":100,"bindTimelock":60,"recoveryTimelock":60}}`,
	} {
		require.Error(t, load(body), "clause: %s must be refused", name)
	}
}

// The timelocks freeze at the earlier of the first pqbind activation and the
// account fork, including a schedule that sets timelocks and no times.
func TestPQTimelockFreezeTime(t *testing.T) {
	freeze := func(body string) *uint64 {
		var up extras.UpgradeConfig
		require.NoError(t, json.Unmarshal([]byte(body), &up))
		return (&extras.ChainConfig{UpgradeConfig: up}).PQTimelockFreeze()
	}
	require.EqualValues(t, 100, *freeze(`{"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":100}}],"pqAccount":{"accountTime":300,"bindTimelock":60,"recoveryTimelock":60}}`), "precompile first")
	require.EqualValues(t, 50, *freeze(`{"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":100}}],"pqAccount":{"accountTime":50,"bindTimelock":60,"recoveryTimelock":60}}`), "account fork first")
	require.EqualValues(t, 100, *freeze(`{"precompileUpgrades":[{"pqbindConfig":{"blockTimestamp":100}}],"pqAccount":{"bindTimelock":60,"recoveryTimelock":60}}`), "timelocks only")
	require.Nil(t, freeze(`{"pqAccount":{"bindTimelock":60,"recoveryTimelock":60}}`), "nothing scheduled, nothing frozen")
}
