// Copyright (C) 2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package extras_e2e_test

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/evm/commontype"
	"github.com/luxfi/evm/params/extras"
	_ "github.com/luxfi/evm/precompile/registry"
	"github.com/luxfi/upgrade"
)

// The upgrade.json files luxfi/genesis ships for each live network, decoded exactly as the C-chain VM
// decodes its upgradeBytes (strict: unknown fields refused) and then verified as the host verifies a
// chain config (monotonic timestamps, enable/disable alternation, per-module Verify).

var (
	//go:embed testdata/live-mainnet-upgrade.json
	liveMainnetUpgrade []byte
	//go:embed testdata/live-testnet-upgrade.json
	liveTestnetUpgrade []byte
	//go:embed testdata/live-devnet-upgrade.json
	liveDevnetUpgrade []byte
)

func hostDecodeAndVerify(t *testing.T, raw []byte) extras.UpgradeConfig {
	t.Helper()
	var u extras.UpgradeConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(&u), "strict decode of upgradeBytes")
	c := &extras.ChainConfig{}
	c.UpgradeConfig = u
	c.FeeConfig = commontype.ValidTestFeeConfig
	c.NetworkUpgrades.SetDefaults(upgrade.Config{})
	if u.NetworkUpgradeOverrides != nil {
		c.NetworkUpgrades.Override(u.NetworkUpgradeOverrides)
	}
	require.NoError(t, c.Verify(), "verifyPrecompileUpgrades and module configs")
	return u
}

func TestLiveUpgradeJSON_BootsOnTheHostPath(t *testing.T) {
	for name, raw := range map[string][]byte{"mainnet": liveMainnetUpgrade, "testnet": liveTestnetUpgrade, "devnet": liveDevnetUpgrade} {
		t.Run(name, func(t *testing.T) {
			u := hostDecodeAndVerify(t, raw)
			require.NotEmpty(t, u.PrecompileUpgrades)
		})
	}
}

// Mainnet's file carries the bare, flag-day-era aiMiningConfig entry: only a timestamp.
func TestLiveUpgradeJSON_MainnetBareAIEntry(t *testing.T) {
	u := hostDecodeAndVerify(t, liveMainnetUpgrade)
	var found bool
	for _, p := range u.PrecompileUpgrades {
		if p.Key() == "aiMiningConfig" {
			found = true
			require.Equal(t, uint64(1766708400), *p.Timestamp())
		}
	}
	require.True(t, found)
}
