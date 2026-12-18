// Copyright (C) 2019-2025, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// warptest exposes common functionality for testing the warp package.
package warptest

import (
	"time"

	"lux.network/evm/plugin/evm/validators/interfaces"
	stateinterfaces "lux.network/evm/plugin/evm/validators/state/interfaces"
	"lux.network/ids"
)

var _ interfaces.ValidatorReader = (*NoOpValidatorReader)(nil)

type NoOpValidatorReader struct{}

func (NoOpValidatorReader) GetValidatorAndUptime(ids.ID) (stateinterfaces.Validator, time.Duration, time.Time, error) {
	return stateinterfaces.Validator{}, 0, time.Time{}, nil
}
