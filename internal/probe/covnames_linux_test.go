// SPDX-License-Identifier: GPL-3.0-or-later

package probe

import (
	"testing"

	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

func TestCovNames(t *testing.T) {
	if wireCovLen != len(wire.CovNames) {
		t.Fatalf("the probe has %d coverage counters, wire.CovNames names %d", wireCovLen, len(wire.CovNames))
	}
}
