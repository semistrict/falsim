// SPDX-License-Identifier: MIT

// Package autocov automatically bridges Go `-cover` basic-block counters into
// Falsum's `/dev/falsum-cov` shared coverage region at process startup.
//
// Add a single blank import to any Go service main package and build with
// `go build -cover -covermode=atomic -coverpkg=./...`:
//
//	import _ "github.com/semistrict/falsum/sdk/go/autocov"
//
// Outside Falsum (no `/dev/falsum-cov`) or when built without
// `-cover -covermode=atomic`, init is a zero-cost no-op. Set
// FALSUM_GO_COV_INTERVAL_MS to override the default 25ms counter flush period.
package autocov

import (
	"os"
	"strconv"
	"time"

	falsum "github.com/semistrict/falsum/sdk/go"
)

func init() {
	interval := 25 * time.Millisecond
	if raw := os.Getenv("FALSUM_GO_COV_INTERVAL_MS"); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			interval = time.Duration(ms) * time.Millisecond
		}
	}
	_ = falsum.StartCoverage(interval)
}
