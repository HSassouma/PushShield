//go:build !windows

package perf

import "os"

// startPeakSampler reports false on platforms where this harness does not
// measure peak RSS, instead of inventing a number.
func startPeakSampler(p *os.Process) func() (uint64, bool) {
	return func() (uint64, bool) { return 0, false }
}
