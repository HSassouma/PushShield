// Package version carries build metadata injected via -ldflags.
package version

import (
	"fmt"
	"runtime"
)

// Injected at build time with:
//
//	-X github.com/pushshield/pushshield/internal/version.Version=<semver>
//	-X github.com/pushshield/pushshield/internal/version.Commit=<sha>
//	-X github.com/pushshield/pushshield/internal/version.Date=<RFC3339>
var (
	Version = "0.0.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// GoVersion reports the toolchain used to build the binary.
func GoVersion() string { return runtime.Version() }

// Platform reports GOOS/GOARCH of the running binary.
func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

// String is the human-readable one-liner.
func String() string {
	return fmt.Sprintf("pushshield %s (commit %s, built %s, %s)", Version, Commit, Date, Platform())
}
