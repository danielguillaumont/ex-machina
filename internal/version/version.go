// Package version holds build metadata injected at link time.
//
// goreleaser sets these with -ldflags "-X ...". Local builds report "dev".
package version

import (
	"fmt"
	"runtime"
)

// Build metadata. Overridden at link time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a one-line human readable version string.
func String() string {
	return fmt.Sprintf("exmachina %s (commit %s, built %s, %s/%s)",
		Version, Commit, Date, runtime.GOOS, runtime.GOARCH)
}
