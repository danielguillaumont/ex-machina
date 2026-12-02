// Package version holds build metadata injected at link time.
//
// goreleaser sets these with -ldflags "-X ...". Local builds report "dev".
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Build metadata. Overridden at link time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// A build without ldflags reports the module version from the build info
// when there is one: "go install ...@v1.2.3" gives 1.2.3, and a build from a
// clean checkout a pseudo-version for its commit.
func init() {
	if Version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		Version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

// Release reports whether Version names one build of the code: not "dev",
// and not a build of a checkout with uncommitted changes ("+dirty"), whose
// code can change without its version changing.
func Release() bool {
	return Version != "dev" && Version != "" && !strings.Contains(Version, "dirty")
}

// String returns a one-line human readable version string.
func String() string {
	return fmt.Sprintf("exmachina %s (commit %s, built %s, %s/%s)",
		Version, Commit, Date, runtime.GOOS, runtime.GOARCH)
}
