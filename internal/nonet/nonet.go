// Package nonet keeps unit tests off the network (CLAUDE.md hard rule 4).
//
// Every package with tests has a TestMain that calls Run. Run replaces
// http.DefaultTransport with a transport that refuses every dial, records
// it, and fails the test run. A transport cloned from it, as
// graphhttp.LiveTransport does, refuses too.
//
// This covers code that uses the default HTTP client or transport. It does
// not cover a transport built from scratch or a raw net.Dial. On Linux, CI
// also runs the tests in a network namespace with no interface but loopback
// (scripts/offline-test.sh), which catches those.
//
// Only test files import this package; internal/repocheck checks that.
package nonet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
)

// ErrDial is the error every refused dial returns.
var ErrDial = errors.New("nonet: unit tests must not use the network; use replay mode")

var (
	mu       sync.Mutex
	attempts []string
)

func refuse(_ context.Context, network, addr string) (net.Conn, error) {
	mu.Lock()
	attempts = append(attempts, network+" "+addr)
	mu.Unlock()
	return nil, fmt.Errorf("%w (dial %s %s)", ErrDial, network, addr)
}

// Transport returns an *http.Transport that refuses every dial, including
// through a proxy. It stays an *http.Transport so code that clones
// http.DefaultTransport keeps working, and the clone refuses too.
func Transport() *http.Transport {
	return &http.Transport{
		Proxy:          nil,
		DialContext:    refuse,
		DialTLSContext: refuse,
	}
}

// Install replaces http.DefaultTransport with Transport. Run calls it.
func Install() {
	http.DefaultTransport = Transport()
}

// Attempts returns the dials refused so far, as "network address".
func Attempts() []string {
	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), attempts...)
}

// Run installs the guard, runs the tests and returns the exit code for
// os.Exit. A refused dial fails the run, even when the test that made it
// ignored the error:
//
//	func TestMain(m *testing.M) { os.Exit(nonet.Run(m)) }
func Run(m *testing.M) int {
	Install()
	code := m.Run()
	return report(code, os.Stderr)
}

func report(code int, w io.Writer) int {
	a := Attempts()
	if len(a) == 0 {
		return code
	}
	_, _ = fmt.Fprintf(w, "FAIL: %d network dial(s) in unit tests; use replay mode or an httptest server's own client:\n", len(a))
	for _, s := range a {
		_, _ = fmt.Fprintf(w, "\t%s\n", s)
	}
	if code == 0 {
		code = 1
	}
	return code
}
