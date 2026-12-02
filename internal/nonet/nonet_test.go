package nonet

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(Run(m)) }

// takeAttempts returns and clears the refused dials, so a test that makes
// one on purpose does not fail the run.
func takeAttempts() []string {
	mu.Lock()
	defer mu.Unlock()
	a := attempts
	attempts = nil
	return a
}

// loopback is a listener the test owns. Requests aim at it, so even with
// the guard removed nothing leaves this machine. It counts connections.
func loopback(t *testing.T) (addr string, accepted *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted = &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().String(), accepted
}

// The guard catches a request through the default client, and through a
// clone of the default transport (what graphhttp.LiveTransport does).
func TestGuardCatchesARequest(t *testing.T) {
	addr, accepted := loopback(t)
	clone := http.DefaultTransport.(*http.Transport).Clone()
	for name, c := range map[string]*http.Client{
		"default client":             http.DefaultClient,
		"clone of default transport": {Transport: clone},
	} {
		_ = takeAttempts()
		resp, err := c.Get("http://" + addr + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrDial) {
			t.Errorf("%s: err = %v, want ErrDial", name, err)
		}
		if got := takeAttempts(); len(got) != 1 || got[0] != "tcp "+addr {
			t.Errorf("%s: recorded %q, want [tcp %s]", name, got, addr)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the listener accepted %d connections; the guard let them through", n)
	}
}

// helperEnv makes TestHelperDialsAndIgnoresTheError run in a child process.
const helperEnv = "NONET_TEST_HELPER_ADDR"

// TestHelperDialsAndIgnoresTheError is the child process for
// TestGuardFailsTheRun. It makes a request and ignores the error, as a
// careless test might. Run must still fail.
func TestHelperDialsAndIgnoresTheError(t *testing.T) {
	addr := os.Getenv(helperEnv)
	if addr == "" {
		t.Skip("child process for TestGuardFailsTheRun")
	}
	if resp, err := http.Get("http://" + addr + "/"); err == nil {
		_ = resp.Body.Close()
	}
}

// A test that dials fails the whole run, even when every test passes.
func TestGuardFailsTheRun(t *testing.T) {
	if os.Getenv(helperEnv) != "" {
		t.Skip("in the child process")
	}
	addr, accepted := loopback(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperDialsAndIgnoresTheError$", "-test.count=1")
	cmd.Env = append(os.Environ(), helperEnv+"="+addr)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() == 0 {
		t.Fatalf("the run passed (err %v); output:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "network dial(s) in unit tests") || !strings.Contains(out.String(), addr) {
		t.Errorf("the failure does not name the dial; output:\n%s", out.String())
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the listener accepted %d connections", n)
	}
}

func TestReportKeepsAFailingCode(t *testing.T) {
	_ = takeAttempts()
	var w bytes.Buffer
	if got := report(3, &w); got != 3 || w.Len() != 0 {
		t.Errorf("no dials: code %d, output %q", got, w.String())
	}
	_, _ = refuse(t.Context(), "tcp", "192.0.2.1:443")
	if got := report(0, &w); got != 1 {
		t.Errorf("a dial: code %d, want 1", got)
	}
	if got := report(2, &w); got != 2 {
		t.Errorf("a dial with failing tests: code %d, want 2", got)
	}
	_ = takeAttempts()
}
