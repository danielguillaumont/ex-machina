package main

import (
	"errors"
	"fmt"
)

// Exit codes. See BUILD_PLAN.md §1.12.
const (
	exitOK       = 0 // no findings at or above --fail-on
	exitFindings = 1 // findings at or above --fail-on
	exitUsage    = 2 // usage or auth error
	exitPartial  = 3 // partial collection: some collectors failed
)

// exitError carries a process exit code alongside an error.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

// withCode wraps err so that run() exits with code.
func withCode(code int, err error) error {
	return &exitError{code: code, err: err}
}

// codeFor maps an error returned by a command to a process exit code.
// Errors without an explicit code are treated as usage errors.
func codeFor(err error) int {
	if err == nil {
		return exitOK
	}
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return exitUsage
}

// errNotImplemented is returned by commands whose milestone has not shipped.
func errNotImplemented(milestone string) error {
	return withCode(exitUsage, fmt.Errorf("not implemented yet (planned for %s)", milestone))
}
