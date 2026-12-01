// Command exmachina shows who can turn the Intune / Entra management plane into
// a weapon, how many devices each identity can destroy, and every way the
// Multi Admin Approval second key can be forged.
//
// Session 1 is read-only: no command in this binary writes to a tenant.
package main

import (
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
