package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/auth"
)

func newAuthCmd(opts *globalOptions) *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Inspect the identity Ex Machina runs as",
	}
	var asJSON bool
	check := &cobra.Command{
		Use:   "check",
		Short: "Show who you are and which permissions your token holds; warn on write permissions",
		Long: `Get a Microsoft Graph token with the selected --auth mode, decode it, and list
its permissions. Ex Machina needs read permissions only. Any permission that is
not provably read-only is flagged, and the command exits with code 1.

No Graph call is made: the check only decodes the token.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ts, err := opts.tokenSource(opts)
			if err != nil {
				return withCode(exitUsage, err)
			}
			tok, err := ts.Token(cmd.Context())
			if err != nil {
				return withCode(exitUsage, err)
			}
			a, err := auth.SelfAudit(tok)
			if err != nil {
				return withCode(exitUsage, err)
			}
			if asJSON {
				enc := json.NewEncoder(opts.stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(a); err != nil {
					return err
				}
			} else if err := printAudit(opts.stdout, a); err != nil {
				return err
			}
			if !a.GraphToken {
				return withCode(exitUsage, errors.New("token audience is not Microsoft Graph"))
			}
			if a.HasWrite() {
				return withCode(exitFindings, nil)
			}
			return nil
		},
	}
	check.Flags().BoolVar(&asJSON, "json", false, "print the audit as JSON")
	authCmd.AddCommand(check)
	return authCmd
}

func printAudit(w io.Writer, a auth.Audit) error {
	kind := "delegated (signed-in user)"
	if a.AppOnly {
		kind = "app-only"
	}
	p := &errWriter{w: w}
	p.printf("Principal:   %s\n", a.Principal)
	p.printf("Token type:  %s\n", kind)
	p.printf("Tenant:      %s\n", a.TenantID)
	p.printf("Permissions: %d\n", len(a.Permissions))
	write := make(map[string]bool, len(a.WritePermissions))
	for _, w := range a.WritePermissions {
		write[w] = true
	}
	for _, perm := range a.Permissions {
		label := "read "
		if write[perm] {
			label = "WRITE"
		}
		p.printf("  %s  %s\n", label, perm)
	}
	if a.HasWrite() {
		p.printf("\nWARNING: this token holds %d permission(s) that can write. Ex Machina only\n", len(a.WritePermissions))
		p.printf("needs read access. A leaked token for this identity is a weapon. Analysis\n")
		p.printf("reports this as EXM-R-008. See docs/permissions.md for the read-only set.\n")
	} else {
		p.printf("\nOK: every permission is read-only.\n")
	}
	return p.err
}

// errWriter remembers the first write error so printing code stays readable.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}
