package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/version"
)

// Command constructors. Each later milestone replaces a stub body with the real
// implementation; the command tree and flags are fixed here so that the CLI
// surface in BUILD_PLAN.md §1.12 is visible from M0.

func newDiffCmd(_ *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "diff <old.exm.db> <new.exm.db>",
		Short: "Show the blast-radius and findings delta between two snapshots",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M7")
		},
	}
}

func newVersionCmd(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(opts.stdout, version.String())
			return err
		},
	}
}
