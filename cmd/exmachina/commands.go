package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/version"
)

// Command constructors. Each later milestone replaces a stub body with the real
// implementation; the command tree and flags are fixed here so that the CLI
// surface in BUILD_PLAN.md §1.12 is visible from M0.

func newExportCmd(_ *globalOptions) *cobra.Command {
	export := &cobra.Command{
		Use:   "export",
		Short: "Export the analyzed graph to other tools",
	}
	var out string
	og := &cobra.Command{
		Use:   "opengraph <snapshot.exm.db>",
		Short: "Export a BloodHound OpenGraph JSON file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M7")
		},
	}
	og.Flags().StringVar(&out, "out", "exmachina.opengraph.json", "output path")
	export.AddCommand(og)
	return export
}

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
