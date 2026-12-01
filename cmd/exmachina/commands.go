package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/version"
)

// Command constructors. Each later milestone replaces a stub body with the real
// implementation; the command tree and flags are fixed here so that the CLI
// surface in BUILD_PLAN.md §1.12 is visible from M0.

func newAuthCmd(_ *globalOptions) *cobra.Command {
	auth := &cobra.Command{
		Use:   "auth",
		Short: "Inspect the identity Ex Machina runs as",
	}
	auth.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "Show who you are and which permissions your token holds; warn on write permissions",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M1")
		},
	})
	return auth
}

func newCollectCmd(_ *globalOptions) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Collect a read-only snapshot of Entra and Intune into a .exm.db file",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M3")
		},
	}
	cmd.Flags().StringVar(&out, "out", "tenant.exm.db", "snapshot path (must end in .exm.db)")
	return cmd
}

func newAnalyzeCmd(_ *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "analyze <snapshot.exm.db>",
		Short: "Build the graph, run Reach and Four Eyes, and store findings in the snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M4")
		},
	}
}

func newReportCmd(_ *globalOptions) *cobra.Command {
	var format, out string
	cmd := &cobra.Command{
		Use:   "report <snapshot.exm.db>",
		Short: "Render findings as terminal, json, md, html or sarif",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M6")
		},
	}
	cmd.Flags().StringVar(&format, "format", "terminal", "output format: terminal|json|md|html|sarif")
	cmd.Flags().StringVar(&out, "out", "", "output path (default: stdout)")
	return cmd
}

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

func newStrykerTestCmd(_ *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "stryker-test",
		Short: "Collect, analyze and print the doomsday list in one read-only shot",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M6")
		},
	}
}

func newFixturesCmd(_ *globalOptions) *cobra.Command {
	fx := &cobra.Command{
		Use:   "fixtures",
		Short: "Work with the synthetic BlueBook test tenants",
	}
	var all bool
	verify := &cobra.Command{
		Use:   "verify [name]",
		Short: "Check analysis results against a BlueBook answer key",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, _ []string) error {
			return errNotImplemented("M4")
		},
	}
	verify.Flags().BoolVar(&all, "all", false, "verify every fixture under fixtures/")
	fx.AddCommand(verify)
	return fx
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
