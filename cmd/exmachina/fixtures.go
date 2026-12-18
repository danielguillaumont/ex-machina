package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/bluebook"
)

// defaultFixturesRoot is where BlueBook fixtures live in the repository.
const defaultFixturesRoot = "fixtures"

func newFixturesCmd(opts *globalOptions) *cobra.Command {
	fx := &cobra.Command{
		Use:   "fixtures",
		Short: "Work with the synthetic BlueBook test tenants",
	}
	var root string
	fx.PersistentFlags().StringVar(&root, "root", defaultFixturesRoot, "directory holding the BlueBook fixtures")

	var verifyAll bool
	verify := &cobra.Command{
		Use:   "verify [name]",
		Short: "Check analysis results against a BlueBook answer key",
		Long: `Verify replays each fixture into a temporary snapshot, analyzes it, and
compares the findings with the fixture's answer-key.yaml. Any missing
finding, extra finding or count mismatch fails with exit code 1.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dirs, err := fixtureDirs(root, args, verifyAll)
			if err != nil {
				return withCode(exitUsage, err)
			}
			return runVerify(cmd.Context(), opts, dirs)
		},
	}
	verify.Flags().BoolVar(&verifyAll, "all", false, "verify every fixture under --root")

	var genAll bool
	generate := &cobra.Command{
		Use:   "generate [name]",
		Short: "Regenerate a fixture's Graph replay JSON from its tenant.yaml",
		Long: `Regenerate fixtures/<name>/graph/ and token-audit.json from tenant.yaml.
Generated files are committed; CI fails if they are out of date.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			dirs, err := fixtureDirs(root, args, genAll)
			if err != nil {
				return withCode(exitUsage, err)
			}
			for _, dir := range dirs {
				t, err := bluebook.Load(dir)
				if err != nil {
					return err
				}
				if err := t.Write(dir); err != nil {
					return err
				}
				if _, err := fmt.Fprintf(opts.stdout, "generated %s (%d users, %d groups, %d devices)\n",
					dir, len(t.Users), len(t.Groups), len(t.Devices)); err != nil {
					return err
				}
			}
			return nil
		},
	}
	generate.Flags().BoolVar(&genAll, "all", false, "regenerate every fixture under --root")

	scale := bluebook.DefaultScale
	var largeOut string
	large := &cobra.Command{
		Use:   "large",
		Short: "Generate the synthetic bluebook-large tenant for the scale test",
		Long: `Large writes a synthetic tenant of about 100,000 devices and 20,000 users
(by default) to --out, in the fixture format, for performance measurement
(docs/performance.md). It is generated on demand and never committed; --out
must be a new or empty directory.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := checkEmptyDir(largeOut); err != nil {
				return withCode(exitUsage, err)
			}
			spec, err := bluebook.LargeSpec(scale)
			if err != nil {
				return withCode(exitUsage, err)
			}
			t, err := bluebook.Resolve(spec)
			if err != nil {
				return err
			}
			if err := t.Write(largeOut); err != nil {
				return err
			}
			_, err = fmt.Fprintf(opts.stdout, "generated %s (%d users, %d groups, %d devices)\n",
				largeOut, len(t.Users), len(t.Groups), len(t.Devices))
			return err
		},
	}
	large.Flags().StringVar(&largeOut, "out", "", "new or empty directory to write the tenant to (required)")
	large.Flags().IntVar(&scale.Users, "users", scale.Users, "staff users")
	large.Flags().IntVar(&scale.DevicesPerUser, "devices-per-user", scale.DevicesPerUser, "managed devices per staff user")
	large.Flags().IntVar(&scale.Regions, "regions", scale.Regions, "regions (each with staff, devices, helpdesk and a scope tag)")
	_ = large.MarkFlagRequired("out")

	var evalAll bool
	var evalOut string
	evaluate := &cobra.Command{
		Use:   "evaluate [name]",
		Short: "Score analysis against the answer keys and write docs/evaluation.md",
		Long: `Evaluate runs what verify runs, then counts, per fixture and per finding
ID: planted findings reported or missed, extra findings, traps
(must-not-find entries) reported, and pinned counts and wording that match.
It writes the result as Markdown. The page has no timestamps, so it changes
only when results or answer keys do; a test fails when docs/evaluation.md
is stale. Exit 1 when any fixture does not match its answer key.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dirs, err := fixtureDirs(root, args, evalAll)
			if err != nil {
				return withCode(exitUsage, err)
			}
			ev, failed, err := evaluateFixtures(cmd.Context(), opts, dirs)
			if err != nil {
				return err
			}
			if err := writeOutput(evalOut, ev.Markdown); err != nil {
				return err
			}
			if failed > 0 {
				return withCode(exitFindings, fmt.Errorf("%d of %d fixtures do not match their answer keys; run fixtures verify for details", failed, len(dirs)))
			}
			return nil
		},
	}
	evaluate.Flags().BoolVar(&evalAll, "all", false, "evaluate every fixture under --root")
	evaluate.Flags().StringVar(&evalOut, "out", "", "output path (default: stdout)")

	fx.AddCommand(verify, generate, large, evaluate)
	return fx
}

// fixtureDirs resolves a fixture name or --all into directories.
func fixtureDirs(root string, args []string, all bool) ([]string, error) {
	switch {
	case all && len(args) > 0:
		return nil, errors.New("give a fixture name or --all, not both")
	case all:
		dirs, err := bluebook.Dirs(root)
		if err != nil {
			return nil, err
		}
		if len(dirs) == 0 {
			return nil, fmt.Errorf("no fixtures under %s", root)
		}
		return dirs, nil
	case len(args) == 1:
		return []string{filepath.Join(root, args[0])}, nil
	default:
		return nil, errors.New("give a fixture name or --all")
	}
}

// checkEmptyDir accepts a directory that does not exist yet or is empty.
func checkEmptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	case len(entries) > 0:
		return fmt.Errorf("%s is not empty; use a new directory", dir)
	}
	return nil
}
