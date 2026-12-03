package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/hedwig"
	"github.com/danielguillaumont/ex-machina/internal/report"
)

// defaultHedwigRoot holds the Hedwig replay scenarios.
const defaultHedwigRoot = "fixtures/hedwig"

func newHedwigCmd(_ *globalOptions) *cobra.Command {
	hw := &cobra.Command{
		Use:   "hedwig",
		Short: "Replay the Hedwig canary watcher offline (Session 2, proposed)",
		Long: `Hedwig watches canary devices for remote actions, a deleted device
record, or its own silence, and reads canary agent event exports.

These commands only replay recorded data. Nothing here signs in, calls Graph
or changes a device.`,
	}

	var root string
	verify := &cobra.Command{
		Use:   "verify [scenario]",
		Short: "Check every Hedwig scenario against its expected alerts",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dirs, err := hedwigDirs(root, args)
			if err != nil {
				return withCode(exitUsage, err)
			}
			events, err := hedwig.DefaultEventCatalog()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			failed := 0
			for _, d := range dirs {
				name := report.TerminalSafe(filepath.Base(d))
				n, problems, err := hedwig.VerifyScenario(d, events)
				if err != nil {
					return withCode(exitUsage, fmt.Errorf("%s: %w", name, err))
				}
				if len(problems) == 0 {
					_, _ = fmt.Fprintf(w, "PASS  %s (%d alerts)\n", name, n)
					continue
				}
				failed++
				_, _ = fmt.Fprintf(w, "FAIL  %s\n", name)
				for _, p := range problems {
					_, _ = fmt.Fprintf(w, "      %s\n", report.TerminalSafe(p))
				}
			}
			if failed > 0 {
				return withCode(exitFindings, fmt.Errorf("%d of %d Hedwig scenarios failed", failed, len(dirs)))
			}
			return nil
		},
	}

	run := &cobra.Command{
		Use:   "run <scenario>",
		Short: "Replay one Hedwig scenario and print its alerts",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dirs, err := hedwigDirs(root, args)
			if err != nil {
				return withCode(exitUsage, err)
			}
			events, err := hedwig.DefaultEventCatalog()
			if err != nil {
				return err
			}
			alerts, err := hedwig.RunScenario(dirs[0], events)
			if err != nil {
				return withCode(exitUsage, err)
			}
			w := cmd.OutOrStdout()
			for _, a := range alerts {
				_, _ = fmt.Fprintf(w, "%s  %s  %s  %s\n", a.Time.UTC().Format("2006-01-02T15:04:05Z"), a.ID,
					report.TerminalSafe(a.Device), report.TerminalSafe(a.Details))
			}
			_, _ = fmt.Fprintf(w, "%d alerts\n", len(alerts))
			return nil
		},
	}

	hw.PersistentFlags().StringVar(&root, "root", defaultHedwigRoot, "directory holding the Hedwig scenarios")
	hw.AddCommand(verify, run)
	return hw
}

// hedwigDirs returns the named scenario, or every scenario under root.
func hedwigDirs(root string, args []string) ([]string, error) {
	if len(args) == 1 {
		if args[0] != filepath.Base(args[0]) || args[0] == "." || args[0] == ".." {
			return nil, fmt.Errorf("scenario %q: give a name under --root, not a path", args[0])
		}
		d := filepath.Join(root, args[0])
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("no Hedwig scenario %q under %s", args[0], root)
		}
		return []string{d}, nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("hedwig scenarios: %w", err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, filepath.Join(root, e.Name()))
		}
	}
	if len(dirs) == 0 {
		return nil, errors.New("no Hedwig scenarios under " + root)
	}
	sort.Strings(dirs)
	return dirs, nil
}
