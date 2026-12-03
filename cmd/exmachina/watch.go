package main

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/catalogs"
	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/watch"
)

// newWatchCmd is Session 2's offline detection engine (docs/watch.md). Both
// subcommands read files only; neither signs in.
func newWatchCmd(opts *globalOptions) *cobra.Command {
	w := &cobra.Command{
		Use:   "watch",
		Short: "Offline detection rules: run them on events, or test them on replays",
	}

	var dir string
	test := &cobra.Command{
		Use:   "test",
		Short: "Check every rule against the replays and their answer keys",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runWatchTest(opts, dir)
		},
	}
	test.Flags().StringVar(&dir, "dir", "fixtures/watch", "directory with params.yaml and the replays")

	var events, params, format string
	run := &cobra.Command{
		Use:   "run",
		Short: "Run every rule on a file of normalized events",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runWatchRun(opts, events, params, format)
		},
	}
	run.Flags().StringVar(&events, "events", "", "normalized events, one JSON object per line (required)")
	run.Flags().StringVar(&params, "params", "", "params file with the lists rules use (required)")
	run.Flags().StringVar(&format, "format", "text", "output format: text|json")
	_ = run.MarkFlagRequired("events")
	_ = run.MarkFlagRequired("params")

	var exFormat, exParams, exOut string
	export := &cobra.Command{
		Use:   "export",
		Short: "Write every rule as KQL or Sigma",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runWatchExport(exFormat, exParams, exOut)
		},
	}
	export.Flags().StringVar(&exFormat, "format", "kql", "output format: kql|sigma")
	export.Flags().StringVar(&exParams, "params", "", "params file with the lists rules use (required)")
	export.Flags().StringVar(&exOut, "out", "", "output file (required)")
	_ = export.MarkFlagRequired("params")
	_ = export.MarkFlagRequired("out")

	w.AddCommand(test, run, export)
	return w
}

func loadWatchCatalog() (*watch.Catalog, error) {
	sub, err := fs.Sub(catalogs.WatchFS, "watch")
	if err != nil {
		return nil, err
	}
	c, err := watch.Load(sub)
	if err != nil {
		return nil, fmt.Errorf("load watch rules: %w", err)
	}
	return c, nil
}

func runWatchTest(opts *globalOptions, dir string) error {
	c, err := loadWatchCatalog()
	if err != nil {
		return err
	}
	params, replays, err := watch.LoadReplays(os.DirFS(dir))
	if err != nil {
		return fmt.Errorf("load replays from %s: %w", dir, err)
	}
	results, global, err := watch.Test(c.Rules, params, replays)
	if err != nil {
		return err
	}
	ew := &errWriter{w: opts.stdout}
	failed := len(global)
	for _, p := range global {
		ew.printf("FAIL %s\n", p)
	}
	for _, r := range results {
		if len(r.Problems) == 0 {
			ew.printf("PASS %s (%d alerts)\n", r.Replay, r.Alerts)
			continue
		}
		failed++
		ew.printf("FAIL %s (%d problems)\n", r.Replay, len(r.Problems))
		for _, p := range r.Problems {
			ew.printf("  %s\n", p)
		}
	}
	if ew.err != nil {
		return ew.err
	}
	if failed > 0 {
		return withCode(exitFindings, fmt.Errorf("%d watch checks failed (%d rules, %d replays)", failed, len(c.Rules), len(replays)))
	}
	ew.printf("%d rules, %d replays: all pass\n", len(c.Rules), len(replays))
	return ew.err
}

func runWatchRun(opts *globalOptions, eventsPath, paramsPath, format string) error {
	if format != "text" && format != "json" {
		return withCode(exitUsage, fmt.Errorf("unknown --format %q (want text or json)", format))
	}
	c, err := loadWatchCatalog()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		return fmt.Errorf("read params: %w", err)
	}
	params, err := watch.ParseParams(raw)
	if err != nil {
		return err
	}
	f, err := os.Open(eventsPath)
	if err != nil {
		return fmt.Errorf("read events: %w", err)
	}
	events, err := watch.ReadEvents(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", eventsPath, err)
	}
	alerts, err := watch.Run(c.Rules, params, events)
	if err != nil {
		return err
	}
	if format == "json" {
		enc := json.NewEncoder(opts.stdout)
		enc.SetIndent("", "  ")
		if alerts == nil {
			alerts = []watch.Alert{}
		}
		return enc.Encode(alerts)
	}
	titles := map[string]watch.Rule{}
	for _, r := range c.Rules {
		titles[r.ID] = r
	}
	ew := &errWriter{w: opts.stdout}
	for _, a := range alerts {
		r := titles[a.Rule]
		ew.printf("%s  %-8s %-9s %s  %s: %s", a.Time.UTC().Format("2006-01-02T15:04:05Z"), r.Severity, r.Stage, a.Rule, r.Title, report.TerminalSafe(a.Key))
		if a.Count > 1 {
			ew.printf(" (%d events since %s)", a.Count, a.First.UTC().Format("15:04:05"))
		}
		ew.printf("\n")
	}
	ew.printf("%d alerts from %d events\n", len(alerts), len(events))
	return ew.err
}

func runWatchExport(format, paramsPath, out string) error {
	if format != "kql" && format != "sigma" {
		return withCode(exitUsage, fmt.Errorf("unknown --format %q (want kql or sigma)", format))
	}
	if err := checkOutputPath("watch export", out); err != nil {
		return err
	}
	c, err := loadWatchCatalog()
	if err != nil {
		return err
	}
	sub, err := fs.Sub(catalogs.WatchFS, "watch")
	if err != nil {
		return err
	}
	logs, err := watch.LoadLogMaps(sub)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		return fmt.Errorf("read params: %w", err)
	}
	params, err := watch.ParseParams(raw)
	if err != nil {
		return err
	}
	render := watch.KQL
	if format == "sigma" {
		render = watch.Sigma
	}
	text, err := render(c, logs, params)
	if err != nil {
		return err
	}
	return writeOutput(out, func(w io.Writer) error {
		_, err := io.WriteString(w, text)
		return err
	})
}
