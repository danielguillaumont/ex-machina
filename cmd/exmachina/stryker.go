package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

// reportBase is the file name, without extension, of reports that
// stryker-test writes.
const reportBase = "exmachina-report"

// reportExt maps a file format to its extension.
var reportExt = map[string]string{"json": ".json", "md": ".md", "html": ".html", "sarif": ".sarif"}

type strykerFlags struct {
	replay, exclusions, agents, out, reportDir, failOn, accepted string
	formats                                                      []string
	failOnExperimental                                           bool
}

func newStrykerTestCmd(opts *globalOptions) *cobra.Command {
	var f strykerFlags
	cmd := &cobra.Command{
		Use:   "stryker-test",
		Short: "Collect, analyze and print the doomsday list in one read-only shot",
		Long: `Stryker-test collects a read-only snapshot, analyzes it, and prints the
doomsday list and the forged-key summary. It also writes report files
(exmachina-report.<ext>) to --report-dir: HTML by default, or the
formats listed in --format (for example --format html,sarif).

With --replay, no network is used: try it on a BlueBook fixture with
  exmachina stryker-test --replay fixtures/bluebook-forged-key

Exit codes: 0 no findings at or above --fail-on; 1 findings at or above it;
2 usage or auth error; 3 partial collection (the report says which
collectors failed).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runStrykerTest(cmd.Context(), opts, f)
		},
	}
	cmd.Flags().StringVar(&f.replay, "replay", "", "collect from a fixture directory instead of the network")
	cmd.Flags().StringVar(&f.exclusions, "maa-exclusions", "", "YAML file listing apps excluded from MAA access policies")
	addAcceptedFlag(cmd, &f.accepted)
	cmd.Flags().StringVar(&f.agents, "agents", "", "YAML file listing identities that are AI agents (EXM-R-007)")
	cmd.Flags().StringVar(&f.out, "out", "", "snapshot path (default: exmachina-<UTC time>.exm.db; never overwritten)")
	cmd.Flags().StringVar(&f.reportDir, "report-dir", ".", "directory for report files")
	cmd.Flags().StringSliceVar(&f.formats, "format", []string{"html"}, "report files to write besides the terminal output (comma-separated: json,md,html,sarif)")
	addFailOnFlags(cmd, &f.failOn, &f.failOnExperimental, "a finding")
	return cmd
}

func runStrykerTest(ctx context.Context, opts *globalOptions, f strykerFlags) error {
	if err := checkReportFlags(f.formats, f.failOn); err != nil {
		return err
	}
	for _, format := range f.formats {
		if format == "terminal" {
			return withCode(exitUsage, fmt.Errorf("--format terminal: the terminal report is always printed; list file formats only"))
		}
	}
	if f.out == "" {
		f.out = "exmachina-" + time.Now().UTC().Format("20060102T150405Z") + store.Extension
	}
	if err := store.CheckNew(f.out); err != nil {
		return withCode(exitUsage, err)
	}
	if fi, err := os.Stat(f.reportDir); err != nil || !fi.IsDir() {
		return withCode(exitUsage, fmt.Errorf("--report-dir %s: not an existing directory", f.reportDir))
	}
	accepted, err := loadAccepted(f.accepted)
	if err != nil {
		return err
	}
	src, err := openSource(ctx, opts, f.replay, "")
	if err != nil {
		return err
	}
	if err := src.loadFiles(f.exclusions, f.agents, f.replay); err != nil {
		return withCode(exitUsage, err)
	}
	if src.audit.HasWrite() {
		_, _ = fmt.Fprintf(opts.stderr, "warning: the collecting identity holds write permissions (EXM-R-008). See docs/permissions.md.\n")
	}

	st, err := store.Create(ctx, f.out)
	if err != nil {
		return withCode(exitUsage, err)
	}
	defer func() { _ = st.Close() }() // only on an early return; Close is idempotent
	if _, _, err := collectInto(ctx, opts, src, st); err != nil {
		return err
	}
	a, err := analyzeSnapshot(ctx, st, opts.threshold)
	if err != nil {
		return err
	}
	for _, w := range a.Warnings {
		_, _ = fmt.Fprintf(opts.stderr, "warning: %s\n", report.TerminalSafe(w))
	}
	r, err := reportFor(ctx, st, a)
	if err != nil {
		return err
	}
	if err := applyAccepted(opts, r, accepted); err != nil {
		return err
	}
	// The snapshot is complete: sync it (ADR-018) before claiming success.
	if err := closeStore(st); err != nil {
		return err
	}

	var written []string
	for _, format := range f.formats {
		path := filepath.Join(f.reportDir, reportBase+reportExt[format])
		if err := writeReport(opts, r, format, path, ""); err != nil {
			return err
		}
		written = append(written, path)
	}
	hint := fmt.Sprintf("Snapshot %s. Report it again with: exmachina report %s", f.out, f.out)
	for _, p := range written {
		hint += "\nWrote " + p
	}
	if err := report.Terminal(opts.stdout, r, report.TerminalOptions{Color: useColor(opts, opts.stdout), Hint: hint}); err != nil {
		return err
	}
	return reportExit(opts, r, report.FailPolicy{Severity: f.failOn, Experimental: f.failOnExperimental})
}
