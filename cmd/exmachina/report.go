package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/store"
	"github.com/danielguillaumont/ex-machina/internal/version"
)

func newReportCmd(opts *globalOptions) *cobra.Command {
	var format, out, failOn, acceptedPath string
	var experimental bool
	cmd := &cobra.Command{
		Use:   "report <snapshot.exm.db>",
		Short: "Render findings as terminal, json, md, html or sarif",
		Long: `Report renders the analysis stored in a snapshot. If the snapshot has not
been analyzed by this version of Ex Machina, or --threshold differs from
the stored analysis, it is analyzed first (offline) and the result stored.

Findings are listed with EXM-F-016 first, then by severity.

Experimental findings (EXM-R-007) do not count towards --fail-on unless
--fail-on-experimental is set.

Exit codes: 0 no findings at or above --fail-on; 1 findings at or above it;
2 usage error; 3 the snapshot is from a partial collection.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkReportFlags([]string{format}, failOn); err != nil {
				return err
			}
			if out != "" {
				if err := checkOutputPath("--out", out); err != nil {
					return err
				}
			}
			accepted, err := loadAccepted(acceptedPath)
			if err != nil {
				return err
			}
			r, err := loadReport(cmd.Context(), opts, args[0], cmd.Flags().Changed("threshold"))
			if err != nil {
				return err
			}
			if err := applyAccepted(opts, r, accepted); err != nil {
				return err
			}
			hint := "Each finding ID has a page: https://github.com/danielguillaumont/ex-machina/tree/main/docs/findings"
			if err := writeReport(opts, r, format, out, hint); err != nil {
				return err
			}
			return reportExit(opts, r, report.FailPolicy{Severity: failOn, Experimental: experimental})
		},
	}
	cmd.Flags().StringVar(&format, "format", "terminal", "output format: "+strings.Join(report.Formats, "|"))
	cmd.Flags().StringVar(&out, "out", "", "output path (default: stdout)")
	addFailOnFlags(cmd, &failOn, &experimental, "a finding")
	addAcceptedFlag(cmd, &acceptedPath)
	return cmd
}

// addAcceptedFlag adds --accepted-risks.
func addAcceptedFlag(cmd *cobra.Command, path *string) {
	cmd.Flags().StringVar(path, "accepted-risks", "", "YAML file of accepted risks: matching findings are listed apart and do not count towards --fail-on (docs/accepted-risks.md)")
}

// loadAccepted reads an accepted-risks file, or returns nil for "".
func loadAccepted(path string) ([]report.Acceptance, error) {
	if path == "" {
		return nil, nil
	}
	list, err := report.LoadAcceptances(path)
	if err == nil {
		err = report.CheckExpiry(list, time.Now())
	}
	if err != nil {
		return nil, withCode(exitUsage, err)
	}
	return list, nil
}

// applyAccepted moves accepted findings out of r, and prints a warning for
// each expired or unused acceptance.
func applyAccepted(opts *globalOptions, r *report.Report, list []report.Acceptance) error {
	if list == nil {
		return nil
	}
	before := len(r.Analysis.Warnings)
	if err := r.Accept(list, time.Now()); err != nil {
		return withCode(exitUsage, err)
	}
	for _, w := range r.Analysis.Warnings[before:] {
		_, _ = fmt.Fprintf(opts.stderr, "warning: %s\n", report.TerminalSafe(w))
	}
	return nil
}

// addFailOnFlags adds --fail-on and --fail-on-experimental. what is "a
// finding" or "a new finding".
func addFailOnFlags(cmd *cobra.Command, failOn *string, experimental *bool, what string) {
	cmd.Flags().StringVar(failOn, "fail-on", report.FailOnNone, "exit 1 when "+what+" is at or above this severity: none|critical|high|medium|low")
	cmd.Flags().BoolVar(experimental, "fail-on-experimental", false, "let experimental findings (EXM-R-007) count towards --fail-on")
}

// skippedNote tells the user that --fail-on skipped experimental findings.
func skippedNote(opts *globalOptions, skipped int, p report.FailPolicy) {
	if skipped == 0 {
		return
	}
	_, _ = fmt.Fprintf(opts.stderr, "note: %d experimental %s at or above %s not counted by --fail-on (add --fail-on-experimental to count them)\n",
		skipped, plural(skipped, "finding", "findings"), p.Severity)
}

func checkReportFlags(formats []string, failOn string) error {
	for _, f := range formats {
		if !contains(report.Formats, f) {
			return withCode(exitUsage, fmt.Errorf("--format %q: want one of %s", f, strings.Join(report.Formats, ", ")))
		}
	}
	if err := report.CheckFailOn(failOn); err != nil {
		return withCode(exitUsage, err)
	}
	return nil
}

// loadReport opens a sealed snapshot and returns its report. It reuses the
// stored analysis when this build wrote it with the same threshold, and
// analyzes the snapshot otherwise.
func loadReport(ctx context.Context, opts *globalOptions, path string, thresholdSet bool) (*report.Report, error) {
	st, err := store.Open(ctx, path)
	if err != nil {
		return nil, withCode(exitUsage, err)
	}
	defer func() { _ = st.Close() }()
	a, err := currentAnalysis(ctx, opts, st, thresholdSet)
	if err != nil {
		return nil, err
	}
	return reportFor(ctx, st, a)
}

// currentAnalysis returns the stored analysis when this build wrote it with
// the same threshold, and analyzes the snapshot otherwise.
func currentAnalysis(ctx context.Context, opts *globalOptions, st *store.Store, thresholdSet bool) (*findings.Analysis, error) {
	a, err := storedAnalysis(ctx, st)
	if err != nil {
		return nil, err
	}
	if a == nil || (thresholdSet && a.Threshold != opts.threshold) {
		if a, err = analyzeSnapshot(ctx, st, opts.threshold); err != nil {
			return nil, err
		}
		for _, w := range a.Warnings {
			_, _ = fmt.Fprintf(opts.stderr, "warning: %s\n", report.TerminalSafe(w))
		}
	}
	return a, nil
}

// storedAnalysis returns the analysis stored in st if this build wrote it
// for the snapshot as it is now, or nil.
func storedAnalysis(ctx context.Context, st *store.Store) (*findings.Analysis, error) {
	// Development builds all report the same version, so their analyses
	// may come from different code: never reuse one.
	if !version.Release() {
		return nil, nil
	}
	raw, err := st.Analysis(ctx, store.AnalysisKey)
	if errors.Is(err, store.ErrNoAnalysis) || errors.Is(err, store.ErrAnalysisChanged) {
		return nil, nil // analyzed again and stored afresh
	}
	if err != nil {
		return nil, err
	}
	var a findings.Analysis
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, nil //nolint:nilerr // an unreadable old analysis is replaced, not fatal
	}
	sealed, err := st.Meta(ctx, store.MetaContentHash)
	if err != nil || a.Version != findings.AnalysisVersion || a.ToolVersion != version.Version || a.SnapshotHash != sealed {
		return nil, nil //nolint:nilerr // analyzeSnapshot reports an unsealed snapshot
	}
	// The collected data must still match its seal, as analyze checks
	// before analyzing: a stored analysis does not vouch for edited data.
	hash, err := st.Hash(ctx)
	if err != nil {
		return nil, err
	}
	if hash != sealed {
		return nil, withCode(exitUsage, fmt.Errorf("%s changed after collection: content hash %s, sealed as %s", st.Path(), hash, sealed))
	}
	return &a, nil
}

func reportFor(ctx context.Context, st *store.Store, a *findings.Analysis) (*report.Report, error) {
	r := &report.Report{Analysis: a, Snapshot: report.Snapshot{Name: filepath.Base(st.Path()), Hash: a.SnapshotHash}}
	for key, dst := range map[string]*string{
		store.MetaCreatedAt: &r.Snapshot.CollectedAt,
		store.MetaSource:    &r.Snapshot.Source,
		store.MetaTenantID:  &r.Snapshot.TenantID,
	} {
		v, err := st.Meta(ctx, key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		*dst = v
	}
	runs, err := st.CollectorRuns(ctx)
	if err != nil {
		return nil, err
	}
	r.Snapshot.APIVersions = report.APIVersionsOf(runs)
	return r, nil
}

// writeReport renders r to out, or to stdout when out is empty.
func writeReport(opts *globalOptions, r *report.Report, format, out, hint string) error {
	if out == "" {
		if format == "terminal" {
			return report.Terminal(opts.stdout, r, report.TerminalOptions{Color: useColor(opts, opts.stdout), Hint: hint})
		}
		return report.Render(opts.stdout, r, format, false)
	}
	if err := checkOutputPath("--out", out); err != nil {
		return err
	}
	return writeOutput(out, func(w io.Writer) error { return report.Render(w, r, format, false) })
}

// reportExit maps a rendered report to the exit code: 3 for a partial
// collection, else 1 when findings that p counts are at or above it.
func reportExit(opts *globalOptions, r *report.Report, p report.FailPolicy) error {
	if r.Partial() {
		return withCode(exitPartial, errors.New("partial collection: the report is missing data (see Collection)"))
	}
	if r.CatalogMismatch() {
		return withCode(exitPartial, errors.New("catalog check failed: Intune role reach is under-reported (see Warnings and V-008)"))
	}
	n, skipped := r.AtOrAbove(p)
	skippedNote(opts, skipped, p)
	if n > 0 {
		return withCode(exitFindings, fmt.Errorf("%d %s at or above %s (--fail-on)", n, plural(n, "finding", "findings"), p.Severity))
	}
	return nil
}

// useColor reports whether terminal output to w should be colored: not
// with --no-color or NO_COLOR (https://no-color.org), and only on a
// terminal.
func useColor(opts *globalOptions, w io.Writer) bool {
	if opts.noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
