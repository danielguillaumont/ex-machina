package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func newDiffCmd(opts *globalOptions) *cobra.Command {
	var format, out, failOn string
	var experimental bool
	cmd := &cobra.Command{
		Use:   "diff <old.exm.db> <new.exm.db>",
		Short: "Show the blast-radius and findings delta between two snapshots",
		Long: `Diff compares two snapshots of the same tenant, offline. It shows how the
fleet and the doomsday list moved, which findings are new, resolved or
changed, and which Four Eyes coverage changed (ADR-014).

Findings are matched by the same fingerprint SARIF uses. Both snapshots are
analyzed with the same EXM-R-001 threshold: --threshold, or the new
snapshot's stored threshold.

Experimental findings (EXM-R-007) do not count towards --fail-on unless
--fail-on-experimental is set.

Exit codes: 0 no new finding at or above --fail-on; 1 new findings at or
above it; 2 usage error; 3 a snapshot is from a partial collection.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !contains(report.DiffFormats, format) {
				return withCode(exitUsage, fmt.Errorf("--format %q: want one of %s", format, strings.Join(report.DiffFormats, ", ")))
			}
			if err := report.CheckFailOn(failOn); err != nil {
				return withCode(exitUsage, err)
			}
			if strings.HasSuffix(out, store.Extension) {
				return withCode(exitUsage, fmt.Errorf("--out %s: refusing to write a diff over a snapshot", out))
			}
			ctx := cmd.Context()
			after, err := diffSide(ctx, opts, args[1], cmd.Flags().Changed("threshold"))
			if err != nil {
				return err
			}
			// The old snapshot uses the new one's threshold, so findings do
			// not move only because the threshold did.
			same := *opts
			same.threshold = after.Analysis.Threshold
			before, err := diffSide(ctx, &same, args[0], true)
			if err != nil {
				return err
			}
			if o, n := before.Snapshot.TenantID, after.Snapshot.TenantID; o != "" && n != "" && o != n {
				return withCode(exitUsage, fmt.Errorf("the snapshots are from different tenants (%s and %s)", o, n))
			}
			d := report.Compare(before, after)
			if err := writeDiff(opts, d, format, out); err != nil {
				return err
			}
			if d.Partial() {
				return withCode(exitPartial, errors.New("partial collection: a snapshot is missing data, so the diff may show false changes"))
			}
			p := report.FailPolicy{Severity: failOn, Experimental: experimental}
			n, skipped := d.NewAtOrAbove(p)
			skippedNote(opts, skipped, p)
			if n > 0 {
				return withCode(exitFindings, fmt.Errorf("%d new %s at or above %s (--fail-on)", n, plural(n, "finding", "findings"), failOn))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "terminal", "output format: "+strings.Join(report.DiffFormats, "|"))
	cmd.Flags().StringVar(&out, "out", "", "output path (default: stdout)")
	addFailOnFlags(cmd, &failOn, &experimental, "a new finding")
	return cmd
}

// diffSide opens a sealed snapshot and returns its report, analyzing it when
// needed (see currentAnalysis).
func diffSide(ctx context.Context, opts *globalOptions, path string, thresholdSet bool) (*report.Report, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("diff: %w", err))
	}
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

func writeDiff(opts *globalOptions, d *report.Diff, format, out string) error {
	if out == "" {
		return report.RenderDiff(opts.stdout, d, format, format == "terminal" && useColor(opts, opts.stdout))
	}
	f, err := os.Create(out)
	if err != nil {
		return withCode(exitUsage, fmt.Errorf("diff: %w", err))
	}
	if err := report.RenderDiff(f, d, format, false); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
