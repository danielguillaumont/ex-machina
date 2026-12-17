package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/report"
)

func newTrendCmd(opts *globalOptions) *cobra.Command {
	var format, out, failOnRise string
	cmd := &cobra.Command{
		Use:   "trend <snapshot.exm.db>...",
		Short: "Show how a tenant's blast radius and findings moved over a series of snapshots",
		Long: `Trend reads two or more snapshots of the same tenant, offline, and shows
how the fleet, reach and findings moved from the oldest to the newest,
with a one-line chart per measure. Snapshots are ordered by collection
time. Every snapshot is analyzed with the same EXM-R-001 threshold:
--threshold, or the newest snapshot's stored threshold.

Use it on the snapshots a scheduled GitHub Action keeps, to show that the
blast radius is shrinking, or to fail a run when it grows.

Exit codes: 0 no rise at or above --fail-on-rise; 1 the newest snapshot
has more findings at or above it than the oldest; 2 usage error; 3 a
snapshot is from a partial collection.`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !contains(report.TrendFormats, format) {
				return withCode(exitUsage, fmt.Errorf("--format %q: want one of %s", format, strings.Join(report.TrendFormats, ", ")))
			}
			if err := report.CheckFailOn(failOnRise); err != nil {
				return withCode(exitUsage, fmt.Errorf("--fail-on-rise: %w", err))
			}
			if out != "" {
				if err := checkOutputPath("--out", out); err != nil {
					return err
				}
			}
			ctx := cmd.Context()
			// Read the newest argument first for its threshold, then the
			// rest with the same one.
			last, err := diffSide(ctx, opts, args[len(args)-1], cmd.Flags().Changed("threshold"))
			if err != nil {
				return err
			}
			same := *opts
			same.threshold = last.Analysis.Threshold
			var rs []*report.Report
			for _, path := range args[:len(args)-1] {
				r, err := diffSide(ctx, &same, path, true)
				if err != nil {
					return err
				}
				if a, b := r.Snapshot.TenantID, last.Snapshot.TenantID; a != "" && b != "" && a != b {
					return withCode(exitUsage, fmt.Errorf("%s is from another tenant (%s, not %s)", path, a, b))
				}
				rs = append(rs, r)
			}
			t := report.NewTrend(append(rs, last))
			render := func(w io.Writer) error { return report.RenderTrend(w, t, format) }
			if out == "" {
				if err := render(opts.stdout); err != nil {
					return err
				}
			} else if err := writeOutput(out, render); err != nil {
				return err
			}
			for _, p := range t.Points {
				if p.Partial {
					return withCode(exitPartial, errors.New("partial collection: a snapshot is missing data, so the trend may show false changes"))
				}
			}
			if rose, first, now := t.Rose(failOnRise); rose {
				return withCode(exitFindings, fmt.Errorf("findings at or above %s rose from %d to %d (--fail-on-rise)", failOnRise, first, now))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "terminal", "output format: "+strings.Join(report.TrendFormats, "|"))
	cmd.Flags().StringVar(&out, "out", "", "output path (default: stdout)")
	cmd.Flags().StringVar(&failOnRise, "fail-on-rise", report.FailOnNone, "exit 1 when the newest snapshot has more findings at or above this severity than the oldest: none|critical|high|medium|low")
	return cmd
}
