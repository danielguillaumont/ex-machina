package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/caleb"
	"github.com/danielguillaumont/ex-machina/internal/report"
)

// newCalebCmd is Session 2's offline approver analytics (docs/caleb.md).
func newCalebCmd(opts *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "caleb",
		Short: "Offline approver analytics for Multi Admin Approval (proposed thresholds)",
	}
	var dir string
	verify := &cobra.Command{
		Use:   "verify",
		Short: "Check each Caleb fixture against its answer key",
		Args:  cobra.NoArgs,
		RunE:  func(_ *cobra.Command, _ []string) error { return runCalebVerify(opts, dir) },
	}
	verify.Flags().StringVar(&dir, "dir", "fixtures/caleb", "directory with one subdirectory per fixture")

	var approvals, format string
	analyze := &cobra.Command{
		Use:   "analyze",
		Short: "Analyze a file of MAA approval records",
		Args:  cobra.NoArgs,
		RunE:  func(_ *cobra.Command, _ []string) error { return runCalebAnalyze(opts, approvals, format) },
	}
	analyze.Flags().StringVar(&approvals, "approvals", "", "approval records, one JSON object per line (required)")
	analyze.Flags().StringVar(&format, "format", "text", "output format: text|json")
	_ = analyze.MarkFlagRequired("approvals")
	cmd.AddCommand(verify, analyze)
	return cmd
}

func runCalebVerify(opts *globalOptions, dir string) error {
	cfg, err := caleb.Default()
	if err != nil {
		return err
	}
	dirs, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		return err
	}
	ew := &errWriter{w: opts.stdout}
	failed, n := 0, 0
	for _, d := range dirs {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			continue
		}
		n++
		records, key, err := caleb.LoadFixture(d)
		if err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
		res := caleb.Analyze(cfg, records)
		problems := caleb.Verify(res.Findings, key)
		if len(problems) == 0 {
			ew.printf("PASS %s (%d findings)\n", filepath.Base(d), len(res.Findings))
			continue
		}
		failed++
		ew.printf("FAIL %s (%d problems)\n", filepath.Base(d), len(problems))
		for _, p := range problems {
			ew.printf("  %s\n", p)
		}
	}
	if ew.err != nil {
		return ew.err
	}
	if n == 0 {
		return withCode(exitUsage, fmt.Errorf("no fixtures in %s", dir))
	}
	if failed > 0 {
		return withCode(exitFindings, fmt.Errorf("%d of %d Caleb fixtures do not match their answer keys", failed, n))
	}
	return nil
}

func runCalebAnalyze(opts *globalOptions, path, format string) error {
	if format != "text" && format != "json" {
		return withCode(exitUsage, fmt.Errorf("unknown --format %q (want text or json)", format))
	}
	cfg, err := caleb.Default()
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read approvals: %w", err)
	}
	records, err := caleb.ReadRecords(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	res := caleb.Analyze(cfg, records)
	if format == "json" {
		if res.Findings == nil {
			res.Findings = []caleb.Finding{}
		}
		enc := json.NewEncoder(opts.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	ew := &errWriter{w: opts.stdout}
	ew.printf("Caleb: %d records, %d approvers (thresholds: %s)\n\n", len(records), len(res.Approvers), res.Status)
	ew.printf("%-32s %9s %8s %8s %10s %5s %5s %9s\n", "APPROVER", "DECISIONS", "APPROVED", "REJECTED", "MEDIAN", "FAST", "WEAK", "OFF-HOURS")
	for _, s := range res.Approvers {
		ew.printf("%-32s %9d %8d %8d %9.0fs %5d %5d %9d\n", report.TerminalSafe(s.Approver), s.Decisions, s.Approved, s.Rejected, s.MedianSecs, s.Fast, s.Weak, s.OffHours)
	}
	ew.printf("\n")
	for _, fd := range res.Findings {
		ew.printf("%-8s %s  %s: %s (%s)\n", fd.Severity, fd.ID, fd.Title, report.TerminalSafe(fd.Subject), report.TerminalSafe(fd.Details))
	}
	ew.printf("%d findings\n", len(res.Findings))
	return ew.err
}
