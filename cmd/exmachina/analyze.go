package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/findings"
	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/store"
	"github.com/danielguillaumont/ex-machina/internal/version"
)

// readOnlyFooter ends every command that looked at a tenant's data.
const readOnlyFooter = "Read-only. No changes were made to your tenant."

func newAnalyzeCmd(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "analyze <snapshot.exm.db>",
		Short: "Build the graph, run Reach and Four Eyes, and store findings in the snapshot",
		Long: `Analyze reads a snapshot, runs Reach (who can destroy how many devices, and
how), derives findings, and stores them in the snapshot for report.

It works offline. The collected data and its content hash are not changed;
the findings are stored beside them, and analyzing again replaces them.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAnalyze(cmd.Context(), opts, args[0])
		},
	}
}

func runAnalyze(ctx context.Context, opts *globalOptions, path string) error {
	st, err := store.Open(ctx, path)
	if err != nil {
		return withCode(exitUsage, err)
	}
	defer func() { _ = st.Close() }()
	a, err := analyzeSnapshot(ctx, st, opts.threshold)
	if err != nil {
		return err
	}
	for _, w := range a.Warnings {
		_, _ = fmt.Fprintf(opts.stderr, "warning: %s\n", report.TerminalSafe(w))
	}
	return printAnalysis(opts, path, a)
}

// analyzeSnapshot checks that st is sealed and unchanged, analyzes it, and
// stores the result in it.
func analyzeSnapshot(ctx context.Context, st *store.Store, threshold float64) (*findings.Analysis, error) {
	snap, err := st.Load(ctx)
	if err != nil {
		return nil, err
	}
	sealed, err := st.Meta(ctx, store.MetaContentHash)
	if err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("%s was not sealed, so collection did not finish: %w", st.Path(), err))
	}
	hash := snap.Hash()
	if sealed != hash {
		return nil, withCode(exitUsage, fmt.Errorf("%s changed after collection: content hash %s, sealed as %s", st.Path(), hash, sealed))
	}
	cat, err := catalog.Default()
	if err != nil {
		return nil, err
	}
	a := findings.Analyze(snap, cat, findings.Options{Threshold: threshold})
	a.SnapshotHash, a.ToolVersion = hash, version.Version
	a.AnalyzedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("encode analysis: %w", err)
	}
	if err := st.SetAnalysis(ctx, store.AnalysisKey, raw); err != nil {
		return nil, err
	}
	return a, nil
}

func printAnalysis(opts *globalOptions, path string, a *findings.Analysis) error {
	cat, err := catalog.Default()
	if err != nil {
		return err
	}
	ew := &errWriter{w: opts.stdout}
	ew.printf("analyzed %s (snapshot %s)\n", path, short(a.SnapshotHash))
	ew.printf("  fleet:    %d devices, %d personal\n", a.Fleet.Devices, a.Fleet.Personal)
	ew.printf("  findings: %d (", len(a.Findings))
	for i, s := range a.BySeverity() {
		if i > 0 {
			ew.printf(", ")
		}
		ew.printf("%s %d", s.Severity, s.Count)
	}
	ew.printf(")\n")
	for _, id := range a.IDs() {
		n := 0
		for _, f := range a.Findings {
			if f.ID == id {
				n++
			}
		}
		ew.printf("    %s  %3d  %s\n", id, n, cat.Findings[id].Title)
	}
	ew.printf("Run `exmachina report %s` for details.\n%s\n", path, readOnlyFooter)
	return ew.err
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}
