package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/plan"
	"github.com/danielguillaumont/ex-machina/internal/store"
	"github.com/danielguillaumont/ex-machina/internal/version"
)

func newPlanCmd(opts *globalOptions) *cobra.Command {
	var format, changes string
	var maxSteps int
	cmd := &cobra.Command{
		Use:   "plan <snapshot.exm.db>",
		Short: "Propose the fewest changes that remove unprotected destructive reach, and prove each one",
		Long: `Plan proposes changes that shrink the tenant's unprotected destructive
reach: removing an Intune role assignment, making a standing Entra role
PIM-eligible, removing an app permission, removing an MAA exclusion, or adding
an MAA access policy. It picks one change at a time, the one that helps most,
and proves it by re-running the full analysis on a copy of the snapshot with
that change and every earlier one applied.

With --changes, it measures a change list you wrote instead (what-if).

It works offline and changes nothing: not the tenant, and not the snapshot.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPlan(cmd.Context(), opts, args[0], format, changes, maxSteps)
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "output format: text|md|json|html (html: a self-contained page that steps through the plan)")
	cmd.Flags().StringVar(&changes, "changes", "", "YAML change list to measure instead of planning (what-if)")
	cmd.Flags().IntVar(&maxSteps, "max-steps", 10, "most changes to propose")
	return cmd
}

func runPlan(ctx context.Context, opts *globalOptions, path, format, changesFile string, maxSteps int) error {
	if format != "text" && format != "md" && format != "json" && format != "html" {
		return withCode(exitUsage, fmt.Errorf("--format %q: want text, md, json or html", format))
	}
	var changes []plan.Change
	if changesFile != "" {
		raw, err := os.ReadFile(changesFile)
		if err != nil {
			return withCode(exitUsage, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		var doc struct {
			Changes []plan.Change `yaml:"changes"`
		}
		if err := dec.Decode(&doc); err != nil {
			return withCode(exitUsage, fmt.Errorf("%s: %w", changesFile, err))
		}
		if len(doc.Changes) == 0 {
			return withCode(exitUsage, fmt.Errorf("%s lists no changes", changesFile))
		}
		changes = doc.Changes
	}
	st, err := store.Open(ctx, path)
	if err != nil {
		return withCode(exitUsage, err)
	}
	defer func() { _ = st.Close() }()
	snap, err := st.Load(ctx)
	if err != nil {
		return err
	}
	sealed, err := st.Meta(ctx, store.MetaContentHash)
	if err != nil {
		return withCode(exitUsage, fmt.Errorf("%s was not sealed, so collection did not finish: %w", path, err))
	}
	if h := snap.Hash(); h != sealed {
		return withCode(exitUsage, fmt.Errorf("%s changed after collection: content hash %s, sealed as %s", path, h, sealed))
	}
	cat, err := catalog.Default()
	if err != nil {
		return err
	}
	var p *plan.Plan
	if changes != nil {
		p, err = plan.WhatIf(snap, cat, changes, opts.threshold)
		if err != nil {
			return withCode(exitUsage, err)
		}
	} else if p, err = plan.Make(snap, cat, plan.Options{Threshold: opts.threshold, MaxSteps: maxSteps}); err != nil {
		return err
	}
	switch format {
	case "json":
		enc := json.NewEncoder(opts.stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(p)
	case "md":
		err = p.Markdown(opts.stdout)
	case "html":
		err = p.HTML(opts.stdout, version.Version)
	default:
		err = p.Text(opts.stdout)
		if err == nil {
			_, err = fmt.Fprintln(opts.stdout, readOnlyFooter)
		}
	}
	return err
}
