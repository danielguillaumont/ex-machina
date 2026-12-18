package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/opengraph"
	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func newExportCmd(opts *globalOptions) *cobra.Command {
	export := &cobra.Command{
		Use:   "export",
		Short: "Export the analyzed graph to other tools",
	}
	var out, azLinks string
	var noLinks bool
	og := &cobra.Command{
		Use:   "opengraph <snapshot.exm.db>",
		Short: "Export BloodHound OpenGraph JSON files",
		Long: `Export writes the graph of a snapshot as BloodHound OpenGraph JSON
(BloodHound CE v8.0.0 or later, PostgreSQL backend).

Two files are written:
  --out       the Ex Machina graph, with metadata.source_kind "ExMachina".
              Every node has an EXM_ kind and an EXM. ID.
  --az-links  EXM_SameAs edges from AzureHound's AZ nodes to the EXM nodes,
              with no metadata. Upload it after the AzureHound data and the
              graph file. Deleting the ExMachina data source then leaves the
              AzureHound nodes in place.

See docs/bloodhound.md for kinds, upload steps and Cypher queries.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if azLinks == "" {
				azLinks = strings.TrimSuffix(out, ".json") + ".az-links.json"
			}
			for _, p := range []string{out, azLinks} {
				if err := checkOutputPath("export", p); err != nil {
					return err
				}
			}
			if !noLinks && samePath(azLinks, out) {
				return withCode(exitUsage, fmt.Errorf("--out and --az-links are both %s", out))
			}
			res, err := exportOpenGraph(cmd, opts, args[0])
			if err != nil {
				return err
			}
			for _, w := range res.Warnings {
				_, _ = fmt.Fprintf(opts.stderr, "warning: %s\n", report.TerminalSafe(w))
			}
			if err := writeJSON(out, res.Graph); err != nil {
				return err
			}
			ew := &errWriter{w: opts.stdout}
			ew.printf("wrote %s (%d nodes, %d edges)\n", out, len(res.Graph.Graph.Nodes), len(res.Graph.Graph.Edges))
			if !noLinks {
				if err := writeJSON(azLinks, res.Links); err != nil {
					return err
				}
				ew.printf("wrote %s (%d links to AzureHound nodes)\n", azLinks, len(res.Links.Graph.Edges))
			}
			return ew.err
		},
	}
	og.Flags().StringVar(&out, "out", "exmachina.opengraph.json", "graph payload path")
	og.Flags().StringVar(&azLinks, "az-links", "", "AzureHound links payload path (default: --out with .az-links.json)")
	og.Flags().BoolVar(&noLinks, "no-az-links", false, "do not write the AzureHound links payload")
	export.AddCommand(og, newExportAttackCmd(opts))
	return export
}

func newExportAttackCmd(opts *globalOptions) *cobra.Command {
	var out, acceptedPath string
	cmd := &cobra.Command{
		Use:   "attack-navigator <snapshot.exm.db>",
		Short: "Export the findings as a MITRE ATT&CK Navigator layer",
		Long: `Export writes an ATT&CK Navigator layer (layer format 4.5, enterprise
domain) for a snapshot. Each technique an attacker could use because of a
finding is scored by its most severe finding: 4 critical, 3 high, 2 medium,
1 low. Each comment lists the findings, and each link opens a finding's
page. Open the file in the Navigator with "Open Existing Layer".

The mapping is catalogs/attack.yaml; docs/attack.md explains it.
Accepted risks (--accepted-risks) are left out.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutputPath("export", out); err != nil {
				return err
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
			l, err := report.AttackNavigatorLayer(r)
			if err != nil {
				return err
			}
			// A failed check is a bug in the exporter, not in the tenant.
			if err := report.CheckNavigatorLayer(l); err != nil {
				return fmt.Errorf("attack-navigator: the layer breaks the layer format: %w", err)
			}
			if err := writeOutput(out, func(w io.Writer) error { return report.RenderNavigatorLayer(w, l) }); err != nil {
				return err
			}
			ew := &errWriter{w: opts.stdout}
			ew.printf("wrote %s (%d techniques, ATT&CK %s)\n", out, len(l.Techniques), l.Versions.Attack)
			return ew.err
		},
	}
	cmd.Flags().StringVar(&out, "out", "exmachina.attack-layer.json", "layer path")
	addAcceptedFlag(cmd, &acceptedPath)
	return cmd
}

func exportOpenGraph(cmd *cobra.Command, opts *globalOptions, path string) (*opengraph.Result, error) {
	ctx := cmd.Context()
	st, err := store.Open(ctx, path)
	if err != nil {
		return nil, withCode(exitUsage, err)
	}
	defer func() { _ = st.Close() }()
	a, err := currentAnalysis(ctx, opts, st, cmd.Flags().Changed("threshold"))
	if err != nil {
		return nil, err
	}
	snap, err := st.Load(ctx)
	if err != nil {
		return nil, err
	}
	tenant, err := st.Meta(ctx, store.MetaTenantID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	cat, err := catalog.Default()
	if err != nil {
		return nil, err
	}
	res, err := opengraph.Export(opengraph.Input{Snapshot: snap, TenantID: tenant, Catalog: cat, Analysis: a})
	if err != nil {
		return nil, err
	}
	// A failed check is a bug in the exporter, not in the tenant.
	if err := opengraph.Check(res.Graph, true); err != nil {
		return nil, fmt.Errorf("opengraph: the graph payload breaks BloodHound's rules: %w", err)
	}
	if err := opengraph.Check(res.Links, false); err != nil {
		return nil, fmt.Errorf("opengraph: the links payload breaks BloodHound's rules: %w", err)
	}
	return res, nil
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeOutput(path, func(w io.Writer) error {
		_, err := w.Write(append(raw, '\n'))
		return err
	})
}
