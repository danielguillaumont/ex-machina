package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/detect"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func newDetectionsCmd(opts *globalOptions) *cobra.Command {
	var out string
	var bulk int
	cmd := &cobra.Command{
		Use:   "detections <snapshot.exm.db>",
		Short: "Write KQL detection rules that name this tenant's dangerous identities",
		Long: `Detections writes Microsoft Sentinel / Log Analytics (KQL) rules tailored
to one snapshot. Each rule watches the few objects an attacker needs in this
tenant: the identities that can wipe devices, the apps excluded from Multi
Admin Approval, the approver groups and approvers, the Conditional Access
policies, and the apps that can wipe devices.

For each rule it writes three files to --out:
  <ID>.kql        the rule
  <ID>.fire.kql   the rule over an inline synthetic log that must return rows
  <ID>.quiet.kql  the rule over near misses that must return none
Run the test files in Log Analytics to check a rule before enabling it.

Nothing is sent anywhere. Regenerate the rules after each snapshot, because
the identities they name change. See docs/detections.md.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := store.Open(ctx, args[0])
			if err != nil {
				return withCode(exitUsage, err)
			}
			defer func() { _ = st.Close() }()
			// Checks the seal before the data is used.
			if _, err := currentAnalysis(ctx, opts, st, false); err != nil {
				return err
			}
			snap, err := st.Load(ctx)
			if err != nil {
				return err
			}
			cat, err := catalog.Default()
			if err != nil {
				return err
			}
			rules, skipped := detect.Rules(snap, cat, detect.Options{Bulk: bulk})
			if err := os.MkdirAll(out, 0o750); err != nil {
				return fmt.Errorf("detections: %w", err)
			}
			ew := &errWriter{w: opts.stdout}
			for _, r := range rules {
				fire, quiet := r.Samples()
				files := map[string]string{
					r.ID + ".kql":       detect.KQL(r),
					r.ID + ".fire.kql":  detect.KQLTest(r, fire),
					r.ID + ".quiet.kql": detect.KQLTest(r, quiet),
				}
				for _, name := range []string{r.ID + ".kql", r.ID + ".fire.kql", r.ID + ".quiet.kql"} {
					body := files[name]
					if err := writeOutput(filepath.Join(out, name), func(w io.Writer) error {
						_, err := io.WriteString(w, body)
						return err
					}); err != nil {
						return err
					}
				}
				ew.printf("%s  %s (%d watched)\n", r.ID, r.Name, len(r.Watching))
			}
			for _, s := range skipped {
				ew.printf("skipped %s\n", s)
			}
			ew.printf("wrote %d %s to %s\n", len(rules), plural(len(rules), "rule", "rules"), out)
			return ew.err
		},
	}
	cmd.Flags().StringVar(&out, "out", "detections", "directory for the rule files")
	cmd.Flags().IntVar(&bulk, "bulk", 5, "devices per 5 minutes that make EXM-D-001 fire")
	return cmd
}
