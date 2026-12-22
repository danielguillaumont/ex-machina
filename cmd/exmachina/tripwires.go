package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/catalog"
	"github.com/danielguillaumont/ex-machina/internal/detect"
	"github.com/danielguillaumont/ex-machina/internal/report"
	"github.com/danielguillaumont/ex-machina/internal/store"
)

func newTripwiresCmd(opts *globalOptions) *cobra.Command {
	var format string
	var top int
	cmd := &cobra.Command{
		Use:   "tripwires <snapshot.exm.db>",
		Short: "Rank where one alert catches the most paths to destroying devices",
		Long: `Tripwires ranks the groups, roles, apps and users that paths to wiping,
retiring or deleting devices pass through, by how many identities each one
would catch, then by devices at stake. Each row names the detection rule
(exmachina detections) that alerts on it, or says that none does yet.

An alert on the top rows fires when an attacker takes a step on the way,
before any device is touched. It is a plan: nothing is created or changed.
See docs/detections.md.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "md" && format != "json" {
				return withCode(exitUsage, fmt.Errorf("--format %q: want text, md or json", format))
			}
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
			ts := detect.Tripwires(snap, cat, detect.Options{})
			if top > 0 && len(ts) > top {
				ts = ts[:top]
			}
			return writeTripwires(opts, format, ts)
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "output format: text|md|json")
	cmd.Flags().IntVar(&top, "top", 15, "rows to show (0: all)")
	return cmd
}

var tripwireKinds = map[string]string{
	detect.TripGroup: "group", detect.TripEntraRole: "Entra role", detect.TripIntuneRole: "Intune role",
	detect.TripApp: "app", detect.TripUser: "user",
}

func rulesText(rules []string) string {
	if len(rules) == 0 {
		return "none yet"
	}
	return strings.Join(rules, ", ")
}

func writeTripwires(opts *globalOptions, format string, ts []detect.Tripwire) error {
	ew := &errWriter{w: opts.stdout}
	switch format {
	case "json":
		enc := json.NewEncoder(opts.stdout)
		enc.SetIndent("", "  ")
		if ts == nil {
			ts = []detect.Tripwire{}
		}
		return enc.Encode(ts)
	case "md":
		ew.printf("# Tripwires\n\nWhere one alert catches the most paths to wiping, retiring or deleting devices.\n\n")
		ew.printf("| # | Object | Kind | Identities | Devices at stake | Alerted by | For example |\n|---:|---|---|---:|---:|---|---|\n")
		for i, t := range ts {
			ew.printf("| %d | %s | %s | %d | %d | %s | %s |\n", i+1, mdEscape(t.Name), tripwireKinds[t.Kind], t.Identities, t.Devices,
				rulesText(t.Rules), mdEscape(strings.Join(t.Examples, ", ")))
		}
	default:
		ew.printf("TRIPWIRES  where one alert catches the most paths to wiping, retiring or deleting devices\n\n")
		if len(ts) == 0 {
			ew.printf("  No identity has a path to wipe, retire or delete devices.\n")
		}
		for i, t := range ts {
			ew.printf("  %2d. %s (%s)\n      catches %d %s, up to %d devices. Alerted by: %s\n      for example %s\n",
				i+1, report.TerminalSafe(t.Name), tripwireKinds[t.Kind], t.Identities, plural(t.Identities, "identity", "identities"),
				t.Devices, rulesText(t.Rules), report.TerminalSafe(strings.Join(t.Examples, ", ")))
		}
		ew.printf("\nA plan only: nothing was created or changed. Write the rules with: exmachina detections <snapshot>\n")
		ew.printf("%s\n", readOnlyFooter)
	}
	return ew.err
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "\r", " ").Replace(s)
}
