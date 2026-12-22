package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/bluebook"
	"github.com/danielguillaumont/ex-machina/internal/collect"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
	"github.com/danielguillaumont/ex-machina/internal/store"
	"github.com/danielguillaumont/ex-machina/internal/version"
)

func newCollectCmd(opts *globalOptions) *cobra.Command {
	var out, replay, record, exclusions, agents string
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Collect a read-only snapshot of Entra and Intune into a .exm.db file",
		Long: `Collect reads the tenant through Microsoft Graph and writes a snapshot.
Every request is a read; the client refuses anything else.

With --replay, no network is used: responses come from a fixture directory
(fixtures/<name>, or any directory of recorded Graph JSON).

Multi Admin Approval exclusions are not in Microsoft Graph. List them in a
file and pass it with --maa-exclusions (format: docs/permissions.md). With
--replay, maa-exclusions.yaml in the fixture directory is used by default.

Agent identities that Microsoft Entra Agent ID does not mark, such as an MCP
server's service principal, can be listed in a file passed with --agents
(format: docs/permissions.md). With --replay, agents.yaml in the fixture
directory is used by default.

With --record <dir>, every Graph response is also written to <dir> in the
replay format, so "collect --replay <dir>" repeats the collection offline.
The directory must be new or empty. A recording of a real tenant holds real
tenant data: keep it out of the repository, and sanitize it before it
becomes a fixture (docs/m11-lab-run.md). Request headers, and so tokens, are
never recorded.

Exit code 3 means some collectors failed; the snapshot says which.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := store.CheckNew(out); err != nil {
				return withCode(exitUsage, err)
			}
			if record != "" {
				if err := prepareRecording(record); err != nil {
					return withCode(exitUsage, err)
				}
			}
			src, err := openSource(cmd.Context(), opts, replay, record)
			if err != nil {
				return err
			}
			if record != "" {
				if err := writeRecordingAudit(record, src.audit); err != nil {
					return err
				}
				if err := writeRecordingClock(record, src); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(opts.stderr, "recording to %s: it holds real tenant data; do not commit it unsanitized\n", record)
			}
			if err := src.loadFiles(exclusions, agents, replay); err != nil {
				return withCode(exitUsage, err)
			}
			return runCollect(cmd.Context(), opts, src, out)
		},
	}
	cmd.Flags().StringVar(&out, "out", "tenant.exm.db", "snapshot path (must end in .exm.db; never overwritten)")
	cmd.Flags().StringVar(&replay, "replay", "", "collect from a fixture directory instead of the network")
	cmd.Flags().StringVar(&record, "record", "", "also write every Graph response to this new directory, in the replay format")
	cmd.Flags().StringVar(&exclusions, "maa-exclusions", "", "YAML file listing apps excluded from MAA access policies")
	cmd.Flags().StringVar(&agents, "agents", "", "YAML file listing identities that are AI agents (EXM-R-007)")
	return cmd
}

// source is where a collection reads from.
type source struct {
	client *graphhttp.Client
	audit  auth.Audit
	name   string           // "live" or "replay:<dir>"
	now    func() time.Time // collection clock; nil means time.Now

	exclusions     *collect.Exclusions // nil when no file was given
	exclusionsFrom string              // "file:<name>"

	agents     *collect.Agents // nil when no file was given
	agentsFrom string          // "file:<name>"
}

// resolveFiles matches the user-supplied files to collected objects and
// stores the result. Exclusions name policies and agents name principals,
// so both are resolved after collection. On error the snapshot stays
// unsealed and analyze refuses it.
func resolveFiles(ctx context.Context, src *source, st *store.Store) error {
	if src.exclusions == nil && src.agents == nil {
		return nil
	}
	snap, err := st.Load(ctx)
	if err != nil {
		return err
	}
	var recs []any
	if src.exclusions != nil {
		xs, err := src.exclusions.Resolve(snap.MAAPolicies, src.exclusionsFrom)
		if err != nil {
			return withCode(exitUsage, err)
		}
		for _, x := range xs {
			recs = append(recs, x)
		}
	}
	if src.agents != nil {
		as, err := src.agents.Resolve(snap, src.agentsFrom)
		if err != nil {
			return withCode(exitUsage, err)
		}
		for _, a := range as {
			recs = append(recs, a)
		}
	}
	for _, r := range recs {
		if err := st.Insert(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// loadFiles reads the user-supplied files that Graph cannot provide: MAA
// exclusions and declared agents.
func (s *source) loadFiles(exclusions, agents, replay string) error {
	if err := s.loadExclusions(exclusions, replay); err != nil {
		return err
	}
	return s.loadAgents(agents, replay)
}

// loadAgents reads the agents file: path if set, otherwise agents.yaml in
// the replay directory if it exists.
func (s *source) loadAgents(path, replay string) error {
	if path == "" && replay != "" {
		p := filepath.Join(replay, collect.AgentsFile)
		if _, err := os.Stat(p); err == nil {
			path = p
		}
	}
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("agents: %w", err)
	}
	a, err := collect.ParseAgents(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	s.agents, s.agentsFrom = a, "file:"+filepath.Base(path)
	return nil
}

// loadExclusions reads the MAA exclusions file: path if set, otherwise
// maa-exclusions.yaml in the replay directory if it exists.
func (s *source) loadExclusions(path, replay string) error {
	if path == "" && replay != "" {
		p := filepath.Join(replay, collect.ExclusionsFile)
		if _, err := os.Stat(p); err == nil {
			path = p
		}
	}
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("maa exclusions: %w", err)
	}
	e, err := collect.ParseExclusions(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	s.exclusions, s.exclusionsFrom = e, "file:"+filepath.Base(path)
	return nil
}

// openSource opens the live tenant, or a replay directory. With record set,
// responses are also recorded there. The recorder sits under the read-only
// guard (graphhttp.New wraps Transport), so it only ever sees allowed reads.
func openSource(ctx context.Context, opts *globalOptions, replay, record string) (*source, error) {
	if replay != "" {
		return openReplay(replay, record)
	}
	ts, err := opts.tokenSource(opts)
	if err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("credentials: %w", err))
	}
	tok, err := ts.Token(ctx)
	if err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("get token: %w", err))
	}
	audit, err := auth.SelfAudit(tok)
	if err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("read token: %w", err))
	}
	if !audit.GraphToken {
		return nil, withCode(exitUsage, errors.New("the token is not for Microsoft Graph"))
	}
	c, err := graphhttp.New(graphhttp.Options{Transport: recording(graphhttp.LiveTransport(), record), Tokens: ts, Logger: opts.logger,
		UserAgent: "exmachina/" + version.Version})
	if err != nil {
		return nil, err
	}
	return &source{client: c, audit: audit, name: "live"}, nil
}

func openReplay(dir, record string) (*source, error) {
	graphDir := filepath.Join(dir, bluebook.GraphDir)
	if _, err := os.Stat(graphDir); err != nil {
		graphDir = dir // a plain directory of recorded entries
	}
	rt, err := graphhttp.LoadReplay(graphDir)
	if err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("replay: %w", err))
	}
	c, err := graphhttp.New(graphhttp.Options{Transport: recording(rt, record), Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		return nil, err
	}
	src := &source{client: c, name: "replay:" + filepath.ToSlash(dir)}
	// Sign-in ages are measured from the fixture's as-of time, so a
	// replay gives the same snapshot on any day.
	if raw, err := os.ReadFile(filepath.Join(dir, bluebook.AsOfFile)); err == nil {
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, withCode(exitUsage, fmt.Errorf("replay: %s: %w", bluebook.AsOfFile, err))
		}
		src.now = func() time.Time { return at }
	}
	raw, err := os.ReadFile(filepath.Join(dir, bluebook.TokenAuditFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		src.audit = auth.Audit{Principal: "replay", GraphToken: true}
	case err != nil:
		return nil, fmt.Errorf("replay: %w", err)
	default:
		if err := json.Unmarshal(raw, &src.audit); err != nil {
			return nil, withCode(exitUsage, fmt.Errorf("replay: %s: %w", bluebook.TokenAuditFile, err))
		}
		// Never trust a recorded classification; derive it the same way
		// as for a live token.
		src.audit.WritePermissions = auth.WritePermissionsOf(src.audit.Permissions)
	}
	return src, nil
}

// closeStore closes a snapshot and returns the error from its final sync.
// Tests replace it to simulate a failed sync.
var closeStore = func(st *store.Store) error { return st.Close() }

func runCollect(ctx context.Context, opts *globalOptions, src *source, out string) error {
	if src.audit.HasWrite() {
		_, _ = fmt.Fprintf(opts.stderr, "warning: the collecting identity holds write permissions (EXM-R-008): %s\n"+
			"Ex Machina only reads, but a read-only identity is safer. See docs/permissions.md.\n",
			strings.Join(src.audit.WritePermissions, ", "))
	}
	st, err := store.Create(ctx, out)
	if err != nil {
		return withCode(exitUsage, err)
	}
	defer func() { _ = st.Close() }() // only on an early return; Close is idempotent
	res, hash, err := collectInto(ctx, opts, src, st)
	if err != nil {
		return err
	}
	// Close syncs the new snapshot to disk (ADR-018). A failure there means
	// the snapshot may not be on disk, so it fails the command before any
	// success is printed.
	if err := closeStore(st); err != nil {
		return err
	}
	if err := printRuns(opts.stdout, res, out, hash); err != nil {
		return err
	}
	if res.Partial() {
		return withCode(exitPartial, fmt.Errorf("partial collection: %s failed", strings.Join(res.Failed(), ", ")))
	}
	return nil
}

// collectInto records the source and token audit in st, runs every
// collector into it, and seals it.
func collectInto(ctx context.Context, opts *globalOptions, src *source, st *store.Store) (*collect.Result, string, error) {
	meta := map[string]string{
		store.MetaCreatedAt:   time.Now().UTC().Format(time.RFC3339),
		store.MetaToolVersion: version.Version,
		store.MetaTenantID:    src.audit.TenantID,
		store.MetaSource:      src.name,
	}
	for k, v := range meta {
		if err := st.SetMeta(ctx, k, v); err != nil {
			return nil, "", err
		}
	}
	if err := st.Insert(ctx, store.TokenAudit{Principal: src.audit.Principal, AppOnly: src.audit.AppOnly,
		Permissions: src.audit.Permissions, WritePermissions: src.audit.WritePermissions}); err != nil {
		return nil, "", err
	}
	res, err := collect.Run(ctx, collect.Options{Client: src.client, Sink: st, Logger: opts.logger, Now: src.now})
	if err != nil {
		return nil, "", fmt.Errorf("collect: %w", err)
	}
	if err := resolveFiles(ctx, src, st); err != nil {
		return nil, "", err
	}
	hash, err := st.Seal(ctx)
	if err != nil {
		return nil, "", err
	}
	return res, hash, nil
}

func printRuns(w io.Writer, res *collect.Result, out, hash string) error {
	ew := &errWriter{w: w}
	// records counts every row a collector stored, related rows included
	// (group members, role definitions and their permissions, app roles),
	// so it is larger than the number of objects of that kind.
	ew.printf("  %-17s %-7s %6s  (%s)\n", "collector", "status", "rows", "api")
	for _, r := range res.Runs {
		line := fmt.Sprintf("  %-17s %-7s %6d  (%s)", r.Name, r.Status, r.Items, r.APIVersion)
		if r.Error != "" {
			line += "  " + r.Error
		}
		ew.printf("%s\n", line)
	}
	ew.printf("snapshot %s\nhash     %s\n", out, hash)
	return ew.err
}
