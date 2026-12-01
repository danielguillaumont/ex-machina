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
	var out, replay, exclusions string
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

Exit code 3 means some collectors failed; the snapshot says which.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := store.CheckPath(out); err != nil {
				return withCode(exitUsage, err)
			}
			src, err := openSource(cmd.Context(), opts, replay)
			if err != nil {
				return err
			}
			if err := src.loadExclusions(exclusions, replay); err != nil {
				return withCode(exitUsage, err)
			}
			return runCollect(cmd.Context(), opts, src, out)
		},
	}
	cmd.Flags().StringVar(&out, "out", "tenant.exm.db", "snapshot path (must end in .exm.db; never overwritten)")
	cmd.Flags().StringVar(&replay, "replay", "", "collect from a fixture directory instead of the network")
	cmd.Flags().StringVar(&exclusions, "maa-exclusions", "", "YAML file listing apps excluded from MAA access policies")
	return cmd
}

// source is where a collection reads from.
type source struct {
	client *graphhttp.Client
	audit  auth.Audit
	name   string // "live" or "replay:<dir>"

	exclusions     *collect.Exclusions // nil when no file was given
	exclusionsFrom string              // "file:<name>"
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

func openSource(ctx context.Context, opts *globalOptions, replay string) (*source, error) {
	if replay != "" {
		return openReplay(replay)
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
	c, err := graphhttp.New(graphhttp.Options{Transport: graphhttp.LiveTransport(), Tokens: ts, Logger: opts.logger,
		UserAgent: "exmachina/" + version.Version})
	if err != nil {
		return nil, err
	}
	return &source{client: c, audit: audit, name: "live"}, nil
}

func openReplay(dir string) (*source, error) {
	graphDir := filepath.Join(dir, bluebook.GraphDir)
	if _, err := os.Stat(graphDir); err != nil {
		graphDir = dir // a plain directory of recorded entries
	}
	rt, err := graphhttp.LoadReplay(graphDir)
	if err != nil {
		return nil, withCode(exitUsage, fmt.Errorf("replay: %w", err))
	}
	c, err := graphhttp.New(graphhttp.Options{Transport: rt, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		return nil, err
	}
	src := &source{client: c, name: "replay:" + filepath.ToSlash(dir)}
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
	defer func() { _ = st.Close() }()
	res, hash, err := collectInto(ctx, opts, src, st)
	if err != nil {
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
	res, err := collect.Run(ctx, collect.Options{Client: src.client, Sink: st, Logger: opts.logger})
	if err != nil {
		return nil, "", fmt.Errorf("collect: %w", err)
	}
	if src.exclusions != nil {
		// Exclusions name policies, so they are resolved after collection.
		// On error the snapshot stays unsealed and analyze refuses it.
		snap, err := st.Load(ctx)
		if err != nil {
			return nil, "", err
		}
		recs, err := src.exclusions.Resolve(snap.MAAPolicies, src.exclusionsFrom)
		if err != nil {
			return nil, "", withCode(exitUsage, err)
		}
		for _, r := range recs {
			if err := st.Insert(ctx, r); err != nil {
				return nil, "", err
			}
		}
	}
	hash, err := st.Seal(ctx)
	if err != nil {
		return nil, "", err
	}
	return res, hash, nil
}

func printRuns(w io.Writer, res *collect.Result, out, hash string) error {
	ew := &errWriter{w: w}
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
