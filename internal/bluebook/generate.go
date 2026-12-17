package bluebook

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
)

// Fixture file layout (see fixtures/README.md).
const (
	SpecFile       = "tenant.yaml"
	AnswerKeyFile  = "answer-key.yaml"
	GraphDir       = "graph"
	TokenAuditFile = "token-audit.json" //nolint:gosec // a file name, not a credential
	// ExclusionsFile holds the fixture's MAA exclusions. It has the same
	// name and format as the file a tenant owner passes to collect
	// (collect.ExclusionsFile).
	ExclusionsFile = "maa-exclusions.yaml"
	// AgentsFile holds the fixture's declared agents (collect.AgentsFile).
	AgentsFile = "agents.yaml"
)

// Load reads and resolves the fixture in dir.
func Load(dir string) (*Tenant, error) {
	spec, err := LoadSpec(filepath.Join(dir, SpecFile))
	if err != nil {
		return nil, err
	}
	return Resolve(spec)
}

// Render returns every generated file of the fixture: relative path ->
// content. Output is deterministic.
func (t *Tenant) Render() (map[string][]byte, error) {
	entries, err := t.Entries()
	if err != nil {
		return nil, err
	}
	byFile := map[string][]graphhttp.Entry{}
	for _, e := range entries {
		f := fileFor(e.Request.URL)
		byFile[f] = append(byFile[f], e)
	}
	out := map[string][]byte{}
	for f, es := range byFile {
		b, err := json.MarshalIndent(es, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("bluebook: encode %s: %w", f, err)
		}
		out[filepath.ToSlash(filepath.Join(GraphDir, f))] = append(b, '\n')
	}
	perms := append([]string(nil), t.Spec.Token.Permissions...)
	sort.Strings(perms)
	// The token audit has the same shape as a live self-audit, so replay
	// collection treats it exactly like a decoded token.
	audit := auth.Audit{Principal: t.Spec.Token.Principal, TenantID: t.TenantID, AppOnly: t.Spec.Token.AppOnly,
		GraphToken: true, Permissions: perms, WritePermissions: auth.WritePermissionsOf(perms)}
	tok, err := json.MarshalIndent(audit, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("bluebook: encode token audit: %w", err)
	}
	out[TokenAuditFile] = append(tok, '\n')
	out[AsOfFile] = []byte(t.AsOf.Format(time.RFC3339) + "\n")
	if len(t.MAAExclusions) > 0 {
		b, err := t.exclusionsFile()
		if err != nil {
			return nil, err
		}
		out[ExclusionsFile] = b
	}
	if len(t.Agents) > 0 {
		b, err := t.agentsFile()
		if err != nil {
			return nil, err
		}
		out[AgentsFile] = b
	}
	return out, nil
}

// agentsFile renders agents.yaml the way a tenant owner would write it:
// apps by application (client) ID, users by UPN.
func (t *Tenant) agentsFile() ([]byte, error) {
	type entry struct {
		AppID string `yaml:"app_id,omitempty"`
		UPN   string `yaml:"upn,omitempty"`
		Note  string `yaml:"note,omitempty"`
	}
	doc := struct {
		Version int     `yaml:"version"`
		Agents  []entry `yaml:"agents"`
	}{Version: 1}
	for _, a := range t.Agents {
		e := entry{Note: a.Note}
		if a.App != nil {
			e.AppID = a.App.AppID
		} else {
			e.UPN = a.User.UPN
		}
		doc.Agents = append(doc.Agents, e)
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("bluebook: encode %s: %w", AgentsFile, err)
	}
	return append([]byte("# Generated from tenant.yaml by `exmachina fixtures generate`. Do not edit.\n"), b...), nil
}

// exclusionsFile renders maa-exclusions.yaml the way a tenant owner would
// write it: policy display names and application (client) IDs.
func (t *Tenant) exclusionsFile() ([]byte, error) {
	type entry struct {
		Policy string `yaml:"policy"`
		AppID  string `yaml:"app_id"`
		Note   string `yaml:"note,omitempty"`
	}
	doc := struct {
		Version    int     `yaml:"version"`
		Exclusions []entry `yaml:"exclusions"`
	}{Version: 1}
	for _, x := range t.MAAExclusions {
		doc.Exclusions = append(doc.Exclusions, entry{Policy: x.Policy.Name, AppID: x.App.AppID, Note: x.App.Name})
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("bluebook: encode %s: %w", ExclusionsFile, err)
	}
	return append([]byte("# Generated from tenant.yaml by `exmachina fixtures generate`. Do not edit.\n"), b...), nil
}

var (
	guidRe     = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	unsafeFile = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

// fileFor groups entries by endpoint: object IDs and paging tokens are
// dropped, so every group's transitiveMembers lands in one file.
func fileFor(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "misc.json"
	}
	p := guidRe.ReplaceAllString(u.Path, "id")
	p = strings.Trim(unsafeFile.ReplaceAllString(p, "-"), "-")
	return p + ".json"
}

// Write renders the fixture into dir, replacing dir/graph entirely.
func (t *Tenant) Write(dir string) error {
	files, err := t.Render()
	if err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(dir, GraphDir)); err != nil {
		return fmt.Errorf("bluebook: clear graph dir: %w", err)
	}
	for _, f := range []string{ExclusionsFile, AgentsFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("bluebook: clear %s: %w", f, err)
		}
	}
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return fmt.Errorf("bluebook: mkdir: %w", err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil { //nolint:gosec // synthetic fixture data, meant to be committed
			return fmt.Errorf("bluebook: write %s: %w", rel, err)
		}
	}
	return nil
}

// Dirs returns every fixture directory under root (those with a tenant.yaml),
// sorted.
func Dirs(root string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(root, "*", SpecFile))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range matches {
		out = append(out, filepath.Dir(m))
	}
	sort.Strings(out)
	return out, nil
}
