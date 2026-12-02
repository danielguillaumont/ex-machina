package watch

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Column maps one normalized field to a KQL expression.
type Column struct {
	Expr     string  `yaml:"expr"`
	Source   string  `yaml:"source"`
	Verified *string `yaml:"verified"`
}

// KQLMap is where a log lives in Log Analytics.
type KQLMap struct {
	Table   string            `yaml:"table"`
	Source  string            `yaml:"source"`
	Columns map[string]Column `yaml:"columns"`
}

// SigmaMap is a log's Sigma logsource and field names.
type SigmaMap struct {
	Product string            `yaml:"product"`
	Service string            `yaml:"service"`
	Source  string            `yaml:"source"`
	Fields  map[string]string `yaml:"fields"`
}

// LogMap is one entry of catalogs/watch/logs.yaml.
type LogMap struct {
	Log   Log       `yaml:"log"`
	KQL   KQLMap    `yaml:"kql"`
	Sigma *SigmaMap `yaml:"sigma,omitempty"`
}

// LogMaps is catalogs/watch/logs.yaml.
type LogMaps struct {
	Version int      `yaml:"version"`
	Logs    []LogMap `yaml:"logs"`
}

var (
	kqlIdent  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	sigmaName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)
)

// LoadLogMaps reads and validates logs.yaml from fsys.
func LoadLogMaps(fsys fs.FS) (*LogMaps, error) {
	raw, err := fs.ReadFile(fsys, "logs.yaml")
	if err != nil {
		return nil, fmt.Errorf("load logs.yaml: %w", err)
	}
	var m LogMaps
	if err := decodeStrict(raw, &m); err != nil {
		return nil, fmt.Errorf("logs.yaml: %w", err)
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("logs.yaml: version must be 1, got %d", m.Version)
	}
	seen := map[Log]bool{}
	for _, l := range m.Logs {
		if err := l.validate(); err != nil {
			return nil, fmt.Errorf("logs.yaml: %s: %w", l.Log, err)
		}
		if seen[l.Log] {
			return nil, fmt.Errorf("logs.yaml: %s listed twice", l.Log)
		}
		seen[l.Log] = true
	}
	return &m, nil
}

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

func (l LogMap) validate() error {
	if !l.Log.Valid() {
		return errors.New("unknown log")
	}
	if !kqlIdent.MatchString(l.KQL.Table) || !httpsURL(l.KQL.Source) {
		return errors.New("kql needs a table name and an https source")
	}
	for _, need := range []string{"time", "action"} {
		if _, ok := l.KQL.Columns[need]; !ok {
			return fmt.Errorf("kql needs a %s column", need)
		}
	}
	for name, c := range l.KQL.Columns {
		switch {
		case name != "time" && !validField(name):
			return fmt.Errorf("kql column for unknown field %q", name)
		case c.Expr == "" || strings.ContainsAny(c.Expr, "\n\r|;"):
			return fmt.Errorf("kql column %s: expression must be one line with no pipe or semicolon", name)
		case !httpsURL(c.Source):
			return fmt.Errorf("kql column %s: needs an https source", name)
		case c.Verified != nil && !dateRe.MatchString(*c.Verified):
			return fmt.Errorf("kql column %s: verified must be a date or null", name)
		}
	}
	if s := l.Sigma; s != nil {
		if !sigmaName.MatchString(s.Product) || !sigmaName.MatchString(s.Service) || !httpsURL(s.Source) {
			return errors.New("sigma needs a product, a service and an https source")
		}
		for f, name := range s.Fields {
			if !validField(f) || !sigmaName.MatchString(name) {
				return fmt.Errorf("sigma field %s: %q", f, name)
			}
		}
	}
	return nil
}

func (m *LogMaps) get(l Log) (*LogMap, error) {
	for i := range m.Logs {
		if m.Logs[i].Log == l {
			return &m.Logs[i], nil
		}
	}
	return nil, fmt.Errorf("logs.yaml has no entry for %s", l)
}

// todo is the token that stands in for an unknown name. It is not a valid
// identifier anywhere it is used, so an incomplete query fails to run
// instead of matching more than the rule means.
func todo(what string) string {
	return "TODO_VERIFY_" + strings.NewReplacer(".", "_", "-", "_").Replace(what)
}

// span formats a window as a KQL timespan and Sigma timespan: whole hours,
// minutes or seconds.
func span(d time.Duration) (string, error) {
	switch {
	case d <= 0:
		return "", fmt.Errorf("window %s must be positive", d)
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour), nil
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute), nil
	case d%time.Second == 0:
		return fmt.Sprintf("%ds", d/time.Second), nil
	}
	return "", fmt.Errorf("window %s must be whole seconds", d)
}

// rawNames returns the raw names for a rule's actions, without duplicates,
// or nil if any action has none yet or its names are not verified. An
// unverified name could match nothing, so it is treated as unknown.
func rawNames(v *Vocabulary, l Log, actions []string) []string {
	var out []string
	for _, a := range actions {
		for _, e := range v.Actions {
			if e.Log == l && e.Action == a {
				if len(e.Raw) == 0 || e.Verified == nil {
					return nil
				}
				for _, r := range e.Raw {
					if !slices.Contains(out, r) {
						out = append(out, r)
					}
				}
			}
		}
	}
	return out
}
