package watch

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Stage is where a rule sits on the kill chain (BUILD_PLAN.md §2.7).
type Stage string

// Stages, from earliest to latest.
const (
	StagePrecursor Stage = "precursor"
	StageStaging   Stage = "staging"
	StageImpact    Stage = "impact"
)

// Stages lists every stage in kill-chain order.
var Stages = []Stage{StagePrecursor, StageStaging, StageImpact}

// Severities match Session 1's finding severities.
var Severities = []string{"critical", "high", "medium", "low"}

// Op is a condition operator. Matching is case-insensitive, as in KQL's
// =~ and in~ and Sigma's default.
type Op string

// Operators.
const (
	OpEquals    Op = "equals"
	OpNotEquals Op = "not_equals"
	OpIn        Op = "in"
	OpNotIn     Op = "not_in"
	OpPrefix    Op = "prefix"
	OpContains  Op = "contains"
	OpInList    Op = "in_list"     // value is in a named list from the params file
	OpNotInList Op = "not_in_list" // value is not in a named list
)

// Cond is one condition. All conditions of a rule must hold (AND).
type Cond struct {
	Field  string   `yaml:"field"`
	Op     Op       `yaml:"op"`
	Value  string   `yaml:"value,omitempty"`
	Values []string `yaml:"values,omitempty"`
	List   string   `yaml:"list,omitempty"`
}

// Duration is a time.Duration written as "10m" in YAML.
type Duration time.Duration

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Threshold turns a rule into a count over a sliding window: it fires when
// Count matching events with the same By value fall within Window.
type Threshold struct {
	Count  int      `yaml:"count"`
	Window Duration `yaml:"window"`
	By     string   `yaml:"by"`
}

// Reference is a source for why the rule exists. Date is the day it was
// last read and checked (YYYY-MM-DD).
type Reference struct {
	Title string `yaml:"title"`
	URL   string `yaml:"url"`
	Date  string `yaml:"date"`
}

// Replays names the fixture streams that must fire the rule and those that
// must keep it quiet (BUILD_PLAN.md §2.12).
type Replays struct {
	Fires []string `yaml:"fires"`
	Quiet []string `yaml:"quiet"`
}

// Rule is one detection rule.
type Rule struct {
	ID          string      `yaml:"id"`
	Title       string      `yaml:"title"`
	Stage       Stage       `yaml:"stage"`
	Severity    string      `yaml:"severity"`
	Log         Log         `yaml:"log"`
	Description string      `yaml:"description"`
	Where       []Cond      `yaml:"where"`
	Threshold   *Threshold  `yaml:"threshold,omitempty"`
	References  []Reference `yaml:"references"`
	Replays     Replays     `yaml:"replays"`
}

// Action is one entry in the normalized action vocabulary.
type Action struct {
	Action      string   `yaml:"action"`
	Log         Log      `yaml:"log"`
	Description string   `yaml:"description"`
	Raw         []string `yaml:"raw"`
	Source      *string  `yaml:"source"`
	Verified    *string  `yaml:"verified"`
}

// Vocabulary is catalogs/watch/vocabulary.yaml.
type Vocabulary struct {
	Version int      `yaml:"version"`
	Actions []Action `yaml:"actions"`
}

// Has reports whether action is defined for log.
func (v *Vocabulary) Has(log Log, action string) bool {
	return slices.ContainsFunc(v.Actions, func(a Action) bool { return a.Log == log && a.Action == action })
}

// Catalog is the vocabulary and every rule, sorted by ID.
type Catalog struct {
	Vocabulary Vocabulary
	Rules      []Rule
}

var (
	ruleID    = regexp.MustCompile(`^EXM-W-\d{3}$`)
	actionRe  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	listName  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	replayRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	dateRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	knownOps  = []Op{OpEquals, OpNotEquals, OpIn, OpNotIn, OpPrefix, OpContains, OpInList, OpNotInList}
	errNoRule = errors.New("no rules")
)

// Load reads vocabulary.yaml and rules/*.yaml from fsys and validates them.
func Load(fsys fs.FS) (*Catalog, error) {
	var c Catalog
	raw, err := fs.ReadFile(fsys, "vocabulary.yaml")
	if err != nil {
		return nil, fmt.Errorf("load vocabulary: %w", err)
	}
	if err := decodeStrict(raw, &c.Vocabulary); err != nil {
		return nil, fmt.Errorf("vocabulary.yaml: %w", err)
	}
	if err := c.Vocabulary.validate(); err != nil {
		return nil, fmt.Errorf("vocabulary.yaml: %w", err)
	}
	names, err := fs.Glob(fsys, "rules/*.yaml")
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	if len(names) == 0 {
		return nil, errNoRule
	}
	seen := map[string]string{}
	for _, name := range names {
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", name, err)
		}
		var r Rule
		if err := decodeStrict(raw, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if err := r.validate(&c.Vocabulary); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if want := r.ID + ".yaml"; path.Base(name) != want {
			return nil, fmt.Errorf("%s: file name must be %s", name, want)
		}
		if prev, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("%s: duplicate rule ID %s (also in %s)", name, r.ID, prev)
		}
		seen[r.ID] = name
		c.Rules = append(c.Rules, r)
	}
	sort.Slice(c.Rules, func(i, j int) bool { return c.Rules[i].ID < c.Rules[j].ID })
	return &c, nil
}

func decodeStrict(raw []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	return dec.Decode(v)
}

func (v *Vocabulary) validate() error {
	if v.Version != 1 {
		return fmt.Errorf("version must be 1, got %d", v.Version)
	}
	if len(v.Actions) == 0 {
		return errors.New("no actions")
	}
	type key struct {
		log    Log
		action string
	}
	seen := map[key]bool{}
	for i, a := range v.Actions {
		switch {
		case !actionRe.MatchString(a.Action):
			return fmt.Errorf("actions[%d]: action %q must look like noun.verb", i, a.Action)
		case !a.Log.Valid():
			return fmt.Errorf("%s: unknown log %q", a.Action, a.Log)
		case a.Description == "":
			return fmt.Errorf("%s: missing description", a.Action)
		case seen[key{a.Log, a.Action}]:
			return fmt.Errorf("%s: defined twice for %s", a.Action, a.Log)
		}
		seen[key{a.Log, a.Action}] = true
		// CLAUDE.md rule 3: raw names are API facts, so they need a source,
		// and a verified date or an explicit null.
		if len(a.Raw) > 0 && (a.Source == nil || *a.Source == "") {
			return fmt.Errorf("%s: raw names need a source", a.Action)
		}
		if a.Verified != nil && !dateRe.MatchString(*a.Verified) {
			return fmt.Errorf("%s: verified must be a date or null", a.Action)
		}
		for j, r := range a.Raw {
			if strings.TrimSpace(r) == "" || slices.Contains(a.Raw[:j], r) {
				return fmt.Errorf("%s: raw name %q is empty or listed twice", a.Action, r)
			}
		}
		if a.Verified != nil && len(a.Raw) == 0 {
			return fmt.Errorf("%s: verified with no raw names", a.Action)
		}
	}
	return nil
}

// groupFields are the fields a threshold may group by: ReadEvents requires
// both on every event.
var groupFields = []string{"actor", "action"}

func (r *Rule) validate(v *Vocabulary) error {
	switch {
	case !ruleID.MatchString(r.ID):
		return fmt.Errorf("id %q must look like EXM-W-001", r.ID)
	case r.Title == "":
		return errors.New("missing title")
	case !slices.Contains(Stages, r.Stage):
		return fmt.Errorf("unknown stage %q", r.Stage)
	case !slices.Contains(Severities, r.Severity):
		return fmt.Errorf("unknown severity %q", r.Severity)
	case !r.Log.Valid():
		return fmt.Errorf("unknown log %q", r.Log)
	case r.Description == "":
		return errors.New("missing description")
	case len(r.Where) == 0:
		return errors.New("no conditions")
	}
	hasAction := false
	for i, c := range r.Where {
		if err := c.validate(); err != nil {
			return fmt.Errorf("where[%d]: %w", i, err)
		}
		if c.Field != "action" {
			continue
		}
		// Every action a rule names must be in the vocabulary for its log, so
		// that the export can translate it.
		for _, a := range c.values() {
			if !v.Has(r.Log, a) {
				return fmt.Errorf("where[%d]: action %q is not in the vocabulary for %s", i, a, r.Log)
			}
		}
		if c.Op == OpEquals || c.Op == OpIn {
			hasAction = true
		}
	}
	if !hasAction {
		// Without a positive action filter a rule would scan every event of
		// its log, and the KQL and Sigma exports could not select by operation.
		return errors.New("needs an action condition with equals or in")
	}
	if t := r.Threshold; t != nil {
		switch {
		case t.Count < 2:
			return errors.New("threshold count must be at least 2")
		case t.Window <= 0:
			return errors.New("threshold window must be positive")
		case !slices.Contains(groupFields, t.By):
			// Grouping on a field an event may lack would count unrelated
			// events together under "".
			return fmt.Errorf("threshold by: %q must be one of %v, which every event has", t.By, groupFields)
		}
	}
	if len(r.References) == 0 {
		return errors.New("needs at least one reference")
	}
	for i, ref := range r.References {
		u, err := url.Parse(ref.URL)
		switch {
		case ref.Title == "":
			return fmt.Errorf("references[%d]: missing title", i)
		case err != nil || u.Scheme != "https" || u.Host == "":
			return fmt.Errorf("references[%d]: url must be https", i)
		case !dateRe.MatchString(ref.Date):
			return fmt.Errorf("references[%d]: date must be YYYY-MM-DD", i)
		}
	}
	if len(r.Replays.Fires) == 0 || len(r.Replays.Quiet) == 0 {
		return errors.New("needs at least one replay that fires it and one that keeps it quiet")
	}
	for _, n := range append(slices.Clone(r.Replays.Fires), r.Replays.Quiet...) {
		if !replayRe.MatchString(n) {
			return fmt.Errorf("replay name %q", n)
		}
		if slices.Contains(r.Replays.Fires, n) && slices.Contains(r.Replays.Quiet, n) {
			return fmt.Errorf("replay %s is listed as both fires and quiet", n)
		}
	}
	return nil
}

func (c Cond) validate() error {
	if !validField(c.Field) {
		return fmt.Errorf("unknown field %q", c.Field)
	}
	one, many, list := c.Value != "", len(c.Values) > 0, c.List != ""
	switch c.Op {
	case OpEquals, OpNotEquals, OpPrefix, OpContains:
		if !one || many || list {
			return fmt.Errorf("%s needs value only", c.Op)
		}
	case OpIn, OpNotIn:
		if one || !many || list {
			return fmt.Errorf("%s needs values only", c.Op)
		}
		if slices.Contains(c.Values, "") {
			return fmt.Errorf("%s: empty value", c.Op)
		}
	case OpInList, OpNotInList:
		if one || many || !list {
			return fmt.Errorf("%s needs list only", c.Op)
		}
		if !listName.MatchString(c.List) {
			return fmt.Errorf("list name %q", c.List)
		}
	default:
		return fmt.Errorf("unknown op %q (want one of %v)", c.Op, knownOps)
	}
	if c.Field == "action" && (c.Op == OpPrefix || c.Op == OpContains || c.Op == OpInList || c.Op == OpNotInList) {
		return fmt.Errorf("action supports equals, not_equals, in and not_in only, got %s", c.Op)
	}
	return nil
}

// values returns the literal values a condition names.
func (c Cond) values() []string {
	if c.Value != "" {
		return []string{c.Value}
	}
	return c.Values
}

// Lists returns the names of the lists a rule uses, sorted.
func (r *Rule) Lists() []string {
	var out []string
	for _, c := range r.Where {
		if c.List != "" && !slices.Contains(out, c.List) {
			out = append(out, c.List)
		}
	}
	sort.Strings(out)
	return out
}
