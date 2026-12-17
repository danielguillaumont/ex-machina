package report

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/danielguillaumont/ex-machina/internal/findings"
)

// MaxAcceptance is the longest an accepted risk may run: one year from the
// day of the run. A risk accepted for longer is a risk nobody reviews.
const MaxAcceptance = 366 * 24 * time.Hour

// Acceptance is one entry of an accepted-risks file (docs/accepted-risks.md).
type Acceptance struct {
	// Finding is the finding ID, such as EXM-R-005.
	Finding string `yaml:"finding" json:"finding"`
	// Principal is the principal's object ID or its name as reports show
	// it. "*" accepts the finding for every principal.
	Principal string `yaml:"principal" json:"principal"`
	// Target and Capability narrow the match when set.
	Target     string `yaml:"target,omitempty" json:"target,omitempty"`
	Capability string `yaml:"capability,omitempty" json:"capability,omitempty"`
	Reason     string `yaml:"reason" json:"reason"`
	Owner      string `yaml:"owner" json:"owner"`
	// Expires is a date, YYYY-MM-DD. From that day the finding is active
	// again.
	Expires string `yaml:"expires" json:"expires"`
}

// AcceptedFinding is a finding that an acceptance matched.
type AcceptedFinding struct {
	Finding    findings.Finding `json:"finding"`
	Acceptance Acceptance       `json:"acceptance"`
}

var findingIDPattern = regexp.MustCompile(`^EXM-[RF]-[0-9]{3}$`)

// LoadAcceptances reads and checks an accepted-risks file.
func LoadAcceptances(path string) ([]Acceptance, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("accepted risks: %w", err)
	}
	return ParseAcceptances(raw)
}

// ParseAcceptances parses and checks the content of an accepted-risks file.
// Unknown fields are refused, so a typo cannot widen a match.
func ParseAcceptances(raw []byte) ([]Acceptance, error) {
	var f struct {
		Version  int          `yaml:"version"`
		Accepted []Acceptance `yaml:"accepted"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("accepted risks: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("accepted risks: unsupported version %d (want 1)", f.Version)
	}
	var errs []error
	for i, a := range f.Accepted {
		where := fmt.Sprintf("accepted[%d]", i)
		if !findingIDPattern.MatchString(a.Finding) {
			errs = append(errs, fmt.Errorf("%s: finding %q is not a finding ID such as EXM-R-005", where, a.Finding))
		}
		if strings.TrimSpace(a.Principal) == "" {
			errs = append(errs, fmt.Errorf(`%s: principal is required ("*" for every principal)`, where))
		}
		if strings.TrimSpace(a.Reason) == "" {
			errs = append(errs, fmt.Errorf("%s: reason is required", where))
		}
		if strings.TrimSpace(a.Owner) == "" {
			errs = append(errs, fmt.Errorf("%s: owner is required", where))
		}
		if _, err := time.Parse(time.DateOnly, a.Expires); err != nil {
			errs = append(errs, fmt.Errorf("%s: expires %q is not a date (YYYY-MM-DD)", where, a.Expires))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("accepted risks: %w", err)
	}
	return f.Accepted, nil
}

func (a Acceptance) matches(f findings.Finding) bool {
	if a.Finding != f.ID {
		return false
	}
	if a.Principal != "*" && a.Principal != f.PrincipalID && a.Principal != f.Principal {
		return false
	}
	if a.Target != "" && a.Target != f.Target {
		return false
	}
	return a.Capability == "" || a.Capability == f.Capability
}

// CheckExpiry refuses an acceptance whose date does not parse or that runs
// more than MaxAcceptance past today.
func CheckExpiry(list []Acceptance, today time.Time) error {
	today = today.UTC().Truncate(24 * time.Hour)
	for _, a := range list {
		exp, err := time.Parse(time.DateOnly, a.Expires)
		if err != nil {
			return fmt.Errorf("accepted risks: %s: expires %q is not a date", a.Finding, a.Expires)
		}
		if exp.Sub(today) > MaxAcceptance {
			return fmt.Errorf("accepted risks: %s for %s expires %s, more than a year from today; accept it for a year at most and review it then", a.Finding, a.Principal, a.Expires)
		}
	}
	return nil
}

// Accept moves the findings that an unexpired acceptance matches out of the
// report's findings and into r.Accepted, so that counts, --fail-on and every
// format leave them out. today is the run's date in UTC.
//
// An expired acceptance matches nothing, and the report warns about it, as
// it does about an acceptance that matches no finding. An acceptance that
// runs more than MaxAcceptance past today is an error.
func (r *Report) Accept(list []Acceptance, today time.Time) error {
	if err := CheckExpiry(list, today); err != nil {
		return err
	}
	today = today.UTC().Truncate(24 * time.Hour)
	var active []Acceptance
	var warnings []string
	for _, a := range list {
		exp, _ := time.Parse(time.DateOnly, a.Expires) // checked by CheckExpiry
		if !exp.After(today) {
			warnings = append(warnings, fmt.Sprintf("accepted risk %s for %s expired on %s (owner %s); the finding is reported again", a.Finding, a.Principal, a.Expires, a.Owner))
			continue
		}
		active = append(active, a)
	}

	used := make([]bool, len(active))
	a := *r.Analysis
	a.Findings = nil
	for _, f := range r.Analysis.Findings {
		i := slices.IndexFunc(active, func(x Acceptance) bool { return x.matches(f) })
		if i < 0 {
			a.Findings = append(a.Findings, f)
			continue
		}
		used[i] = true
		r.Accepted = append(r.Accepted, AcceptedFinding{Finding: f, Acceptance: active[i]})
	}
	if a.Findings == nil {
		a.Findings = []findings.Finding{}
	}
	for i, x := range active {
		if !used[i] {
			warnings = append(warnings, fmt.Sprintf("accepted risk %s for %s matches no finding; remove it from the file", x.Finding, x.Principal))
		}
	}
	a.Warnings = append(slices.Clone(a.Warnings), warnings...)
	r.Analysis = &a
	return nil
}
