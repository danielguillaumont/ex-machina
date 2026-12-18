package catalog

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Attack is the MITRE ATT&CK data findings map to (attack.yaml).
type Attack struct {
	// Version is the ATT&CK release the names and tactics were copied from.
	Version    string
	Domain     string
	Techniques map[string]Technique // by technique ID
}

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID         string   `yaml:"id"`
	Name       string   `yaml:"name"`
	Tactics    []string `yaml:"tactics"`
	Provenance `yaml:",inline"`
}

// URL is the technique's page on attack.mitre.org.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var (
	techniqueIDRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	// attackTactics are the Enterprise ATT&CK tactic short names.
	attackTactics = []string{"reconnaissance", "resource-development", "initial-access", "execution", "persistence",
		"privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement",
		"collection", "command-and-control", "exfiltration", "impact"}
)

func (c *Catalog) loadAttack(raw []byte) error {
	var f struct {
		Version       int         `yaml:"version"`
		AttackVersion string      `yaml:"attack_version"`
		Domain        string      `yaml:"domain"`
		Techniques    []Technique `yaml:"techniques"`
	}
	if err := decode(raw, &f); err != nil {
		return err
	}
	if err := requireProvenance(raw, "techniques"); err != nil {
		return err
	}
	if f.AttackVersion == "" || f.Domain != "enterprise-attack" {
		return fmt.Errorf("needs attack_version and domain enterprise-attack")
	}
	c.Attack = Attack{Version: f.AttackVersion, Domain: f.Domain, Techniques: map[string]Technique{}}
	for _, t := range f.Techniques {
		if !techniqueIDRe.MatchString(t.ID) || t.Name == "" || len(t.Tactics) == 0 {
			return fmt.Errorf("technique %q: needs a T####[.###] id, a name and tactics", t.ID)
		}
		for _, tac := range t.Tactics {
			if !slices.Contains(attackTactics, tac) {
				return fmt.Errorf("technique %s: unknown tactic %q", t.ID, tac)
			}
		}
		if _, dup := c.Attack.Techniques[t.ID]; dup {
			return fmt.Errorf("technique %s listed twice", t.ID)
		}
		c.Attack.Techniques[t.ID] = t
	}
	return nil
}

// AttackFor returns the ATT&CK techniques finding id maps to, in catalog
// order. It is empty for an unknown ID.
func (c *Catalog) AttackFor(id string) []Technique {
	var out []Technique
	for _, t := range c.Findings[id].Attack {
		out = append(out, c.Attack.Techniques[t])
	}
	return out
}
