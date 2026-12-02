package repocheck

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type actionFile struct {
	Inputs map[string]struct {
		Default string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Using string `yaml:"using"`
		Steps []struct {
			Name string            `yaml:"name"`
			If   string            `yaml:"if"`
			Uses string            `yaml:"uses"`
			Run  string            `yaml:"run"`
			With map[string]string `yaml:"with"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func loadAction(t *testing.T) actionFile {
	t.Helper()
	var a actionFile
	dec := yaml.NewDecoder(strings.NewReader(read(t, "action.yml")))
	if err := dec.Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

// TestActionSignsInWithOIDC: the Action authenticates with OIDC workload
// identity federation only. It has no input for a client secret,
// certificate or credentials JSON, and azure/login gets only IDs.
func TestActionSignsInWithOIDC(t *testing.T) {
	a := loadAction(t)
	for name := range a.Inputs {
		for _, bad := range []string{"secret", "password", "cert", "creds", "credential"} {
			if strings.Contains(strings.ToLower(name), bad) {
				t.Errorf("input %q looks like a stored credential; the Action must use OIDC only", name)
			}
		}
	}
	raw := read(t, "action.yml")
	if strings.Contains(raw, "secrets.") {
		t.Error("action.yml must not read secrets")
	}
	logins := 0
	for _, s := range a.Runs.Steps {
		if !strings.HasPrefix(s.Uses, "azure/login@") {
			continue
		}
		logins++
		for k := range s.With {
			if k != "client-id" && k != "tenant-id" && k != "allow-no-subscriptions" {
				t.Errorf("azure/login gets %q; it must get only client-id, tenant-id and allow-no-subscriptions", k)
			}
		}
		if s.With["allow-no-subscriptions"] != "true" {
			t.Error("azure/login needs allow-no-subscriptions: true (Entra-only tenants)")
		}
		if !strings.Contains(s.If, "inputs.replay == ''") {
			t.Errorf("azure/login must be skipped in replay runs, if: %q", s.If)
		}
	}
	if logins != 1 {
		t.Errorf("want one azure/login step, got %d", logins)
	}
	if !strings.Contains(raw, "--auth azcli") {
		t.Error("the run step must use --auth azcli after azure/login")
	}
}

// TestActionScriptsTakeInputsFromEnv: no `${{ }}` expression inside a run
// script. An expression is pasted into the script before bash parses it, so
// an input such as `$(curl ...)` would run as a command. Inputs go through
// env instead.
func TestActionScriptsTakeInputsFromEnv(t *testing.T) {
	a := loadAction(t)
	if a.Runs.Using != "composite" {
		t.Fatalf("runs.using = %q, want composite", a.Runs.Using)
	}
	runs := 0
	for _, s := range a.Runs.Steps {
		if s.Run == "" {
			continue
		}
		runs++
		if strings.Contains(s.Run, "${{") {
			t.Errorf("step %q has a ${{ }} expression in its script; pass it through env", s.Name)
		}
	}
	if runs == 0 {
		t.Fatal("no run steps found")
	}
}

// TestActionDefaults: the safe choices are the defaults. A public
// repository is refused, the snapshot is not uploaded, and the run does
// not fail on findings unless asked.
func TestActionDefaults(t *testing.T) {
	a := loadAction(t)
	for name, want := range map[string]string{
		"allow-public-repository": "false",
		"upload-snapshot":         "false",
		"fail-on":                 "none",
		"fail-on-experimental":    "false",
		"version":                 "latest",
	} {
		in, ok := a.Inputs[name]
		if !ok {
			t.Errorf("input %q is missing", name)
			continue
		}
		if in.Default != want {
			t.Errorf("input %q defaults to %q, want %q", name, in.Default, want)
		}
	}
	// The release check must match README.md's verification identity.
	raw := read(t, "action.yml")
	for _, want := range []string{
		"cosign verify-blob",
		"--certificate-identity \"https://github.com/danielguillaumont/ex-machina/.github/workflows/release.yml@refs/tags/${TAG}\"",
		"--certificate-oidc-issuer https://token.actions.githubusercontent.com",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("action.yml does not verify the release with %q", want)
		}
	}
}
