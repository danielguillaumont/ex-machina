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
// identity federation only (`--auth github-oidc`). It has no input for a
// client secret, certificate or credentials JSON, reads no secrets, and
// uses no login action or Azure CLI session.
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
	for _, bad := range []string{"secrets.", "azure/login", "--auth azcli", "az login", "client-secret"} {
		if strings.Contains(raw, bad) {
			t.Errorf("action.yml contains %q; sign-in must be --auth github-oidc only", bad)
		}
	}
	if !strings.Contains(raw, `--auth github-oidc --tenant "$TENANT_ID" --client-id "$CLIENT_ID"`) {
		t.Error("the run step must sign in with --auth github-oidc")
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
		"allow-public-repo":    "false",
		"upload-snapshot":      "false",
		"fail-on":              "none",
		"fail-on-experimental": "false",
		"version":              "latest",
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

// TestActionStopsWorkflowCommandsAroundTheRun: the terminal report prints
// tenant-controlled names, so the runner must not read workflow commands
// ("::error::", "::add-mask::") in it.
func TestActionStopsWorkflowCommandsAroundTheRun(t *testing.T) {
	a := loadAction(t)
	for _, s := range a.Runs.Steps {
		i := strings.Index(s.Run, `"$EXM" "${args[@]}"`)
		if i < 0 {
			continue
		}
		stop := strings.Index(s.Run, `echo "::stop-commands::$stop"`)
		resume := strings.Index(s.Run, `echo "::$stop::"`)
		if stop < 0 || resume < 0 || stop > i || resume < i {
			t.Errorf("step %q runs exmachina without ::stop-commands:: before and the resume token after", s.Name)
		}
		if !strings.Contains(s.Run, "/dev/urandom") {
			t.Errorf("step %q: the stop token must be random, so the output cannot resume commands", s.Name)
		}
		return
	}
	t.Fatal("no step runs exmachina stryker-test")
}
