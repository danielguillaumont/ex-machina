package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../.."

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// actionFiles returns every workflow, plus the Action when it exists.
func actionFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "action.yml")); err == nil {
		files = append(files, filepath.Join(root, "action.yml"))
	}
	return files
}

var (
	usesRe   = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(\S+)(.*)$`)
	pinnedRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$`)
	tagRe    = regexp.MustCompile(`^\s+#\s+v\d+(\.\d+){0,2}\b`)
)

// TestWorkflowsPinActions: every action from another repository is pinned
// to a full commit SHA, with the tag it came from as a comment. A tag or
// branch can be moved to new code; a commit SHA cannot.
func TestWorkflowsPinActions(t *testing.T) {
	n := 0
	for _, f := range actionFiles(t) {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			m := usesRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ref := strings.Trim(m[1], `"'`)
			if strings.HasPrefix(ref, "./") {
				continue
			}
			n++
			if !pinnedRe.MatchString(ref) {
				t.Errorf("%s:%d: %s is not pinned to a full commit SHA", filepath.Base(f), i+1, ref)
			}
			if !tagRe.MatchString(m[2]) {
				t.Errorf("%s:%d: %s has no '# vX.Y.Z' comment naming its tag", filepath.Base(f), i+1, ref)
			}
		}
	}
	if n == 0 {
		t.Fatal("found no 'uses:' lines; the pattern is wrong")
	}
}

type goreleaserConfig struct {
	Builds []struct {
		Main    string   `yaml:"main"`
		Env     []string `yaml:"env"`
		Goos    []string `yaml:"goos"`
		Goarch  []string `yaml:"goarch"`
		Ldflags []string `yaml:"ldflags"`
	} `yaml:"builds"`
	SBOMs []struct {
		Artifacts string `yaml:"artifacts"`
	} `yaml:"sboms"`
	Checksum struct {
		NameTemplate string `yaml:"name_template"`
	} `yaml:"checksum"`
	Signs []struct {
		Cmd       string   `yaml:"cmd"`
		Artifacts string   `yaml:"artifacts"`
		Signature string   `yaml:"signature"`
		Args      []string `yaml:"args"`
	} `yaml:"signs"`
	Changelog struct {
		Disable any `yaml:"disable"`
	} `yaml:"changelog"`
}

// TestGoreleaserConfig: Linux, macOS and Windows on amd64 and arm64, pure
// Go, version stamped into internal/version, an SBOM per archive, and
// checksums signed keyless (no --key: Sigstore issues a certificate for the
// release workflow's identity).
func TestGoreleaserConfig(t *testing.T) {
	var c goreleaserConfig
	if err := yaml.Unmarshal([]byte(read(t, ".goreleaser.yaml")), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Builds) != 1 {
		t.Fatalf("want one build, got %d", len(c.Builds))
	}
	// changelog.disable also skips reading --release-notes, so releases
	// would ship with empty notes.
	if c.Changelog.Disable != nil {
		t.Errorf("changelog.disable is set (%v); it empties the release notes", c.Changelog.Disable)
	}
	b := c.Builds[0]
	for _, os := range []string{"linux", "darwin", "windows"} {
		if !slices.Contains(b.Goos, os) {
			t.Errorf("goos is missing %s", os)
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if !slices.Contains(b.Goarch, arch) {
			t.Errorf("goarch is missing %s", arch)
		}
	}
	if b.Main != "./cmd/exmachina" || !slices.Contains(b.Env, "CGO_ENABLED=0") {
		t.Errorf("build main %q env %v", b.Main, b.Env)
	}
	ld := strings.Join(b.Ldflags, " ")
	for _, v := range []string{"Version", "Commit", "Date"} {
		if !strings.Contains(ld, "github.com/danielguillaumont/ex-machina/internal/version."+v+"=") {
			t.Errorf("ldflags do not set internal/version.%s", v)
		}
	}
	if !slices.ContainsFunc(c.SBOMs, func(s struct {
		Artifacts string `yaml:"artifacts"`
	}) bool {
		return s.Artifacts == "archive"
	}) {
		t.Error("no SBOM for the archives")
	}
	if c.Checksum.NameTemplate != "checksums.txt" || len(c.Signs) != 1 {
		t.Fatalf("checksum %q, %d signs", c.Checksum.NameTemplate, len(c.Signs))
	}
	s := c.Signs[0]
	args := strings.Join(s.Args, " ")
	if s.Cmd != "cosign" || s.Artifacts != "checksum" || s.Signature != "${artifact}.sigstore.json" ||
		!strings.Contains(args, "sign-blob") || !strings.Contains(args, "--bundle=${signature}") {
		t.Errorf("signs: %+v", s)
	}
	if strings.Contains(args, "--key") {
		t.Error("signing must be keyless: no --key")
	}
}

// TestReleaseWorkflow: keyless signing needs the id-token permission, the
// release uses no secret but GITHUB_TOKEN, the release attests build
// provenance and checks it before publishing, and the README's verification
// commands name the same workflow identity the release workflow checks.
func TestReleaseWorkflow(t *testing.T) {
	wf := read(t, ".github/workflows/release.yml")
	if !strings.Contains(wf, "id-token: write") {
		t.Error("release.yml needs id-token: write for keyless signing")
	}
	for _, m := range regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`).FindAllStringSubmatch(wf, -1) {
		if m[1] != "GITHUB_TOKEN" {
			t.Errorf("release.yml uses secrets.%s; releases must not need stored secrets", m[1])
		}
	}
	for _, want := range []string{"--draft", "--release-notes", "cosign verify-blob", "sha256sum --check", "Check the draft's release notes", "--draft=false",
		"attestations: write", "actions/attest-build-provenance@", "subject-checksums: dist/checksums.txt", "gh attestation verify"} {
		if !strings.Contains(wf, want) {
			t.Errorf("release.yml does not contain %q", want)
		}
	}

	readme := read(t, "README.md")
	for _, want := range []string{
		"cosign verify-blob",
		"--certificate-identity \"https://github.com/danielguillaumont/ex-machina/.github/workflows/release.yml@refs/tags/${VERSION}\"",
		"--certificate-oidc-issuer https://token.actions.githubusercontent.com",
		"--bundle checksums.txt.sigstore.json",
		"gh attestation verify",
		"--signer-workflow danielguillaumont/ex-machina/.github/workflows/release.yml",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md verification steps do not contain %q", want)
		}
	}
}

type workflowFile struct {
	Jobs map[string]struct {
		Needs       any               `yaml:"needs"`
		Permissions map[string]string `yaml:"permissions"`
		Steps       []struct {
			Uses string         `yaml:"uses"`
			Run  string         `yaml:"run"`
			With map[string]any `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// TestReleaseJobsSeparateTestsFromSigning: tests (and every dependency
// they load) run in a job that cannot mint the signing token or write the
// release, and the release build uses no Go cache another workflow could
// have written.
func TestReleaseJobsSeparateTestsFromSigning(t *testing.T) {
	var wf workflowFile
	if err := yaml.Unmarshal([]byte(read(t, ".github/workflows/release.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	for name, job := range wf.Jobs {
		runsTests := false
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "go test") || strings.Contains(s.Run, "go run") {
				runsTests = true
			}
			if strings.HasPrefix(s.Uses, "actions/setup-go@") && s.With["cache"] != false {
				t.Errorf("job %s: setup-go must set cache: false", name)
			}
		}
		signs := job.Permissions["id-token"] == "write" || job.Permissions["contents"] == "write"
		if runsTests && signs {
			t.Errorf("job %s runs tests with id-token or contents write", name)
		}
		if signs && job.Needs != "gate" {
			t.Errorf("job %s signs or publishes without needs: gate (needs = %v)", name, job.Needs)
		}
	}
	if _, ok := wf.Jobs["gate"]; !ok {
		t.Error("release.yml has no gate job")
	}
}
