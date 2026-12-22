package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/danielguillaumont/ex-machina/internal/auth"
	"github.com/danielguillaumont/ex-machina/internal/graphhttp"
	"github.com/danielguillaumont/ex-machina/internal/version"
)

// globalOptions holds the flags shared by every command (BUILD_PLAN.md §1.12).
type globalOptions struct {
	tenant    string
	auth      string
	threshold float64
	noColor   bool
	logLevel  string
	clientID  string
	certPath  string

	// tokenSource builds the token source for live Graph calls. Tests
	// replace it; production uses azidentity (see newTokenSource).
	tokenSource func(*globalOptions) (graphhttp.TokenSource, error)

	stdout io.Writer
	stderr io.Writer
	logger *slog.Logger
}

var validAuthModes = []string{string(auth.ModeDeviceCode), string(auth.ModeAzureCLI), string(auth.ModeCert), string(auth.ModeGitHubOIDC)}

// validate checks flag values that cobra cannot check on its own.
func (o *globalOptions) validate() error {
	if !contains(validAuthModes, o.auth) {
		return fmt.Errorf("--auth must be one of %s, got %q", strings.Join(validAuthModes, "|"), o.auth)
	}
	if o.threshold <= 0 || o.threshold > 100 {
		return fmt.Errorf("--threshold must be a percentage in (0, 100], got %v", o.threshold)
	}
	if _, err := parseLogLevel(o.logLevel); err != nil {
		return err
	}
	return nil
}

func parseLogLevel(s string) (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("--log-level must be one of debug|info|warn|error, got %q", s)
	}
	return l, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// newTokenSource builds a live token source from the global auth flags.
func newTokenSource(o *globalOptions) (graphhttp.TokenSource, error) {
	cred, err := auth.NewCredential(auth.Config{
		Mode:     auth.Mode(o.auth),
		TenantID: o.tenant,
		ClientID: o.clientID,
		CertPath: o.certPath,
		Prompt:   o.stderr,
		Logger:   o.logger,
	})
	if err != nil {
		return nil, err
	}
	return &auth.TokenSource{Credential: cred}, nil
}

// newRootCmd builds the full command tree. It is a function, not a package
// variable, so tests get a fresh tree with no shared flag state.
func newRootCmd(stdout, stderr io.Writer) (*cobra.Command, *globalOptions) {
	opts := &globalOptions{stdout: stdout, stderr: stderr, tokenSource: newTokenSource}

	root := &cobra.Command{
		Use:   "exmachina",
		Short: "Who can turn your Intune management plane into a weapon?",
		Long: `Ex Machina: when your defense turns on you.

Ex Machina shows who can wipe, retire, delete, script or deploy to your
Intune-managed devices, how many devices each identity can reach, and every
way the Multi Admin Approval second key can be forged.

Session 1 is read-only. It never writes to your tenant.`,
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			if err := opts.validate(); err != nil {
				return withCode(exitUsage, err)
			}
			level, _ := parseLogLevel(opts.logLevel)
			opts.logger = slog.New(slog.NewTextHandler(opts.stderr, &slog.HandlerOptions{Level: level}))
			return nil
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetVersionTemplate("{{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&opts.tenant, "tenant", "", "Entra tenant ID or primary domain")
	pf.StringVar(&opts.auth, "auth", "devicecode", "authentication mode: devicecode|azcli|cert|github-oidc")
	pf.Float64Var(&opts.threshold, "threshold", 10, "fleet share in percent at which an unprotected destructive capability is reported (EXM-R-001)")
	pf.BoolVar(&opts.noColor, "no-color", false, "disable colored terminal output")
	pf.StringVar(&opts.logLevel, "log-level", "warn", "log level: debug|info|warn|error")
	pf.StringVar(&opts.clientID, "client-id", "", "application (client) ID of your Ex Machina app registration (cert and github-oidc; optional for devicecode)")
	pf.StringVar(&opts.certPath, "cert", "", "certificate file (PEM or PKCS#12) for --auth cert; password via "+auth.CertPasswordEnv)

	root.AddCommand(
		newAuthCmd(opts),
		newCollectCmd(opts),
		newAnalyzeCmd(opts),
		newReportCmd(opts),
		newExportCmd(opts),
		newDiffCmd(opts),
		newTrendCmd(opts),
		newPlanCmd(opts),
		newStrykerTestCmd(opts),
		newMCPCmd(opts),
		newDetectionsCmd(opts),
		newTripwiresCmd(opts),
		newBrakesCmd(opts),
		newFixturesCmd(opts),
		newVersionCmd(opts),
	)
	return root, opts
}

// run executes the CLI and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	root, _ := newRootCmd(stdout, stderr)
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return exitOK
	}
	var ee *exitError
	// An exitError with a nil inner error is a silent exit (e.g. findings found).
	if !errors.As(err, &ee) || ee.err != nil {
		_, _ = fmt.Fprintf(stderr, "exmachina: %v\n", err)
	}
	return codeFor(err)
}
