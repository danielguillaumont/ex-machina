// Package repocheck has no code. Its tests check repository files that Go
// does not compile against the project's rules: GitHub workflows and the
// Action pin every third-party action by commit SHA, releases are signed
// keyless, the release targets are complete, and the README's verification
// steps match the release workflow.
package repocheck
