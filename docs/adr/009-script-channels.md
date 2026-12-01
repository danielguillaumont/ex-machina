# ADR-009: Script channels

- Status: accepted
- Date: 2026-12-01

## Context

Ex Machina had one capability, `run_script`, for every way to run code on a
device. An MAA script access policy cleared EXM-F-002 and gave every script
path protection credit in Reach scores. Microsoft documents less than that:

- Learn's MAA page: "Scripts: Applies to deploying scripts to devices that
  run Windows." It links only the Windows PowerShell scripts article.
- The Graph `operationApprovalPolicyType` enum says `script` is "such as
  PowerShell scripts or remediation scripts". Learn does not say
  Remediations are covered.
- Intune has separate Graph resources for each script type:
  `deviceManagementScripts` (Windows PowerShell platform scripts),
  `deviceHealthScripts` (Remediations) and `deviceShellScripts` (macOS).
  Each has its own create and assign pages, and different permissions:
  `DeviceManagementConfiguration.ReadWrite.All` is listed only for
  `deviceManagementScripts`.

Treating every channel as covered assumed more protection than is
documented. ADR-008 decision 14 rules that out.

## Decision

1. **Three capabilities replace `run_script`:** `run_platform_script`,
   `run_remediation` and `run_shell_script`. Each catalog entry grants the
   channels its source documents. Running a Remediation on demand (Remote
   tasks > Run Remediation, or `PrivilegedOperations.All` through
   `initiateOnDemandProactiveRemediation`) is `run_remediation`.
2. **The graph keeps one edge kind, `CanRunScript`** (BUILD_PLAN §1.7). The
   channel is an edge property.
3. **Protection credit only where documented.** The `script` policy type
   protects `run_platform_script`. `run_remediation` and `run_shell_script`
   are listed under `unproven`, with a reason, and get no protection credit.
4. **EXM-F-002 means no script policy at all.** When a script policy exists,
   **EXM-F-007** names every channel no policy is proven to cover.
5. **The lab decides (V-022).** If Session 2 shows that the script policy
   covers a channel, that channel moves from `unproven` to `protects`, and
   EXM-F-007 stops naming it.
6. **Not modelled yet:** compliance discovery scripts
   (`deviceComplianceScripts`) and macOS custom attribute scripts
   (`deviceCustomAttributeShellScripts`). `DeviceManagementScripts.ReadWrite.All`
   covers them too, but whether they are a way to run arbitrary code at
   scale needs checking (V-022).

## Consequences

- The capability list grows from 6 to 8. Reports group the three channels
  as scripts where a single line is clearer.
- Tenants with a script policy get EXM-F-007 until the lab proves coverage.
- Scores for Remediations and shell script paths go up where a script
  policy exists, because the `no_brake` weight now applies to them.
