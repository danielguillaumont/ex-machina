# EXM-F-007: Script approval gap: some script channels are not proven to be covered

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools, [T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command |

## What it is

The tenant has a Multi Admin Approval (MAA) access policy for scripts, but
some script channels are not proven to be covered by it. The detail names
each channel and why, and how many principals can use those channels today.

Intune has three separate script channels, each its own Graph resource:

| Channel | Graph resource (beta) | Capability |
|---|---|---|
| Windows platform scripts (PowerShell) | `deviceManagementScripts` | `run_platform_script` |
| Remediations | `deviceHealthScripts` | `run_remediation` |
| macOS shell scripts | `deviceShellScripts` | `run_shell_script` |

## Why it matters

Learn describes the Scripts access policy as: "Applies to deploying scripts
to devices that run Windows." It links only the Windows PowerShell scripts
article. It does not say that Remediations are covered, and macOS shell
scripts run on devices that are not Windows. An admin who cannot push a
platform script without approval may still be able to push a Remediation or
a shell script that runs the same code.

## How it is derived

- `catalogs/maa_policy_types.yaml` says what the `script` policy type
  covers. It covers `run_platform_script`. It lists `run_remediation` and
  `run_shell_script` as `unproven`, each with a reason.
- When at least one script access policy exists, this finding names every
  script channel that no policy is documented to cover. With no script
  policy at all, EXM-F-002 is raised instead.
- Unproven channels get no protection credit in Reach scores. Ex Machina
  never assumes more protection than Microsoft documents (ADR-008 decision
  14, ADR-009).
- Session 2 lab tests (V-022) can prove coverage of a channel. The catalog
  then moves it to `protects`, and this finding no longer names it.

## How to fix it

1. Limit who can create and assign Remediations and macOS shell scripts.
   In Intune RBAC that is **Device configurations** Create and Assign, and
   **Remote tasks** > **Run Remediation**. For apps it is
   `DeviceManagementScripts.ReadWrite.All` and, for on-demand Remediations,
   `DeviceManagementManagedDevices.PrivilegedOperations.All`.
2. Review new and changed Remediations and shell scripts in the Intune
   audit log.

## References

- Microsoft Learn, "Use Multi Admin Approval in Intune" (ms.date 2026-11-16), read 2026-12-01: <https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval>
- `deviceHealthScript` create (beta): <https://learn.microsoft.com/graph/api/intune-devices-devicehealthscript-create?view=graph-rest-beta>
- `deviceShellScript` create (beta): <https://learn.microsoft.com/graph/api/intune-devices-deviceshellscript-create?view=graph-rest-beta>
- `docs/adr/009-script-channels.md`; `docs/verify-list.md` V-022
