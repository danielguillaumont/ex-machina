# Catalogs

What grants what, as reviewable data. Ex Machina embeds these files when it is
built. `internal/catalog` validates them on load, and tests pin the facts the
BlueBook answer keys depend on.

| File | Maps |
|---|---|
| `graph_app_permissions.yaml` | Microsoft Graph application permission name → capabilities and powers |
| `intune_actions.yaml` | Intune role `allowedResourceActions` → capabilities and powers |
| `entra_roles.yaml` | Entra built-in role template ID → capabilities and powers |
| `maa_policy_types.yaml` | MAA `policyType` → what it protects |
| `scoring.yaml` | Reach score weights (BUILD_PLAN §1.9) |
| `findings.yaml` | Finding IDs, titles, severities and ATT&CK techniques |
| `device_secrets.yaml` | Who can read Windows LAPS passwords and BitLocker recovery keys: directory action, Graph permission, built-in roles (EXM-R-014) |
| `attack.yaml` | MITRE ATT&CK techniques findings map to, copied from the STIX bundle (docs/attack.md) |
| `auth_methods.yaml` | Phishing-resistant authentication methods (EXM-F-014) |
| `credential_reset.yaml` | Who can reset whose password or authentication methods (EXM-F-017) |

**Capabilities** are actions on devices: `wipe`, `retire`, `delete`,
`run_platform_script`, `run_remediation`, `run_shell_script`, `deploy_app`,
`change_rbac`. Scripts are split by channel (ADR-009).

**Powers** are ways to gain more access: `grant_entra_role`,
`grant_app_permission`, `grant_intune_role`, `add_app_credential`,
`add_owned_app_credential`, `add_group_member`, `add_security_group_member`,
`add_role_assignable_group_member`, `create_user`, `reset_any_auth_method`,
`manage_maa`.

## Rules for entries

- Every entry has `source:` (a Microsoft Learn URL) and `verified:`. Use
  the date you checked the source, or `null` if the fact is community-sourced,
  ambiguous or in conflict. Explain a `null` in `note:` and add the item to
  `docs/verify-list.md`.
- Permission names only. Never GUIDs: permission IDs are resolved at runtime.
- Unknown keys, capabilities, powers or severities fail the build's tests.
- Research with verbatim quotes is in `docs/research/permissions.md`.
