# BlueBook fixtures

Synthetic test tenants. BlueBook is Nathan's company in *Ex Machina*. Every
name, ID and domain here is fictional.

Each fixture directory holds:

| File | Written by | What it is |
|---|---|---|
| `tenant.yaml` | hand | The tenant spec: users, groups, apps, roles, devices, MAA |
| `answer-key.yaml` | hand | What analysis must and must not find, with the arithmetic. `devices`, `personal` and `detail` are optional; when set, they must match exactly (`detail` pins approved wording) |
| `graph/*.json` | generator | Graph replay entries, one file per endpoint |
| `token-audit.json` | generator | The identity and permissions of the collecting token |

Regenerate after editing a spec:

```bash
go run ./cmd/exmachina fixtures generate bluebook-small
go run ./cmd/exmachina fixtures generate --all
```

Never edit `graph/` by hand. A test fails if it drifts from the spec. See
[ADR-004](../docs/adr/004-bluebook-fixture-generator.md).

## Fixtures

| Name | Size | What it plants |
|---|---|---|
| `bluebook-small` | 50 users, 300 devices (20 personal) | Standing GA and Intune Admin, PIM-eligible Intune Admin, help-desk role scoped by group and tag (95 devices), app owner escalation, Groups Administrator escalation, read-only decoys, no MAA |
| `bluebook-scoped` | 13 users, 120 devices (20 personal) | Overlapping and empty tag/group intersections, all-devices assignments with and without a tag filter, nested scope group at exactly the threshold, user scope groups (primary devices), `allLicensedUsers`, untagged devices, no PIM, and a scanner app that was granted a write permission (EXM-R-008) |
| `bluebook-agents` | 3 users, 40 devices (10 personal) | An MCP-style automation app with Intune write permissions, declared in `agents.yaml` and excluded from the wipe policy; a Microsoft Entra agent identity that can delete every device; a second agent identity whose wipe MAA covers; an agent user with a scoped retire role; and negative cases: a documented agent that only reads, and two apps named "Copilot" that Entra does not mark |
| `bluebook-stryker` | 40 users, 800 devices (120 personal) | The reported Stryker wiper case at 1:100 scale: one standing Intune Administrator, no MAA, a PIM-eligible Global Administrator and a scoped helpdesk role. Every assumption beyond the public reporting is labelled in `tenant.yaml` (see [docs/stryker-replay.md](../docs/stryker-replay.md)) |
| `bluebook-forged-key` | 9 users, 100 devices (10 personal) | MAA on wipe, scripts and apps; an approver group that is not role-assignable with an owner outside it; a Groups Administrator; a PIM-eligible User Administrator; a User Administrator who can wipe 40 devices and create their own approver; an app excluded from the wipe policy (`maa-exclusions.yaml`); a role-assignable approver group with one enabled member; an approver without a phishing-resistant method |

## Spec format

- `key` names an object inside the spec. Members, owners and principals refer
  to keys.
- One `{a..b}` range per pattern, zero padding kept: `staff{001..042}`,
  `BB-{0001..0300}`. `{}` in a name template is replaced by the range value.
- `device_tags` replaces the scope tags of the named devices.
- Built-in Entra roles take their documented `template_id`.
- App permissions must be published as `app_roles` by the Microsoft Graph app
  in the same spec.
- `maa_exclusions` render to `maa-exclusions.yaml` and `agents` to
  `agents.yaml`, the files a tenant owner writes. `collect --replay` reads
  both from the fixture directory.
- Unknown keys are errors.
