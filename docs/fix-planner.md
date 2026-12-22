# Fix planner

`exmachina plan` proposes the fewest changes it can find that stop any
identity from wiping, retiring or deleting devices without Multi Admin
Approval (MAA). It proves each change by re-running the full analysis with
that change applied. It works offline on a snapshot and changes nothing.

```bash
exmachina plan tenant.exm.db                 # terminal
exmachina plan tenant.exm.db --format md     # Markdown table, for a ticket
exmachina plan tenant.exm.db --format json   # for automation
exmachina plan tenant.exm.db --format html > fix.html   # step through it
```

The HTML page is a stepper: pick how many of the proposed changes to apply,
and it shows the measured state after them (unprotected reach, the worst
identity, critical and high findings) and what each step resolves. It is
radio buttons and CSS, with no scripts and nothing loaded from elsewhere, so
it opens from a file, an email attachment or a ticket.

![The fix plan page after two of five changes, on the bluebook-forged-key fixture](img/fix-it-live.png)

At 100,000 devices the planner takes about two minutes, because it re-runs
the full analysis for every candidate change at every step. That is why the
page is made by `plan`, not by every `report`.

## What it proposes

| Change | Example |
|---|---|
| Add an MAA access policy | Add a policy of type deviceRetire, approved by MAA-Approvers |
| Remove an MAA exclusion | Remove BlueBook Autopatch from the exclusions of "Wipe needs approval" |
| Remove an app permission | Remove `DeviceManagementManagedDevices.PrivilegedOperations.All` from an app |
| Remove an Intune role assignment | Remove "Delete - All devices", or narrow its scope |
| Make a standing Entra role PIM-eligible | Make nathan's Global Administrator assignment eligible |

Each step shows the state after it:

- unprotected reach: the devices summed over all EXM-R-001 findings;
- the worst single identity's reach;
- the critical and high findings;
- the findings it resolves, and any it adds.

Making an admin eligible, for example, can add EXM-F-013. The plan shows that
trade-off instead of hiding it.

## Example

On `fixtures/bluebook-forged-key` (100 devices) the plan is:

1. Add an MAA policy for retire, approved by MAA-Approvers. Unprotected reach
   goes from 540 to 300.
2. Add an MAA policy for delete. Unprotected reach goes to 100.
3. Remove BlueBook Autopatch from the wipe policy's exclusions. Unprotected
   reach goes to 0.

Two more steps make standing administrators PIM-eligible, which removes
critical forgery findings.

## What-if

To measure your own change list, write it in YAML and pass `--changes`:

```yaml
changes:
  - { kind: add_maa_policy, id: deviceWipe, approver_group_id: <group object ID> }
  - { kind: remove_app_permission, id: <appRoleAssignment ID> }
```

The kinds are `remove_intune_assignment`, `make_role_eligible`,
`remove_app_permission`, `remove_maa_exclusion` (ID `policyID/appID`) and
`add_maa_policy` (ID = the policy type). Use `approver_group_id: new` for a
group you have not created yet. A change that matches nothing in the
snapshot is an error, not a silent no-op. `--format json` on a plan prints
each change's kind and ID, ready to copy.

## Limits

- **Greedy, not exact.** The plan is short but not guaranteed minimal. See
  ADR-025.
- **The numbers come from the model**, with the same assumptions as the
  report (docs/methodology.md). They are only as right as the catalogs and
  the verify list.
- **Cost:** about one analysis per candidate per step. The 100,000-device
  scale tenant takes about 80 s on 4 CPUs.
