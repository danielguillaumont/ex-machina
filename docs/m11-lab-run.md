# M11: the lab tenant run

**Status: still to come (planned for v1.1, not yet run as of v1.3.0).** v1.0.0 shipped with this checklist accepted as
open (repo owner, 2026-12-03). Validated on synthetic BlueBook tenants; live-tenant validation is still to come.

M11 runs Ex Machina against a real tenant for the first time. The gate
(BUILD_PLAN.md): **the findings match a hand-checked list for the lab
tenant.** Ex Machina stays read-only throughout. The setup steps below change
the lab tenant, so a person does them in the portals; Ex Machina never does.

Items marked **owner** need the repository owner. The rest is done in pull
requests.

## 1. The lab tenant (owner)

- [ ] Start a Microsoft 365 trial with Intune: E5, or Business Premium
      (BUILD_PLAN.md, M11). Use it only for this lab, with no real people or
      data in it.
- [ ] Build the scenario from
      [`fixtures/bluebook-forged-key/tenant.yaml`](../fixtures/bluebook-forged-key/tenant.yaml).
      Use the same names for users, groups, Entra and Intune role
      assignments, the custom Intune role, scope tags, apps and their
      Graph permissions, and the three MAA access policies. Keeping the
      names lets the run be compared with the fixture's answer key.
- [ ] Enroll a few devices, for example 2 or 3 Windows 11 VMs, one of them
      personal, rather than 100. The device counts in the hand-checked list
      follow from that.
- [ ] Write `maa-exclusions.yaml` for any app excluded from an MAA policy.
      Graph does not expose exclusions (V-017); the format is in
      [permissions.md](permissions.md).

## 2. The hand-checked list (owner, then review)

- [ ] Before running Ex Machina, write down the findings you expect: for each
      identity, what it can do to how many devices, and each way it can
      forge the second key. Start from the fixture's
      [`answer-key.yaml`](../fixtures/bluebook-forged-key/answer-key.yaml)
      and change the device counts. Keep this list outside the repository
      until it is sanitized.

## 3. The run

The collecting identity needs only the read permissions in
[permissions.md](permissions.md). The simplest is to sign in with the Azure
CLI as a user who holds Global Reader (`az login`, then `--auth azcli`).

Run these from a folder **outside the repository**:

```bash
exmachina auth check --auth azcli
exmachina collect --auth azcli --out lab.exm.db --record lab-recording \
  --maa-exclusions maa-exclusions.yaml
exmachina report lab.exm.db --format html --out lab.html
exmachina report lab.exm.db            # terminal
```

- `--record` keeps every Graph response, so the run can be repeated offline
  (`collect --replay lab-recording`) while gaps are fixed. The recording
  holds real tenant data. `TestNoUnsanitizedRecording` fails if one is
  ever placed in the repository.
- [ ] Compare the report with the hand-checked list. Each difference is a
      bug in Ex Machina, a wrong expectation, or an undocumented Microsoft
      behaviour. Record which one, and fix or document it.

## 4. Verify-list items the run can settle

These are reads, so the lab run can answer them
([verify-list.md](verify-list.md)):

| Item | What the run shows |
|---|---|
| V-003 | whether `$select` on group member lists needs `ConsistencyLevel` |
| V-004 | whether Entra role assignments list without `$filter` |
| V-005 | which fields the per-definition Intune assignment list returns |
| V-006 | `$select` and page size on beta `managedDevices` |
| V-007 | the `@odata.type` strings in member and owner lists |
| V-008 | the `allowedResourceActions` strings of built-in Intune roles. The report's `catalogCheck` lists how many role definitions use each catalog string |
| V-009 | the Default scope tag's ID |
| V-010 | `managedDevice.azureADDeviceId` against `device.deviceId` |
| V-019 | the `methodsRegistered` values for phishing-resistant methods |
| V-020 | whether a role-assignable group can be an MAA approver group (portal) |

Items that need an action in the tenant, such as approving a request (V-021)
or resetting a password (V-024, V-025, V-026), are Session 2 lab probes.

## 5. The fixture (pull request)

- [ ] Build the sanitizer against the recording's real shape. It replaces
      every object ID that is not a Microsoft constant, the tenant ID,
      domains, UPNs and personal names with BlueBook values. It then checks
      that no original ID or domain remains, and fails if one does.
- [ ] Add the sanitized recording as `fixtures/bluebook-lab` with the
      hand-checked list as its answer key, so `fixtures verify --all` keeps
      the lab result in CI.
- [ ] Re-run the secret scan and the fixture real-data check
      ([release-checklist.md](release-checklist.md)).

## 6. Optional: a long Action run (owner)

- [ ] Run the GitHub Action against the lab on a schedule, with
      `--auth github-oidc`. A collection longer than an hour shows that the
      token refresh works with real tokens (ADR-016).
