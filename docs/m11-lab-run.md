# M11: the lab tenant run

**Status: in progress.** A first run against a real lab tenant took place on
2026-12-22 (below). It had no enrolled devices, so the gate is not met yet:
device counts are still validated only on synthetic BlueBook tenants.

## First run, 2026-12-22 (no devices)

A new Intune Plan 1 trial tenant with Entra ID Free, set up by hand in the
portals. Ex Machina v1.3.0, app-only certificate sign-in, the nine read-only
permissions in [permissions.md](permissions.md). No tenant data is stored in
this repository; the sanitized model of the tenant is
[`fixtures/bluebook-empty-fleet`](../fixtures/bluebook-empty-fleet/tenant.yaml).

Set up: 6 users (one Global Administrator, one standing Intune
Administrator, a two-person help desk group with Intune's Help Desk Operator
role over all devices and users, two approvers), one app holding
`DeviceManagementManagedDevices.PrivilegedOperations.All` with no
credentials, and a Multi Admin Approval policy for device wipe that was
still waiting for a second admin's approval. 0 devices.

| Check | Result |
|---|---|
| Sign-in and token self-audit | 9 permissions, all read-only, no EXM-R-008 |
| Collectors | 15 ok, 4 skipped, 0 failed. Skipped: entra_pim and pim_policies (400 AadPremiumLicenseRequired), auth_methods and sign_ins (403 Authentication_RequestFromNonPremiumTenantOrB2CTenant), as expected without Entra ID P1/P2 |
| Pending MAA policy | Not treated as a policy: EXM-F-001 (wipe, retire, delete), EXM-F-002..005 reported. Right: a policy waiting for approval protects nothing |
| EXM-R-005 | Global Administrator and Intune Administrator, both standing. Right |
| EXM-R-006 | The help desk assignment scoped to all devices. Right |
| EXM-R-014 | The Intune Administrator can read LAPS passwords and BitLocker keys. Right |
| EXM-R-002 | **Missed** the wipe-capable app, because it reached 0 devices |
| EXM-F-001 wording | **Misleading:** "0 principals can wipe devices", for the same reason |

Fixed after v1.3.0 (ADR-038): in a tenant with no managed devices, a held
capability still counts, since it reaches every device enrolled later in
its scope. The collector table also gained a header, because its numbers are
stored rows (members, role definitions and permissions included), not
object counts; the run printed 900 rows for `apps` against 2 app
registrations and 78 service principals.

Still open: enroll 1 to 3 Windows VMs and run again, to check device counts
(EXM-R-001, EXM-R-004, EXM-R-015) against a hand-checked list.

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
