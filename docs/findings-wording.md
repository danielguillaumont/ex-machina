# Findings wording

Every finding's title, severity and details, for review. This file is
generated from `catalogs/findings.yaml` and from running the analysis on
the BlueBook fixtures, so the details are exactly what Ex Machina prints.
Do not edit it by hand. Change the catalog or `internal/findings`, then run:

```sh
go test ./internal/findings -run TestFindingsWording -update
```

CI fails when this file is out of date. Each finding shows up to
3 example details from different fixtures, plus one example of
each special wording, such as the excluded-app form of EXM-R-001 and the
agent-user form of EXM-R-007.
Tenant-wide findings have no principal.

## Reach

### EXM-R-001

- **Title:** Principal can wipe / retire / delete >= threshold % of fleet with no MAA protection
- **Severity:** critical
- **Details:**
  - (bluebook-agents) BlueBook Copilot Connector can retire 40 of 40 devices (100%), 10 of them personal, and no Multi Admin Approval policy covers retire.
  - (bluebook-forged-key) BlueBook Autopatch can delete 100 of 100 devices (100%), 10 of them personal, and no Multi Admin Approval policy covers delete.
  - (bluebook-scoped) exmachina-reader can retire 120 of 120 devices (100%), 20 of them personal, and no Multi Admin Approval policy covers retire.
  - (bluebook-agents) Excluded from approval: BlueBook MCP Automation can wipe 40 devices (10 personal) with no second approver, because MAA policy "Wipe needs approval" lists it as an exclusion.

### EXM-R-002

- **Title:** App-only identity holds a destructive capability (no human sign-in needed)
- **Severity:** high
- **Details:**
  - (bluebook-agents) BlueBook Copilot Connector is an app-only identity. Anyone holding its credentials can retire 40 devices (10 personal) without signing in.
  - (bluebook-empty-fleet) Device Cleanup is an app-only identity that holds retire. The tenant has no managed devices yet, so it reaches none today, but anyone holding its credentials will be able to retire the devices enrolled later in its scope without signing in.
  - (bluebook-forged-key) BlueBook Autopatch is an app-only identity. Anyone holding its credentials can delete 100 devices (10 personal) without signing in.

### EXM-R-003

- **Title:** Self-grant escalation: can give itself a destructive capability
- **Severity:** high
- **Details:**
  - (bluebook-small) caleb@bluebook.test can give itself the power to retire 300 devices (20 personal), in 1 step at the shortest. It can retire 0 devices today.
  - (bluebook-small) caleb@bluebook.test can give itself the power to wipe 300 devices (20 personal), in 1 step at the shortest. It can wipe 0 devices today.
  - (bluebook-small) sam@bluebook.test can give itself the power to retire 95 devices (5 personal), in 1 step at the shortest. It can retire 0 devices today.

### EXM-R-004

- **Title:** Personal devices fall inside a destructive blast radius
- **Severity:** high
- **Details:**
  - (bluebook-agents) BlueBook Copilot Connector can wipe, retire or delete 10 personal devices (of 40 devices in reach). Personal devices hold employees' own data.
  - (bluebook-forged-key) BlueBook Autopatch can wipe, retire or delete 10 personal devices (of 100 devices in reach). Personal devices hold employees' own data.
  - (bluebook-scoped) exmachina-reader can wipe, retire or delete 20 personal devices (of 120 devices in reach). Personal devices hold employees' own data.

### EXM-R-005

- **Title:** Standing (non-PIM) Global Admin / Intune Admin assignments
- **Severity:** high
- **Details:**
  - (bluebook-empty-fleet) kyoko@emptyfleet.bluebook.test holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.
  - (bluebook-forged-key) BlueBook Autopatch holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.
  - (bluebook-small) kyoko@bluebook.test holds Intune Administrator permanently. It needs no PIM activation, approval or time limit.

### EXM-R-006

- **Title:** Intune role assignment scoped to all devices or all users
- **Severity:** medium
- **Details:**
  - (bluebook-empty-fleet) The Intune role assignment Helpdesk - all devices gives Help Desk Operator (wipe, retire) with scope allDevices, which will reach every device enrolled later (the tenant has none today). Scope it to device groups instead.
  - (bluebook-scoped) The Intune role assignment Delete - All devices gives BlueBook Device Delete (delete) with scope allDevices, which reaches 120 devices (20 personal). Scope it to device groups instead.
  - (bluebook-scoped) The Intune role assignment Wipe - All devices South tag gives BlueBook Remote Wipe (wipe, retire) with scope allDevices, which reaches 40 devices (0 personal). Scope it to device groups instead.

### EXM-R-007

- **Title:** Agent-like identity holds a destructive capability (experimental, labelled)
- **Severity:** medium
- **Experimental:** yes
- **Details:**
  - (bluebook-agents) (Experimental) BlueBook Fleet Agent is a Microsoft Entra agent identity and can delete 40 of 40 devices (100%), 10 of them personal. No Multi Admin Approval policy covers delete.
  - (bluebook-agents) (Experimental) BlueBook MCP Automation is declared as an agent in agents.yaml and can retire 40 of 40 devices (100%), 10 of them personal. No Multi Admin Approval policy covers retire.
  - (bluebook-agents) (Experimental) BlueBook MCP Automation is declared as an agent in agents.yaml and can wipe 40 of 40 devices (100%), 10 of them personal. No second approver is needed, because MAA policy "Wipe needs approval" lists it as an exclusion.
  - (bluebook-agents) (Experimental) ivy@agents.bluebook.test is a Microsoft Entra agent user and can retire 10 of 40 devices (25%), 0 of them personal. No Multi Admin Approval policy covers retire.
  - (bluebook-agents) (Experimental) BlueBook Patch Agent is a Microsoft Entra agent identity and can wipe 40 of 40 devices (100%), 10 of them personal. This is covered by MAA policy "Wipe needs approval": a second admin must approve each wipe.

### EXM-R-008

- **Title:** Ex Machina's own token holds write permissions
- **Severity:** medium
- **Details:**
  - (bluebook-scoped) The identity that collected this snapshot holds write permissions: DeviceManagementManagedDevices.PrivilegedOperations.All. Ex Machina only reads; use an identity with the read permissions in docs/permissions.md.

### EXM-R-009

- **Title:** Admin who can wipe devices can sign in without MFA to some apps
- **Severity:** high
- **Details:**
  - (bluebook-forged-key) hal@forged.bluebook.test can wipe or retire 40 devices (0 personal), and no enabled Conditional Access policy requires MFA for them on every app. A stolen password is enough to sign in to any app that no policy covers. Policies that apply but leave a gap: "Admins need MFA or a compliant device" can be satisfied without MFA; "Require MFA for admins (one app excluded)" excludes 1 app; "Require MFA for all users (report-only)" is report-only; "Require MFA off trusted networks" has other conditions (locations).
  - (bluebook-forged-key) nathan@forged.bluebook.test can wipe, retire, delete or run scripts on 100 devices (10 personal), and no enabled Conditional Access policy requires MFA for them on every app. A stolen password is enough to sign in to any app that no policy covers. Policies that apply but leave a gap: "Admins need MFA or a compliant device" can be satisfied without MFA; "Require MFA for admins (one app excluded)" excludes 1 app; "Require MFA for all users (report-only)" is report-only; "Require MFA off trusted networks" has other conditions (locations).

### EXM-R-010

- **Title:** Can run code on a Tier 0 admin's device
- **Severity:** high
- **Details:**
  - (bluebook-small) BlueBook Autopatch can run scripts on BB-0001, the primary device of nathan@bluebook.test (Global Administrator). Code there runs with full rights on the device, where it can take nathan@bluebook.test's signed-in session and with it the role.
  - (bluebook-small) BlueBook Autopatch can run scripts on BB-0002, the primary device of ava@bluebook.test (Intune Administrator). Code there runs with full rights on the device, where it can take ava@bluebook.test's signed-in session and with it the role.
  - (bluebook-small) BlueBook Packaging can run scripts and deploy apps on BB-0001, the primary device of nathan@bluebook.test (Global Administrator). Code there runs with full rights on the device, where it can take nathan@bluebook.test's signed-in session and with it the role.

### EXM-R-011

- **Title:** Outside workload (such as a GitHub Actions workflow) can get a token for an app that can wipe devices
- **Severity:** high
- **Details:**
  - (bluebook-small) BlueBook Autopatch can wipe, retire or run scripts on 300 devices (20 personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. Credential "autopatch-ci" admits any workflow that a pull request in bluebook-corp/autopatch starts (GitHub Actions). Weak because a pull request workflow gets the token before any review, and no environment approval applies; the subject uses repository names, so a renamed or recreated repository can match it.
  - (bluebook-small) BlueBook Packaging can run scripts on 300 devices (20 personal), and it trusts tokens from outside Entra. Whoever can run these workloads gets that reach with no secret to steal. Credential "packaging-release" admits workflows in bluebook-corp/packaging that use the environment "Production" (GitHub Actions).

### EXM-R-012

- **Title:** Eligible admin can activate a role that wipes devices with no approval
- **Severity:** high
- **Details:**
  - (bluebook-small) ava@bluebook.test is eligible for Intune Administrator and can activate it with no approval, then wipe, retire, delete or run scripts on 300 devices (20 personal). Activation requires a justification, for up to 10 hours. PIM itself asks for no MFA, so only Conditional Access stands between a stolen password and the role.

### EXM-R-013

- **Title:** Account that has not signed in for 90 days holds standing power to wipe devices
- **Severity:** medium
- **Details:**
  - (bluebook-small) jay@bluebook.test can wipe or retire 95 devices (5 personal) without PIM, and last signed in on 2026-05-01: 214 days before collection. Nobody has used the account recently, so removing the reach is unlikely to disrupt work, while the account can still be phished or password-sprayed.
  - (bluebook-small) lena@bluebook.test can wipe or retire 95 devices (5 personal) without PIM, and has never signed in (created 2026-08-03): 120 days before collection. Nobody has used the account recently, so removing the reach is unlikely to disrupt work, while the account can still be phished or password-sprayed.

### EXM-R-014

- **Title:** Can read Windows LAPS passwords or BitLocker recovery keys
- **Severity:** high
- **Details:**
  - (bluebook-empty-fleet) kyoko@emptyfleet.bluebook.test can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for every Windows device joined later (the tenant has none today). Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
  - (bluebook-forged-key) BlueBook Autopatch can read Windows LAPS passwords and BitLocker recovery keys through Intune Administrator, for up to 90 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.
  - (bluebook-small) BlueBook Recovery Portal can read BitLocker recovery keys through BitlockerKey.Read.All, for up to 250 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply.

### EXM-R-015

- **Title:** Company-owned Windows devices that can be wiped have no Autopilot registration
- **Severity:** medium
- **Details:**
  - (bluebook-forged-key) 30 of the 90 company-owned Windows devices that 3 identities can wipe have no Windows Autopilot registration (FK-0061, FK-0062, FK-0063, FK-0064, FK-0065 and 25 more). After a wipe, each needs someone to set it up again by hand; Autopilot devices can set themselves up. The tenant has 60 Autopilot registrations.

## Four Eyes

### EXM-F-001

- **Title:** No MAA policy covers device wipe / retire / delete
- **Severity:** high
- **Details:**
  - (bluebook-agents) No Multi Admin Approval access policy covers delete. 1 principal can delete devices without a second administrator's approval.
  - (bluebook-empty-fleet) No Multi Admin Approval access policy covers delete. 2 principals can delete devices without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.
  - (bluebook-forged-key) No Multi Admin Approval access policy covers delete. 2 principals can delete devices without a second administrator's approval.

### EXM-F-002

- **Title:** No MAA policy covers scripts
- **Severity:** high
- **Details:**
  - (bluebook-agents) No Multi Admin Approval access policy covers scripts. 3 principals can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.
  - (bluebook-empty-fleet) No Multi Admin Approval access policy covers scripts. 3 principals can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.
  - (bluebook-scoped) No Multi Admin Approval access policy covers scripts. 1 principal can deploy Windows platform scripts, Remediations or macOS shell scripts without a second administrator's approval.

### EXM-F-003

- **Title:** No MAA policy covers apps
- **Severity:** high
- **Details:**
  - (bluebook-agents) No Multi Admin Approval access policy covers deploy_app. 0 principals can deploy apps without a second administrator's approval.
  - (bluebook-empty-fleet) No Multi Admin Approval access policy covers deploy_app. 2 principals can deploy apps without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.
  - (bluebook-small) No Multi Admin Approval access policy covers deploy_app. 4 principals can deploy apps without a second administrator's approval.

### EXM-F-004

- **Title:** No MAA policy covers Intune RBAC role changes
- **Severity:** high
- **Details:**
  - (bluebook-agents) No Multi Admin Approval access policy covers change_rbac. 0 principals can change Intune roles and role assignments without a second administrator's approval.
  - (bluebook-empty-fleet) No Multi Admin Approval access policy covers change_rbac. 2 principals can change Intune roles and role assignments without a second administrator's approval. The tenant has no managed devices yet, so this counts every principal that holds the capability: each one reaches the devices enrolled later in its scope.
  - (bluebook-forged-key) No Multi Admin Approval access policy covers change_rbac. 2 principals can change Intune roles and role assignments without a second administrator's approval.

### EXM-F-005

- **Title:** No MAA policy protects MAA policy changes themselves
- **Severity:** medium
- **Details:**
  - (bluebook-empty-fleet) The tenant has no Multi Admin Approval access policy, so nothing protects the creation or change of access policies. Intune protects access policy changes automatically once a policy exists.

### EXM-F-006

- **Title:** MAA policy has exclusions (list each excluded object and what it bypasses)
- **Severity:** high
- **Details:**
  - (bluebook-agents) BlueBook MCP Automation is excluded from the access policy Wipe needs approval, so its app-only calls bypass approval for wipe. It can wipe 40 devices (10 personal) app-only with no approval.
  - (bluebook-forged-key) BlueBook Autopatch is excluded from the access policy Wipe needs approval, so its app-only calls bypass approval for wipe. It can wipe 100 devices (10 personal) app-only with no approval.

### EXM-F-007

- **Title:** Script approval gap: some script channels are not proven to be covered
- **Severity:** high
- **Details:**
  - (bluebook-forged-key) Script access policies (Scripts need approval) cover Windows platform scripts, as Microsoft documents. Not proven covered: Remediations (coverage unverified, see V-022); macOS shell scripts (not listed: Microsoft says the policy applies to devices that run Windows, see V-022). 2 principals can use these channels without a documented approval step.

### EXM-F-010

- **Title:** A principal outside the approver group can add members to it: group owner, Groups Admin or User Admin (when the group is not role-assignable), or an app with `GroupMember.ReadWrite.All` / `Group.ReadWrite.All`
- **Severity:** high
- **Details:**
  - (bluebook-forged-key) BlueBook Autopatch is not an approver but can add members to the approver group MAA-Approvers (add_security_group_member through Intune Administrator). The group approves: Scripts need approval, Wipe needs approval.
  - (bluebook-forged-key) BlueBook Group Sync is not an approver but can add members to the approver group MAA-Approvers (add_group_member through GroupMember.ReadWrite.All). The group approves: Scripts need approval, Wipe needs approval.
  - (bluebook-forged-key) gina@forged.bluebook.test is not an approver but can add members to the approver group MAA-Approvers (add_group_member through Groups Administrator). The group approves: Scripts need approval, Wipe needs approval.

### EXM-F-011

- **Title:** Approver group is not role-assignable (`isAssignableToRole = false`), so a wider set of roles can change its membership
- **Severity:** medium
- **Details:**
  - (bluebook-forged-key) The approver group MAA-Approvers is not role-assignable, so Groups Administrators, User Administrators, Intune Administrators and apps with group write permissions can change its members. 7 principals can add members today.

### EXM-F-012

- **Title:** A principal can create a new account and make it an approver (for example Global Admin or User Administrator plus a membership path). This is the "attacker brings their own second key" path
- **Severity:** critical
- **Details:**
  - (bluebook-forged-key) hal@forged.bluebook.test can create a user (create_user through User Administrator) and add it to the approver group MAA-Approvers (add_group_member through User Administrator). That account can approve hal@forged.bluebook.test's own requests for: Scripts need approval, Wipe needs approval.
  - (bluebook-forged-key) nathan@forged.bluebook.test can create a user (create_user through Global Administrator) and add it to the approver group App-Approvers (add_role_assignable_group_member through Global Administrator). That account can approve nathan@forged.bluebook.test's own requests for: Apps need approval.
  - (bluebook-forged-key) nathan@forged.bluebook.test can create a user (create_user through Global Administrator) and add it to the approver group MAA-Approvers (add_group_member through Global Administrator). That account can approve nathan@forged.bluebook.test's own requests for: Scripts need approval, Wipe needs approval.

### EXM-F-013

- **Title:** A principal is PIM-eligible for a role that grants approver membership or MAA policy management
- **Severity:** medium
- **Details:**
  - (bluebook-forged-key) uma@forged.bluebook.test is PIM-eligible for User Administrator. After activation it can add members to the approver group MAA-Approvers.

### EXM-F-014

- **Title:** Approvers without phishing-resistant MFA registered (when `auth_methods` is available)
- **Severity:** high
- **Details:**
  - (bluebook-forged-key) ben@forged.bluebook.test approves for MAA-Approvers but has no phishing-resistant method registered (registered: microsoftAuthenticatorPush, softwareOneTimePasscode). A phished approver is a forged second key.

### EXM-F-015

- **Title:** Approver group has fewer than 2 enabled human members (operational and safety risk)
- **Severity:** medium
- **Details:**
  - (bluebook-forged-key) The approver group App-Approvers has 1 enabled human approver among its direct members. An approver can't approve their own request, so requests for Apps need approval can stall, and whoever adds the next member decides who approves.

### EXM-F-016

- **Title:** A destructive principal and its forgery path both exist: the combined finding "this identity can wipe N devices and can also supply its own approval"
- **Severity:** critical
- **Details:**
  - (bluebook-forged-key) hal@forged.bluebook.test can wipe 40 of 100 devices (0 personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: wipe under Wipe needs approval (approvers MAA-Approvers). This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).
  - (bluebook-forged-key) nathan@forged.bluebook.test can wipe 100 of 100 devices (10 personal) and can also supply its own approval: it can create an account and add it to the approver group. Covered actions: wipe under Wipe needs approval (approvers MAA-Approvers). This assumes one approval from any covering policy's approver group is enough, which Microsoft does not document (V-021).

### EXM-F-017

- **Title:** Approver takeover: a principal can reset an approver's credentials
- **Severity:** critical
- **Details:**
  - (bluebook-forged-key) ben@forged.bluebook.test can reset the password or authentication methods of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as Authentication Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval.
  - (bluebook-forged-key) hal@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as User Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025).
  - (bluebook-forged-key) hana@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as Helpdesk Administrator. Signed in as one of them, it can approve requests for: Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025).

### EXM-F-018

- **Title:** Rubber-stamp approver: approves Multi Admin Approval requests within minutes or with no real justification
- **Severity:** medium
- **Details:**
  - (bluebook-forged-key) ana@forged.bluebook.test approved 12 Multi Admin Approval requests and rejected 0. The median time from request to decision was 30 seconds, and 12 of 12 approvals had no justification or reused the same text. An attacker's request would likely be approved the same way.

### EXM-F-019

- **Title:** One approver made most of the tenant's Multi Admin Approval approvals
- **Severity:** medium
- **Details:**
  - (bluebook-agents) ben@agents.bluebook.test made 10 of the tenant's 11 Multi Admin Approval approvals (91%). Whoever takes over that one account holds the second key for almost every request.

### EXM-F-020

- **Title:** Two approvers approve each other's Multi Admin Approval requests
- **Severity:** medium
- **Details:**
  - (bluebook-forged-key) ben@forged.bluebook.test approved 3 of carl@forged.bluebook.test's Multi Admin Approval requests, and carl@forged.bluebook.test approved 3 of ben@forged.bluebook.test's. The two hold both keys for each other: whoever controls both accounts can request and approve a destructive action with no one else involved.
