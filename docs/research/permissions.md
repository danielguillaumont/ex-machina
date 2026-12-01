# Ex Machina: permission semantics research (Session 1)

Researched 2026-12-01. Sources were fetched that day:
- Graph docs from `microsoftgraph/microsoft-graph-docs-contrib@main` (raw markdown). Live URL = `https://learn.microsoft.com/graph/api/<page-name>`.
- Entra docs from `MicrosoftDocs/entra-docs@main`.
- Intune docs from learn.microsoft.com, with `Accept: text/markdown`. The Intune source repo (`MicrosoftDocs/memdocs-pr`) is private.

Legend:
- **VERIFIED**: quoted from a Microsoft source.
- **COMMUNITY**: seen only in non-Microsoft sources.
- **UNVERIFIED**: could not confirm.
- **DOC-CONFLICT**: Microsoft sources disagree.

GUIDs are left out on purpose. Per CLAUDE.md rule 3, resolve permission IDs at runtime from the Microsoft Graph service principal's `appRoles`. Entra role template IDs are given because the task asked for them. They are documented constants, but they still belong in a catalog, not in Go code.

---

## 1. Microsoft Graph permissions per operation

Graph pages use two table formats:
- Older Intune pages say "Permissions (from least to most privileged)" in a single list.
- Newer pages have separate "Least privileged" and "Higher privileged" columns.

Both are quoted verbatim below. Only the **Application** row is shown unless noted.

### 1a. Intune device actions

| Operation | Endpoint | Application permission(s), verbatim | Source |
|---|---|---|---|
| wipe | `POST /deviceManagement/managedDevices/{id}/wipe` | `DeviceManagementManagedDevices.PrivilegedOperations.All` (only entry; same in v1.0 and beta) | https://learn.microsoft.com/graph/api/intune-devices-manageddevice-wipe |
| retire | `POST /deviceManagement/managedDevices/{id}/retire` | `DeviceManagementManagedDevices.PrivilegedOperations.All` (only entry; v1.0 and beta) | https://learn.microsoft.com/graph/api/intune-devices-manageddevice-retire |
| delete | `DELETE /deviceManagement/managedDevices/{id}` | `DeviceManagementManagedDevices.ReadWrite.All` (only entry, v1.0). **Not** PrivilegedOperations. | https://learn.microsoft.com/graph/api/intune-devices-manageddevice-delete |
| cleanWindowsDevice (Fresh Start) | `POST .../managedDevices/{id}/cleanWindowsDevice` | `DeviceManagementManagedDevices.PrivilegedOperations.All` | https://learn.microsoft.com/graph/api/intune-devices-manageddevice-cleanwindowsdevice |
| initiateOnDemandProactiveRemediation (beta) | `POST .../managedDevices/{id}/initiateOnDemandProactiveRemediation` | `DeviceManagementManagedDevices.PrivilegedOperations.All` | beta: https://learn.microsoft.com/graph/api/intune-devices-manageddevice-initiateondemandproactiveremediation?view=graph-rest-beta |

**Key fact:** `DeviceManagementManagedDevices.ReadWrite.All` describes itself as "Does not allow high impact operations such as remote wipe". It is still the documented permission for **DELETE managedDevice**. So for modelling: ReadWrite.All grants `delete` but not `wipe` or `retire`.

### 1b. Scripts and remediations (beta only; none of these resources exist in v1.0)

| Operation | Application permission(s), verbatim | Notes | Source |
|---|---|---|---|
| deviceManagementScript create (`POST /beta/deviceManagement/deviceManagementScripts`) | `DeviceManagementScripts.ReadWrite.All`; also, under sub-headings "**Device management**" and "**Policy Set**": `DeviceManagementConfiguration.ReadWrite.All` | Header reads "(from **most** to least privileged)", which differs from other pages. | https://learn.microsoft.com/graph/api/intune-shared-devicemanagementscript-create?view=graph-rest-beta |
| deviceManagementScript assign | `DeviceManagementScripts.ReadWrite.All`; "**Device management**": `DeviceManagementConfiguration.ReadWrite.All` | Same format | https://learn.microsoft.com/graph/api/intune-shared-devicemanagementscript-assign?view=graph-rest-beta |
| deviceShellScript create / assign (macOS) | `DeviceManagementScripts.ReadWrite.All` (only entry) | | .../intune-devices-deviceshellscript-create, .../intune-devices-deviceshellscript-assign (beta) |
| deviceHealthScript create / assign (Remediations) | `DeviceManagementScripts.ReadWrite.All` (only entry) | | .../intune-devices-devicehealthscript-create, .../intune-devices-devicehealthscript-assign (beta) |
| deviceComplianceScript create, deviceCustomAttributeShellScript create | `DeviceManagementScripts.ReadWrite.All` | | beta pages of the same names |

**Key fact:** `DeviceManagementScripts.ReadWrite.All` exists. Its description is "read and write Microsoft Intune device compliance scripts, device management scripts, device shell scripts, device custom attribute shell scripts and device health scripts". Only the Windows PowerShell `deviceManagementScripts` pages still list `DeviceManagementConfiguration.ReadWrite.All` as an alternative.
- **UNVERIFIED:** whether `DeviceManagementConfiguration.ReadWrite.All` still works for shell and health scripts at runtime. The pages list only Scripts.ReadWrite.All. Model it as Scripts.ReadWrite.All only for shell and health scripts, and as either permission for deviceManagementScripts.

### 1c. Apps

| Operation | Application permission(s), verbatim | Source |
|---|---|---|
| win32LobApp create, v1.0 (`POST /deviceAppManagement/mobileApps`) | `DeviceManagementConfiguration.ReadWrite.All, DeviceManagementApps.ReadWrite.All` (least to most) | https://learn.microsoft.com/graph/api/intune-apps-win32lobapp-create |
| mobileApp assign, v1.0 (`POST /deviceAppManagement/mobileApps/{id}/assign`) | `DeviceManagementConfiguration.ReadWrite.All, DeviceManagementApps.ReadWrite.All` | https://learn.microsoft.com/graph/api/intune-apps-mobileapp-assign |
| win32LobApp create / mobileApp assign, beta | `DeviceManagementApps.ReadWrite.All` (only entry) | beta pages of the same names |

**DOC-CONFLICT:**
- v1.0 lists `DeviceManagementConfiguration.ReadWrite.All` as enough to create and assign apps. Beta lists only `DeviceManagementApps.ReadWrite.All`.
- Recommendation: treat both as granting `deploy_app` (worst case). Mark the Configuration path `verified: partial` and add `TODO(verify)`.

### 1d. Intune RBAC

| Operation | Application permission(s) | Source |
|---|---|---|
| roleDefinition create (`POST /deviceManagement/roleDefinitions`) | `DeviceManagementRBAC.ReadWrite.All` | https://learn.microsoft.com/graph/api/intune-rbac-roledefinition-create |
| roleDefinition update (beta) | `DeviceManagementRBAC.ReadWrite.All` | beta intune-rbac-roledefinition-update |
| roleAssignment create / update (v1.0 `roleAssignments`) | `DeviceManagementRBAC.ReadWrite.All` | https://learn.microsoft.com/graph/api/intune-rbac-roleassignment-create , ...-update |
| deviceAndAppManagementRoleAssignment create (beta) | `DeviceManagementRBAC.ReadWrite.All` | beta intune-rbac-deviceandappmanagementroleassignment-create |

### 1e. Multi Admin Approval (beta only)

| Operation | Application permission(s), verbatim | Source |
|---|---|---|
| operationApprovalPolicy create | `DeviceManagementRBAC.Read.All, DeviceManagementRBAC.ReadWrite.All` | https://learn.microsoft.com/graph/api/intune-rbac-operationapprovalpolicy-create?view=graph-rest-beta |
| operationApprovalPolicy update | `DeviceManagementRBAC.Read.All, DeviceManagementRBAC.ReadWrite.All` | ...-update |
| operationApprovalPolicy delete | `DeviceManagementRBAC.Read.All, DeviceManagementRBAC.ReadWrite.All` | ...-delete |
| operationApprovalRequest approve | `DeviceManagementConfiguration.Read.All, DeviceManagementRBAC.Read.All` | ...-operationapprovalrequest-approve |

**Doc-quality warning:**
- The tables list a *Read* permission as enough to create, update or delete policies. That is almost certainly a generated-docs error. Model `manage_maa` as `DeviceManagementRBAC.ReadWrite.All` only.
- Learn also says "Applications can't approve or reject MAA requests — only interactive admin accounts can approve requests" (https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval-graph-api). So the approve page's app permission row should not be modelled as an approval capability.
- **UNVERIFIED:** whether app-only `DeviceManagementRBAC.ReadWrite.All` can change MAA policies without approval. Learn says changes to access policies themselves need a second admin, and app-auth calls are intercepted. An excluded app's power over the "operationApprovalPolicy" type is not documented.

### 1f. Entra grant powers

| Operation | Least privileged (Application) | Higher privileged (Application) | Delegated-role note | Source |
|---|---|---|---|---|
| Create unifiedRoleAssignment (`POST /roleManagement/directory/roleAssignments`) | `RoleManagement.ReadWrite.Directory` (only entry) | n/a | "*Privileged Role Administrator* is the least privileged role supported for this operation." | https://learn.microsoft.com/graph/api/rbacapplication-post-roleassignments |
| Add group member (`POST /groups/{id}/members/$ref`), member = user or group | `GroupMember.ReadWrite.All` | (table gives least only) | See role-assignable rule below | https://learn.microsoft.com/graph/api/group-post-members |
| same, member = servicePrincipal | `GroupMember.ReadWrite.All and Application.ReadWrite.All` | | | same |
| same, member = device | `GroupMember.ReadWrite.All and Device.ReadWrite.All` | | | same |
| Create user (`POST /users`) | `User.Create` | `User.ReadWrite.All, Directory.ReadWrite.All` | | https://learn.microsoft.com/graph/api/user-post-users |
| application addPassword | `Application.ReadWrite.OwnedBy` | `Application.ReadWrite.All, Directory.ReadWrite.All` | Roles: owner (non-admin), Application Developer (owned apps), Cloud Application Administrator, Application Administrator | https://learn.microsoft.com/graph/api/application-addpassword |
| application addKey | `Application.ReadWrite.OwnedBy` | `Application.ReadWrite.All, Directory.ReadWrite.All` | "An application doesn't need any specific permission to roll its own keys." (requires proof-of-possession JWT signed by an existing key) | https://learn.microsoft.com/graph/api/application-addkey |
| servicePrincipal addPassword / addKey | `Application.ReadWrite.OwnedBy` | `Application.ReadWrite.All, Directory.ReadWrite.All` | same roles as above | https://learn.microsoft.com/graph/api/serviceprincipal-addpassword , ...-addkey |
| application update (e.g. `passwordCredentials`/`keyCredentials`) | `Application.ReadWrite.OwnedBy` | `Application.ReadWrite.All, HardDeletionSetting.ReadWrite.Enable` | | https://learn.microsoft.com/graph/api/application-update |
| Grant app role to SP (`POST /servicePrincipals/{id}/appRoleAssignments` or `/appRoleAssignedTo`) | `AppRoleAssignment.ReadWrite.All and Application.Read.All` | `AppRoleAssignment.ReadWrite.All and Directory.Read.All, Application.ReadWrite.All` | "Privileged Role Administrator - the least privileged role supported for Microsoft Graph and Azure AD Graph app roles". Also lists Directory Writer, Hybrid Identity Administrator, Identity Governance Administrator, User Administrator, Application Administrator, Cloud Application Administrator, Directory Synchronization Accounts, Agent ID Administrator (agent users only). | https://learn.microsoft.com/graph/api/serviceprincipal-post-approleassignedto |
| Grant app role to user (`POST /users/{id}/appRoleAssignments`) | `AppRoleAssignment.ReadWrite.All` | Not available. | | https://learn.microsoft.com/graph/api/user-post-approleassignments |
| Create group (`POST /groups`) | `Group.Create` | `Directory.ReadWrite.All, Group-PreferredDataLocation.ReadWrite.All, Group.ReadWrite.All` | | https://learn.microsoft.com/graph/api/group-post-groups |
| Update user (`PATCH /users/{id}`) | `User.ReadUpdate.All` | `User.ReadWrite.All, Directory.ReadWrite.All` | "*User-PasswordProfile.ReadWrite.All* is the least privileged permission to update the **passwordProfile** property." | https://learn.microsoft.com/graph/api/user-update |
| Reset password via auth method (`POST .../authentication/methods/{id}/resetPassword`) | **Application: Not supported.** | | Delegated only: `UserAuthenticationMethod.ReadWrite.All` | https://learn.microsoft.com/graph/api/authenticationmethod-resetpassword |

**Role-assignable group rule (VERIFIED, two sources):**
- Graph, group-post-members: "To add members to a role-assignable group, the app must also be assigned the *RoleManagement.ReadWrite.Directory* permission and the calling user must be assigned a supported Microsoft Entra role. *Privileged Role Administrator* is the least privileged role that is supported for this operation."
- Entra, groups-concept: "For Microsoft Graph, the *RoleManagement.ReadWrite.Directory* permission is required to be able to manage the membership of role-assignable groups. The *Group.ReadWrite.All* permission won't work." (https://learn.microsoft.com/entra/identity/role-based-access-control/groups-concept)
- Model: app-only add-member to a role-assignable group needs `GroupMember.ReadWrite.All` (or Group.ReadWrite.All) **plus** `RoleManagement.ReadWrite.Directory`. In practice, `RoleManagement.ReadWrite.Directory` already lets you assign the role directly.
- **UNVERIFIED:** whether `RoleManagement.ReadWrite.Directory` alone, without a GroupMember/Group permission, is enough for app-only member add. The page wording ("must *also*") implies it is not.

Groups-concept also says:
- "Group nesting isn't supported. A group can't be added as a member of a role-assignable group."
- "The membership type for role-assignable groups must be Assigned and can't be a Microsoft Entra dynamic group."

Delegated roles listed for `groups/members/update` on non-role-assignable groups (group-post-members):
- Group owners
- Directory Writers
- Groups Administrator
- Identity Governance Administrator
- User Administrator
- Exchange / SharePoint / Teams / Yammer Administrator: "only for Microsoft 365 groups"
- Intune Administrator: "only for security groups"

### 1g. Permission semantics (Graph permissions reference)

Source for every row: https://learn.microsoft.com/graph/permissions-reference (raw `concepts/permissions-reference.md`, plus `includes/permissions-notes/*.md`). Admin consent is required for all of them. Application-side description is quoted.

| Permission | Application description (verbatim, trimmed) | Extra notes (verbatim) | Capability mapping (our model) |
|---|---|---|---|
| DeviceManagementManagedDevices.PrivilegedOperations.All | "Perform user-impacting remote actions on Microsoft Intune devices": "Allows the app to perform remote high impact actions such as wiping the device or resetting the passcode on devices managed by Microsoft Intune, without a signed-in user." | Intune licensing note only | wipe, retire (and cleanWindowsDevice, on-demand remediation) |
| DeviceManagementManagedDevices.ReadWrite.All | "Allows the app to read and write the properties of devices managed by Microsoft Intune, without a signed-in user. Does not allow high impact operations such as remote wipe and password reset on the device's owner" | | delete (per DELETE page) |
| DeviceManagementConfiguration.ReadWrite.All | "...read and write properties of Microsoft Intune-managed device configuration and device compliance policies and their assignment to groups, without a signed-in user." | | run_script (deviceManagementScripts only, per beta page); deploy_app per v1.0 pages (DOC-CONFLICT) |
| DeviceManagementApps.ReadWrite.All | "...read and write the properties, group assignments and status of apps, app configurations and app protection policies managed by Microsoft Intune, without a signed-in user." | | deploy_app |
| DeviceManagementRBAC.ReadWrite.All | "...read and write the properties relating to the Microsoft Intune Role-Based Access Control (RBAC) settings, without a signed-in user." | | change_rbac, manage_maa |
| DeviceManagementServiceConfig.ReadWrite.All | "...read and write Microsoft Intune service properties including device enrollment and third party service connection configuration, without a signed-in user." | | none of ours directly (**UNVERIFIED** whether it reaches scope tags or MAA; not listed on those pages) |
| DeviceManagementScripts.ReadWrite.All | "Read and write Microsoft Intune Scripts": "...read and write Microsoft Intune device compliance scripts, device management scripts, device shell scripts, device custom attribute shell scripts and device health scripts, without a signed-in user." | Exists (VERIFIED) | run_script |
| RoleManagement.ReadWrite.Directory | "...read and manage the role-based access control (RBAC) settings for your company's directory, without a signed-in user. This includes instantiating directory roles and managing directory role membership..." | CAUTION: "allow an application to grant additional privileges to itself, other applications, or any user... can read and write `/directoryRoles` and `/roleManagement/directory/*`... working with PIM for Microsoft Entra roles APIs." | grant_entra_role; add_group_member (role-assignable, with GroupMember) |
| AppRoleAssignment.ReadWrite.All | "...manage permission grants for application permissions to any API (including Microsoft Graph) and application assignments for any app, without a signed-in user." | CAUTION: "allow an application to grant additional privileges to itself, other applications, or any user." | grant_app_permission |
| Application.ReadWrite.All | "...create, read, update and delete applications and service principals without a signed-in user. Allows management of app role assignments, except those exposed by Microsoft Graph. Does not allow management of delegated permission grants." | "Permissions that allow managing credentials, such as *Application.ReadWrite.All*, allow an application to act as other entities, and use the privileges they were granted." | add_app_credential (any app/SP); grant_app_permission for non-Graph APIs only |
| Application.ReadWrite.OwnedBy | "...create other applications, and fully manage those applications (read, update, update application secrets and delete), without a signed-in user. It cannot update any apps that it is not an owner of." | "allows the same operations as *Application.ReadWrite.All* but only on applications and service principals that the calling app is an owner of." | add_app_credential (owned apps/SPs only) |
| GroupMember.ReadWrite.All | "...list groups, read basic properties, read and update the membership of the groups this app has access to without a signed-in user. Group properties and owners cannot be updated and groups cannot be deleted." | | add_group_member (non-role-assignable) |
| Group.ReadWrite.All | "...create groups, read all group properties and memberships, update group properties and memberships, and delete groups..." | Adding an SP member needs SP write permission too | add_group_member (non-role-assignable); create group |
| User.ReadWrite.All | "Allows the app to read and update user profiles without a signed in user." | "...update all the declared properties... except for their **passwordProfile** and **employeeLeaveDateTime**. Updating sensitive properties is only allowed on non-admin users and users with lesser-privileged admin roles" | create_user (higher-priv entry on POST /users). **Not** reset_password. |
| User.Create | "Allows the app to create users, without a signed-in user." | Newer least-privileged permission | create_user |
| User-PasswordProfile.ReadWrite.All | "...read and write password profiles and reset passwords for all users, without a signed-in user." | Least-privileged for `passwordProfile` | reset_password. **UNVERIFIED:** which admin targets app-only may reset. The "who can" tables cover roles only. |
| Directory.ReadWrite.All | "...read and write data in your organization's directory, such as users, and groups, without a signed-in user. Does not allow user or group deletion." (Delegated text adds: "or reset user passwords") | Before 2020-12-03, granting it also assigned Directory Writers; not removed automatically. Rollout of the fix completed 2021-01-11. | create_user, add_group_member (non-role-assignable), add_app_credential (listed as higher-priv on addPassword/addKey) |
| DeviceManagementManagedDevices.Read.All | "...read the properties of devices managed by Microsoft Intune, without a signed-in user." | | read only |
| DeviceManagementRBAC.Read.All | "...read the properties relating to the Microsoft Intune Role-Based Access Control (RBAC) settings, without a signed-in user." | | read only |
| DeviceManagementConfiguration.Read.All | "...read properties of Microsoft Intune-managed device configuration and device compliance policies and their assignment to groups..." | | read only |
| DeviceManagementApps.Read.All | "...read the properties, group assignments and status of apps, app configurations and app protection policies managed by Microsoft Intune..." | | read only |
| DeviceManagementScripts.Read.All | "...read Microsoft Intune device compliance scripts, device management scripts, device shell scripts, device custom attribute shell scripts and device health scripts..." | Probably needed for collectors | read only |
| DeviceManagementServiceConfig.Read.All | "...read Microsoft Intune service properties including device enrollment and third party service connection configuration..." | | read only |
| Directory.Read.All | "...read data in your organization's directory, such as users, groups and apps, without a signed-in user." | | read only |
| RoleManagement.Read.Directory | "...read the role-based access control (RBAC) settings for your company's directory... directory role templates, directory roles and memberships." | | read only |
| Application.Read.All | "...read all applications and service principals without a signed-in user." | | read only |
| GroupMember.Read.All | "...read memberships and basic group properties for all groups without a signed-in user." | | read only |
| User.Read.All | "Allows the app to read user profiles without a signed in user." | | read only |
| AuditLog.Read.All | "Allows the app to read and query your audit log activities, without a signed-in user." | | read only |
| UserAuthenticationMethod.Read.All | "...read authentication methods of all users in your organization, without a signed-in user... does not allow the app to see secret information like passwords..." | | read only |

---

## 2. Entra built-in roles

Sources:
- Role table and template IDs: https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference (`ms.date 11/03/2026`).
- Per-role actions: include files `docs/identity/role-based-access-control/includes/<role>.md`.
- Reset and sensitive tables: https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions

"Privileged" means the role carries the PRIVILEGED label in the reference table.

| Display name | templateId | Privileged | Capabilities / grant powers (our model) | Doc evidence (verbatim) |
|---|---|---|---|---|
| Global Administrator | 62e90394-69f5-4237-9190-012177145e10 | Yes | Everything: all Intune caps (`microsoft.intune/allEntities/allTasks`), grant_entra_role (`roleAssignments/allProperties/allTasks`), grant_app_permission, add_app_credential (`applications/allProperties/allTasks`, `servicePrincipals/allProperties/allTasks`), add_group_member incl. role-assignable (`groups/allProperties/allTasks`), create_user, reset_password (all, incl. other GAs, per table) | "Can manage all aspects of Microsoft Entra ID and Microsoft services that use Microsoft Entra identities." |
| Intune Administrator (Graph name: "Intune Service Administrator") | 3a2c62db-5318-420d-8d74-23affee5d9d5 | Yes | wipe, retire, delete, run_script, deploy_app, change_rbac, manage_maa (`microsoft.intune/allEntities/allTasks`). add_group_member for **security groups excluding role-assignable**. **No** create_user, **no** reset_password (has only `users/basic/update`, `users/manager/update`, `users/photo/update`). Also Entra `devices/delete` and `bitlockerKeys/key/read`. | "Users with this role have global permissions within Microsoft Intune Online... This role can create and manage all security groups. However, Intune Administrator does not have admin rights over Microsoft 365 groups." / `microsoft.directory/groups.security/members/update` "Update members of Security groups, excluding role-assignable groups" / "In the Microsoft Graph API and Microsoft Graph PowerShell, this role is named Intune Service Administrator." |
| Privileged Role Administrator | e8611ab8-c189-46e8-94e1-60213ab1f814 | Yes | grant_entra_role (all roles incl. GA); add_group_member on role-assignable groups; grant_app_permission incl. MS Graph (`servicePrincipals/appRoleAssignedTo/update`; least-privileged for Graph app roles); `oAuth2PermissionGrants/allProperties/allTasks`. **No** create_user / reset_password. | "This role grants the ability to manage assignments for all Microsoft Entra roles including the Global Administrator role. This role does not include any other privileged abilities in Microsoft Entra ID like creating or updating users. However, users assigned to this role can grant themselves or others additional privilege by assigning additional roles." / "They can create and manage groups that can be assigned to Microsoft Entra roles." |
| Privileged Authentication Administrator | 7be44c8a-adaf-4e2a-84d6-ab2649e08a13 | Yes | reset_password for **any** user incl. GAs; set auth methods | "Set or reset any authentication method (including passwords) for any user, including Global Administrators." Also: "Delete or restore any users, including Global Administrators." |
| Application Administrator | 9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3 | Yes | add_app_credential on **all** apps and SPs (`applications/credentials/update`, `servicePrincipals/credentials/update`); create apps/SPs; app-role assignment (`servicePrincipals/appRoleAssignedTo/update`) but consent **excludes MS Graph / AAD Graph application permissions** | "Users assigned this role can add credentials to an application, and use those credentials to impersonate the application's identity... It is important to understand that assigning a user to the Application Administrator role gives them the ability to impersonate an application's identity." / `managePermissionGrantsForAll.microsoft-application-admin`: "...except for application permissions for Microsoft Graph and Azure AD Graph" |
| Cloud Application Administrator | 158c047a-c907-4556-b7ef-446551a6b5f7 | Yes | Same as Application Administrator minus App Proxy | "Users in this role have the same permissions as the Application Administrator role, excluding the ability to manage application proxy." Same credential warning text. |
| Groups Administrator | fdd7a751-b60b-444a-984c-02652fe8fa1c | **No** (no PRIVILEGED label) | add_group_member on security + M365 groups **excluding role-assignable**; create groups | `microsoft.directory/groups/members/update` "Update members of Security groups and Microsoft 365 groups, excluding role-assignable groups" |
| User Administrator | fe930be7-5e62-47db-91af-98c3a49a38b1 | Yes | create_user (`users/create`); add_group_member excluding role-assignable; reset_password for limited set (see table); `servicePrincipals/appRoleAssignedTo/update` | "Create users", "Create and manage all groups", "Reset passwords" (see "Who can reset passwords"). Cannot: "change the credentials or reset MFA for members and owners of a role-assignable group." |
| Authentication Administrator | c4e39bd9-1100-46d3-8c65-fb160da0071f | Yes | reset_password for non-admins and some roles | "Set or reset any authentication method (including passwords) for nonadministrators and some roles." Cannot: "change the credentials or reset MFA for members and owners of a role-assignable group." |
| Helpdesk Administrator | 729827e3-9c14-49f7-bb1b-9608f156bbb8 | Yes | reset_password for non-admins and a few roles. Intune: see note below. | "Can reset passwords for non-administrators and Helpdesk Administrators." |
| Password Administrator | 966707d0-3269-4727-9be2-8c3a10f19b9d | Yes | reset_password (narrowest) | "Can reset passwords for non-administrators and Password Administrators." |
| Hybrid Identity Administrator | 8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2 | Yes | grant_app_permission (`servicePrincipals/appRoleAssignedTo/update`); creates/updates apps and SPs but **no** `applications/credentials/update` and **no** `servicePrincipals/credentials/update` in its list; manages federation (out of scope) | role include file |
| Directory Writers | 9360feb5-f418-4baa-8175-e2a00bac4301 | Yes | create_user (`users/create`); add_group_member excluding role-assignable; `servicePrincipals/appRoleAssignedTo/update` | "Can read and write basic directory information. For granting access to applications, not intended for users." |

Notes:
- **Helpdesk Administrator vs Intune:** the Intune RBAC overview table gives "Helpdesk administrator (This role is equivalent to the Intune *Help Desk Operator* role)", with *All Intune data* = "Read Only" (https://learn.microsoft.com/intune/fundamentals/role-based-access-control/overview).
  - **DOC-AMBIGUITY:** "equivalent" versus "Read Only". Model Entra Helpdesk Admin as **no** Intune destructive capability. `TODO(verify)` in a lab.
- **Security Administrator:** "Read only (full administrative permissions for Endpoint Security node)".
  - **UNVERIFIED:** whether that includes any device action. Model as none.
- **Other Entra roles with Intune access:** the same Intune overview table lists Conditional Access Admin (None), Security Operator/Reader (Read only), Global Reader (Read Only), and Compliance roles. Only Global Administrator and Intune Administrator have "Read/write" on all Intune data.
- **Who can manage role-assignable group membership:** "By default, Privileged Role Administrators can manage the membership of a role-assignable group, but you can delegate the management of role-assignable groups by adding group owners." Every member-update action held by Groups Admin, User Admin, Directory Writers and Intune Admin says "excluding role-assignable groups". Global Admin has `groups/allProperties/allTasks`.
  - **CONFIRMED:** only GA, PRA and group owners can manage role-assignable group membership (plus custom roles; see note).
  - **UNVERIFIED:** whether a custom role can hold a permission that covers role-assignable membership.
- **Creating role-assignable groups:** "You must be assigned at least the Privileged Role Administrator role to create a role-assignable group."
- **Credentials of role-assignable group members:** "To prevent elevation of privilege, you must be assigned at least the Privileged Authentication Administrator role to change the credentials, reset MFA, or modify sensitive attributes for members and owners of a role-assignable group."
- **App/SP credential exception: UNVERIFIED / not found.** No Microsoft page found says Application Administrator or Cloud Application Administrator are blocked from adding credentials to SPs or apps that hold privileged roles. The role pages state the ability with no exception. Do not model an exception.
  - Possible real-world limits worth a separate verify item: app instance property lock, restricted management administrative units, Microsoft first-party SPs.

### Who can reset passwords (verbatim table, tenant-scope roles)

Source: https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions#who-can-reset-passwords. Columns = actor, rows = target. Y = yes.

| Target role | Password Admin | Helpdesk Admin | Auth Admin | User Admin | Priv Auth Admin | Global Admin |
|---|---|---|---|---|---|---|
| Auth Admin | | | Y | | Y | Y |
| Directory Readers | Y | Y | Y | Y | Y | Y |
| Global Admin | | | | | Y | Y* |
| Groups Admin | | | | Y | Y | Y |
| Guest Inviter | Y | Y | Y | Y | Y | Y |
| Helpdesk Admin | | Y | | Y | Y | Y |
| Message Center Reader | | Y | Y | Y | Y | Y |
| Password Admin | Y | Y | Y | Y | Y | Y |
| Privileged Auth Admin | | | | | Y | Y |
| Privileged Role Admin | | | | | Y | Y |
| Reports Reader | | Y | Y | Y | Y | Y |
| User (no admin role) | Y | Y | Y | Y | Y | Y |
| User (no admin role, member/owner of role-assignable group) | | | | | Y | Y |
| User with role scoped to restricted management AU | | | | | Y | Y |
| User Admin | | | | Y | Y | Y |
| User Experience Success Manager | | Y | Y | Y | Y | Y |
| Usage Summary Reports Reader | | Y | Y | Y | Y | Y |
| All other built-in and custom roles | | | | | Y | Y |

- `*` on GA→GA has no footnote in the source. **UNVERIFIED** meaning.
- Intune Administrator is a target that falls under "All other built-in and custom roles". Only PAA and GA can reset an Intune Admin's password.
- "Security Administrator, Security Operator, and Entra SOC Identity Responder are limited to non-administrative user accounts."
- Partner Tier2 Support can reset all, including GAs; Partner Tier1 only non-admins. Both are "deprecated".
- AU-scoped role assignments: "further restrictions apply". Not modelled here.
- A "Who can perform sensitive actions" table exists too: Auth Admin, User Admin, PAA, GA, with the same row pattern. It covers `accountEnabled`, phones, `otherMails`, `passwordProfile`, `userPrincipalName`, delete and restore.

---

## 3. Intune RBAC permission strings

### 3a. UI names (VERIFIED)

Source: https://learn.microsoft.com/intune/fundamentals/role-based-access-control/create-custom-role ("Custom role permissions").

| Capability | UI permission ("Category / Action") | Doc description (trimmed) |
|---|---|---|
| wipe | Remote tasks / **Wipe** | "Initiates a wipe of the device. Also called a 'factory reset.'" |
| retire | Remote tasks / **Retire** | "Initiates a retire action for a device. Also called remove company data." |
| delete | Managed devices / **Delete** | "Delete Intune managed devices..." |
| (adjacent) | Remote tasks / **Clean PC** | "Initiate a Fresh start device action." |
| run_script (on demand) | Remote tasks / **Run Remediation** | "Initiate On Demand Proactive Remediation" |
| run_script (deploy) | Device configurations / **Create**, **Assign** (+ Update/Delete/Read) | Shell scripts: "Your assigned Intune role needs **Device configurations** permissions to delete, assign, create, update, or read shell scripts." (run-shell-scripts-macos). Remediations: "the user needs permissions appropriate to their role under the **Device configurations** category" (deploy-remediations). Windows PowerShell scripts page: **no permission statement found**. Inferred to be Device configurations: UNVERIFIED. |
| deploy_app | Mobile apps / **Create**, **Assign**, **Update** (+ Relate, Delete, Read) | "Assign mobile applications or eBooks to Microsoft Entra security groups." |
| change_rbac | Roles / **Assign**, **Create**, **Update**, **Delete**, Read | Update: "Update custom role permissions and role assignments for built-in or custom roles." |
| manage_maa | Multi Admin Approval / **Create access policy**, **Update access policy**, **Delete access policy**, Read access policy, **Approval for Multi Admin Approval** | Approval: "Approve or reject approval requests for Multi Admin Approval configuration." |
| (adjacent) | Security tasks / Read, Update | |
| (adjacent) | Managed apps / Wipe | App-protection selective wipe. **Not** a device wipe. |
| (adjacent) | Cloud attached devices / Run script | ConfigMgr tenant-attach run script. "Will hide or show the Run script action in the Scripts blade." Another run_script path, for co-managed devices only. |
| (scope-tag edits / Scoped permissions) | Organization / Update | "No built-in Intune role includes this permission." |

### 3b. `allowedResourceActions` strings (Graph wire format)

**No Microsoft-published list found.** The Graph `resourceAction` doc says only "Allowed Actions". Microsoft repo search for `Microsoft.Intune_` returned 0 hits in the microsoftgraph and MicrosoftDocs orgs. The strings below come from **COMMUNITY** sources:
- (A) `deploymenttheory/terraform-provider-microsoft365`, `.../role_definition/resource_docs/maximal_req.md`. A Graph-Explorer-style captured request with 242 actions.
- (B) `Zer0Cool-85/Intune_Scripts/IntuneRoles/LimitedAdmin.JSON`. A real `GET /beta/deviceManagement/roleDefinitions` export (has `@odata.context`).
- (C) `ennnbeee/CES2026-IntuneCD/Backup/Roles/*.json`. IntuneCD backup of a real tenant.

All are **UNVERIFIED by Microsoft**. Recommended: at runtime, read `GET /beta/deviceManagement/resourceOperations`, and read built-in `roleDefinitions` in fixtures recorded from a lab tenant, to confirm.

| Capability | String | Seen in |
|---|---|---|
| wipe | `Microsoft.Intune_RemoteTasks_Wipe` | A, B |
| retire | `Microsoft.Intune_RemoteTasks_Retire` | A, B |
| delete | `Microsoft.Intune_ManagedDevices_Delete` | A |
| clean PC | `Microsoft.Intune_RemoteTasks_CleanPC` | A |
| on-demand remediation | `Microsoft.Intune_RemoteTasks_OnDemandProactiveRemediation` | A, B |
| scripts/config deploy | `Microsoft.Intune_DeviceConfigurations_Create`, `..._Assign`, `..._Update`, `..._Delete`, `..._Read` | A, B |
| apps | `Microsoft.Intune_MobileApps_Create`, `..._Assign`, `..._Update`, `..._Relate`, `..._Delete`, `..._Read` | A |
| RBAC | `Microsoft.Intune_Roles_Assign`, `..._Create`, `..._Update`, `..._Delete`, `..._Read` | A, C (real Intune Role Admin copy) |
| MAA | `Microsoft.Intune_MultiAdminApproval_ApprovalForMultiAdminApproval`, `..._CreateAccessPolicy`, `..._UpdateAccessPolicy`, `..._DeleteAccessPolicy`, `..._ReadAccessPolicy` | A only |
| security tasks | `Microsoft.Intune_SecurityTasks_Read`, `..._Update` | A |
| policy sets | `Microsoft.Intune_PolicySets_Assign` etc. | A |
| compliance | `Microsoft.Intune_DeviceCompliancePolices_*`. **Note the real typo "Polices".** | A |
| CM run script | `Microsoft.Intune_CloudAttach_ScriptActions` | A |

The guessed string `Microsoft.Intune_ManagedDevices_Wipe` **does not appear** in any source. Do not use it.

### 3c. Intune built-in roles → our capabilities

Source: https://learn.microsoft.com/intune/fundamentals/role-based-access-control/ref-built-in-roles. Each device-action page also lists which built-in roles can run that action.

| Built-in role | wipe | retire | delete | run_script | deploy_app | change_rbac | manage_maa |
|---|---|---|---|---|---|---|---|
| Help Desk Operator | **Yes** (Remote tasks/Wipe) | **Yes** | No (no Managed devices/Delete) | on-demand only (Run Remediation); also Cloud attached devices/Run script | Assign only (Mobile apps/Assign, no Create) | No | No |
| School Administrator | Yes | Yes | **Yes** | Yes (Device configurations Create/Assign + Run Remediation + CM Run script) | Yes (Create/Assign) | No | No |
| Endpoint Security Manager | No | No | **Yes** (Managed devices/Delete) | No (Device configurations Read only) | No (Mobile apps Read) | No (Roles Read) | No |
| Policy and Profile Manager | No | No | No | **Yes** (Device configurations Create/Assign/Update/Delete) | No (Managed apps = app protection only; no Mobile apps) | No | No |
| Application Manager | No | No | No | No (Device configurations Read) | **Yes** (Mobile apps Create/Assign/Update/Relate) | No | No |
| Intune Role Administrator | No | No | No | No | No | **Yes** (Roles Assign/Create/Update/Delete) | No |
| Read Only Operator | No | No | No | No | No | No | No |
| Endpoint Privilege Manager / Reader | No | No | No | No | No | No | No |
| Cloud PC Administrator / Reader (W365 only) | **UNVERIFIED** (not on the Intune ref page) | | | | | | |

- Wipe page "Roles requirements": "Help Desk Operator, School Administrator, or Custom role that includes **Remote tasks/Wipe** + visibility permissions (for example, Organization/Read, Managed devices/Read)". Retire page: same, with Remote tasks/Retire. Delete page: "School Administrator, Endpoint Security Manager, or Custom role with **Managed devices/Delete**".
- **No built-in Intune role grants manage_maa.** MAA needs a custom role or Intune Administrator.
- **Indirect escalation via change_rbac:** Intune Role Administrator's own description says "It is the only Intune role that can assign permissions to Administrators". So it can give itself or others any Intune capability. Model Roles/Assign + Roles/Create|Update as grant_intune_role, which leads to every Intune capability.

---

## 4. Role assignment scope semantics

Sources:
- https://learn.microsoft.com/intune/fundamentals/role-based-access-control/scope-tags
- https://learn.microsoft.com/intune/fundamentals/role-based-access-control/overview
- https://learn.microsoft.com/intune/fundamentals/role-based-access-control/assign-role
- Graph beta `deviceAndAppManagementRoleAssignment` resource

What the docs say (verbatim):
- "Roles determine what access admins have to which objects. Scope tags determine which objects admins can see."
- Scope (Groups): "define the groups of users and devices that an admin with this role assignment can manage. Administrative users with this role assignment can use the permissions granted by the role to manage every user or device within the role assignments defined scope groups."
- Scope tags: "Admins in the Member (Groups) can see Intune objects that also have the Seattle scope tag." / "Add the Seattle scope tag to devices that you want visible to admins in the Members (Groups)."
- "**Add All devices**: Users in the Admin Groups can manage all devices." / "**Add All users**: Users in the Admin Groups can manage all users." These are "Intune virtual groups, not Microsoft Entra security groups... you can't use them as parents for Microsoft Entra security groups".
- "Nesting is supported for Microsoft Entra security groups" in Scope (Groups).
- Default tag: "The default scope tag is automatically added to all untagged objects that support scope tags."
- "If a role assignment has no scope tag, that IT admin can see all objects based on the IT admins permissions. Admins that have no scope tags essentially have all scope tags."
- "**Intune RBAC doesn't apply to Microsoft Entra roles.** So, the Intune Service Admins role has full admin access to Intune no matter what scope tags they have."
- "Auto scope tags assignments overwrite manually assigned scope tags. If a device is assigned multiple scope tags through group assignment, all scope tags apply."
- "Assign permissions and scope tags only apply to the objects (like policies or apps) in that role's assignment Scope (Groups)... Other permissions (such as Create, Read, Update, Delete) and scope tags apply to all objects of the same type... in any of the user's assignments."
- Default merge behaviour: when an admin has several assignments with different tags that share a permission category, "Intune merges the permissions across those assignments". The opt-in **Scoped permissions** preview (introduced March 2026, irreversible) contains each assignment's permissions to its own tag context.
- "Permissions from multiple groups are cumulative for a user and there are no options to deny specific permissions." (assign-role)
- Unlicensed admins: "Intune role assignments only apply to direct members of the assigned security group. Members of nested groups do not receive these assignments by default" (when the unlicensed-admins setting is on). The overview also says nested admin groups still require a license.

Graph fields (beta `deviceAndAppManagementRoleAssignment`; v1.0 lacks `scopeType` and `roleScopeTagIds`):
- `members`: admin group IDs.
- `resourceScopes`: scope group IDs.
- `scopeType`: `resourceScope` (default), `allDevices`, `allLicensedUsers`, `allDevicesAndLicensedUsers`, `unknownFutureValue`. Description: "Indicates the groups included as scope groups for the role assignment."
- `roleScopeTagIds`: "These scope tags will limit the visibility of any Intune resources to those that match any of the scope tags in this collection." Match is **any**, not all.

Interpretation for device counting:
- **Proposed model:** device ∈ (Scope(Groups) ∪ All devices) **AND** (device has ≥1 tag in `roleScopeTagIds`, OR the assignment has no tags).
- **UNVERIFIED:** Microsoft never states "intersection" for remote actions in those words. The docs describe groups as "can manage" and tags as "can see". Mark as `modelled` and lab-test in Session 2.
- **UNVERIFIED:** whether a device reached only through a *user* in Scope(Groups) (the device's primary user) is in scope.
- **UNVERIFIED:** the Default tag ID is `"0"`. Evidence is only Microsoft's MAA Graph sample (`"roleScopeTagIds": ["0"]`) and community exports. The Graph `roleScopeTag` doc has an `isBuiltIn` property but does not name the ID.
- **UNVERIFIED:** whether app-only Graph permissions are bound by Intune scope tags or scope groups. No doc found. App permissions are tenant-wide by description ("devices managed by Microsoft Intune"), so model app-only as all devices.

---

## 5. Multi Admin Approval

Sources:
- https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval (ms.date 2026-11-16)
- https://learn.microsoft.com/intune/fundamentals/role-based-access-control/multi-admin-approval-graph-api
- Graph beta `operationApprovalPolicy` / `operationApprovalPolicyType`
- https://learn.microsoft.com/intune/whats-new/

### Protected resource types (Learn, verbatim list)

| Learn name | Scope (verbatim) | Graph `policyType` enum (beta) |
|---|---|---|
| Apps | "Applies to app deployments, but doesn't apply to app protection policies." | `app` (16) |
| Compliance policies | "Applies to creating and managing compliance policies." | `compliancePolicy` (10), whose enum doc says "Not in use at this time" (**DOC-CONFLICT**) |
| Configuration policies | "Applies to creating and managing policies via the settings catalog." | `configurationPolicy` (11), "Not in use at this time" (**DOC-CONFLICT**) |
| Device actions | "Applies to wipe, retire, and delete device actions." | `deviceWipe` (2), `deviceRetire` (3), `deviceDelete` (5) are "in use". `deviceAction`, `deviceLock`, `deviceResetPasscode` and others are "Not in use at this time". |
| Role-based access control | "Applies to changes to roles, including modifications to role permissions, admin groups, or member group assignments." | `role` (18) |
| Scripts | "Applies to deploying scripts to devices that run Windows." | `script` (17): "such as PowerShell scripts or remediation scripts" |
| Tenant Configuration | "Applies to managing device categories..." | `tenantConfiguration` (28) |
| (Access policies themselves) | "Changes to access policies require a second administrator's approval. Because this resource type is automatically protected, it isn't available as a selectable profile type" | `operationApprovalPolicy` (22) |

Gaps to model as findings (from the doc wording):
- Scripts are Windows-only. macOS shell scripts are not in the list; "devices that run Windows" is verbatim.
  - **UNVERIFIED:** whether Remediations (`deviceHealthScripts`) are covered. The enum says "PowerShell scripts or remediation scripts". The Learn list links only the Windows PowerShell scripts page.
- Not listed, so not protected: Clean PC / Fresh Start, Run Remediation on demand, and CM-attached Run script. These are UNVERIFIED as gaps; inferred from absence.
- App protection policies are explicitly excluded.

### Approval rules (verbatim)

- **Approver group:** the account "must be a member of the approver group that's assigned to the access policy". The group "must be a **security group**. Distribution lists, Microsoft 365 groups, and mail-enabled security groups aren't supported". It "must be directly assigned to an RBAC role in Intune as a member group". "Users must be direct members of the assigned groups. Nested group memberships may result in unreliable behavior."
  - If the group is not in a role assignment, "approver group members are removed from the group periodically".
- **Approver Intune permission:** "must have the resource-specific *Read* permission for the policy type they're approving. For example, to approve a request for a device delete action, the approver must have *ManagedDevices/Read*."
  - The create-policy step also mentions "**Approval for Multi Admin Approval** permission" for approving access policies.
- **Role-assignable group: not required.** The doc requires only a security group. Whether a role-assignable group is *allowed* is not stated (**UNVERIFIED**).
  - Consequence: anyone who can manage membership of the approver security group (Groups Admin, User Admin, Intune Admin, Directory Writers, group owners, `GroupMember.ReadWrite.All` apps) can add an approver. This is a key "forge the second key" path.
- **Self-approval:** "An administrator can't approve their own requests, even if they're a member of the approver group." / "Changes submitted by a Global Administrator or Intune Administrator account must still be approved by a different administrator."
- **Apps cannot approve:** "Applications can't approve or reject MAA requests — only interactive admin accounts can approve requests."
- **One approver group per policy:** "select a group as the group of approvers for this policy. More complex configurations that exclude groups aren't supported." The Graph `approverGroupIds` is a collection.
- **Request lifecycle:** requester must click **Complete** after approval. "If a request isn't processed further within 3 days, it becomes **Expired**". "When an approval is already pending for an object, you can't submit a new request for it." Intune "doesn't send notifications".
- **Policy managers:** custom role with Multi Admin Approval Create/Read/Update/Delete access policy, or Intune Administrator.
- **Licensing:** participants need an Intune license unless "Allow access to unlicensed admins" is on. That setting is irreversible.
- **Role-policy deadlock:** Learn's recovery steps tell you to "Find and delete the access policy configured for the **Role** policy type", although deleting an access policy is itself approval-gated. Note only; no action needed.

### App-only (app-auth) coverage

- "MAA enforcement applies to both interactive (delegated) admin actions and application-authenticated (app-auth) API calls made through the Microsoft Graph API."
- **Since:** Intune What's New, section "Week of June 22, 2026": "Multi Admin Approval now enforces on API calls made by automation". Before that, "only interactive (delegated) admin actions were subject to MAA approval workflows".
- Only POST, PATCH, PUT and DELETE are intercepted; GET is not.
- **Exclusions:** per-policy list of enterprise applications, up to 50. "Exclusions apply only to app-auth... Calls made with delegated authentication are always subject to MAA enforcement, even if the application is excluded." "Adding, removing, or modifying exclusions requires approval by a second administrator." "Excluding an application bypasses MAA protection for the affected resource type."
  - **UNVERIFIED:** the Graph property that holds exclusions. It is not in the beta `operationApprovalPolicy` resource doc as of today.
- **Wire protocol:**
  - Header `x-msft-approval-justification` (Base64). Without it the request fails.
  - Pending approval returns HTTP 412 with `x-msft-approval-code`.
  - Resubmit with `x-msft-approval-code` after approval.
  - Status via `GET /beta/deviceManagement/operationApprovalRequests?$filter=requestId eq '...'`.
- **DOC-CONFLICT on error codes:** What's New says calls without headers "return an HTTP 403 error". The Graph article says "HTTP 400". Irrelevant for a read-only tool, but don't cite either as fact.

---

## 6. Credential reset: who can take over an approver (EXM-F-017)

Read 2026-12-01.

**Who can reset passwords.** Source: <https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions#who-can-reset-passwords>. The page is marked preview; ms.date 2026-06-05, updated 2026-09-03.

- Scope: "The following table is for roles assigned at the scope of a tenant. For roles assigned at the scope of an administrative unit, further restrictions apply."
- Rows are target users and columns are actors. "Yes" means the actor can reset that target's password.

| Target | Password Admin | Helpdesk Admin | Auth Admin | User Admin | Privileged Auth Admin | Global Admin |
|---|---|---|---|---|---|---|
| Auth Admin | | | Yes | | Yes | Yes |
| Directory Readers | Yes | Yes | Yes | Yes | Yes | Yes |
| Global Admin | | | | | Yes | Yes* |
| Groups Admin | | | | Yes | Yes | Yes |
| Guest Inviter | Yes | Yes | Yes | Yes | Yes | Yes |
| Helpdesk Admin | | Yes | | Yes | Yes | Yes |
| Message Center Reader | | Yes | Yes | Yes | Yes | Yes |
| Password Admin | Yes | Yes | Yes | Yes | Yes | Yes |
| Privileged Auth Admin | | | | | Yes | Yes |
| Privileged Role Admin | | | | | Yes | Yes |
| Reports Reader | | Yes | Yes | Yes | Yes | Yes |
| User (no admin role) | Yes | Yes | Yes | Yes | Yes | Yes |
| User (no admin role, but member or owner of a role-assignable group) | | | | | Yes | Yes |
| User with a role scoped to a restricted management administrative unit | | | | | Yes | Yes |
| User Admin | | | | Yes | Yes | Yes |
| User Experience Success Manager | | Yes | Yes | Yes | Yes | Yes |
| Usage Summary Reports Reader | | Yes | Yes | Yes | Yes | Yes |
| All other built-in and custom roles | | | | | Yes | Yes |

- The asterisk on Global Admin has no footnote on the page.
- "If a user is assigned any other role, the Password Administrator cannot reset their password."
- "The ability to reset a password includes the ability to update the following sensitive properties required for self-service password reset": businessPhones, mobilePhone, otherMails.
- "Compare authentication roles" table, for managing a user's authentication methods:
  - Authentication Administrator: "Yes for some users".
  - Privileged Authentication Administrator: "Yes for all users".
  - User Administrator: "No".

**Role descriptions and template IDs.** Source: the all-roles table in permissions-reference (ms.date 2026-11-03).

| Role | Template ID | Description |
|---|---|---|
| Authentication Administrator | `c4e39bd9-1100-46d3-8c65-fb160da0071f` | "Can access to view, set and reset authentication method information for any non-admin user." |
| Privileged Authentication Administrator | `7be44c8a-adaf-4e2a-84d6-ab2649e08a13` | "...for any user (admin or non-admin)." |
| Helpdesk Administrator | `729827e3-9c14-49f7-bb1b-9608f156bbb8` | "Can reset passwords for non-administrators and Helpdesk Administrators." |
| Password Administrator | `966707d0-3269-4727-9be2-8c3a10f19b9d` | "Can reset passwords for non-administrators and Password Administrators." |
| User Administrator | `fe930be7-5e62-47db-91af-98c3a49a38b1` | "...including resetting passwords for limited admins." |
| Global Administrator | `62e90394-69f5-4237-9190-012177145e10` | "Global Administrators can reset the password for any user and all other administrators." |

**Role-assignable groups.** Source: groups-concept (ms.date 2026-03-16). "You must be assigned at least the Privileged Authentication Administrator role to change the credentials of members and owners of a role-assignable group."

**Graph application permissions.** These descriptions come from a summary of permissions-reference (ms.date 2026-09-14), not verbatim text.

- `UserAuthenticationMethod.ReadWrite.All`: "read and write authentication methods of all users in your organization". No limit for admin users was found.
- `User-PasswordProfile.ReadWrite.All`: "reset passwords for all users".
- The `user-update` page conflicts with itself:
  - The `passwordProfile` row says: "In app-only scenarios, the calling app must be assigned a supported permission and at least the User Administrator Microsoft Entra role."
  - Example 3 names only the permission.
- The `authentication-resetpassword` page returned 404.

**UNVERIFIED** (V-024, V-025, V-026):

- Whether eligible (PIM) roles on the target protect it.
- Restricted management administrative units, which are not collected.
- Whether MFA or Conditional Access stops a password-only takeover.
- The app permissions' real limits.
- What administrative-unit-scoped actors can do.

## Verify-list candidates (for docs/verify-list.md)

1. `DeviceManagementConfiguration.ReadWrite.All` for app create/assign: v1.0 says yes, beta says no.
2. `DeviceManagementConfiguration.ReadWrite.All` for shell and health scripts: not listed. Only `DeviceManagementScripts.ReadWrite.All` is.
3. Intune RBAC permission for Windows PowerShell scripts (Device configurations inferred).
4. Every `Microsoft.Intune_*` `allowedResourceActions` string: community-only. Confirm via a lab `GET /beta/deviceManagement/resourceOperations` and built-in `roleDefinitions`.
5. Scope groups ∩ scope tags for remote device actions; primary-user path; Default tag ID `"0"`.
6. Whether app-only Graph permissions ignore Intune scope tags (assumed tenant-wide).
7. MAA: Remediations covered by "Scripts"? Exclusion property in Graph? Role-assignable approver group allowed?
8. Compliance and configuration policy MAA types are "Not in use" in the Graph enum but supported on Learn.
9. operationApprovalPolicy write pages list `DeviceManagementRBAC.Read.All`, which is probably a doc error.
10. Entra Helpdesk Administrator's Intune scope ("equivalent to Help Desk Operator" vs "Read Only").
11. Security Administrator's "full administrative permissions for Endpoint Security node": any device actions?
12. App-only `User-PasswordProfile.ReadWrite.All` against admin targets.
13. Whether an Application Administrator credential exception exists for privileged SPs (none found).
14. Meaning of `*` on GA→GA in the reset table.
