# Who can wipe your fleet?

> **Draft, not published.** Written 2026-12-02 for review by the repo owner.
> Check every source again before publishing.

In March 2026, attackers reportedly erased tens of thousands of Stryker
devices without any malware. They used Microsoft Intune's own remote wipe,
the feature that exists to protect a lost laptop (as reported by
[BleepingComputer](https://www.bleepingcomputer.com/news/security/medtech-giant-stryker-offline-after-iran-linked-wiper-malware-attack/)
and
[Security Affairs](https://securityaffairs.com/189535/hacking/attack-on-stryker-s-microsoft-environment-wiped-employee-devices-without-malware.html),
March 2026).

The lesson is not about one company. Any tenant that manages devices with
Intune has the same button. The real question is: **who can press it, on how
many devices, and what stops them?**

This post shows how to answer that for your own tenant in a few minutes, with
a free, read-only tool. It also covers why the obvious control, Multi Admin
Approval, is weaker than it looks.

## The button has more owners than you think

Most teams can name their Global Administrators. Fewer can name everyone who
can wipe a device. The power to wipe, retire or delete devices comes from at
least three places:

1. **Entra roles.** Global Administrator and Intune Administrator can act on every managed device.
2. **Intune roles.** A custom Intune role with the remote wipe action, assigned to a group, reaches the devices in that assignment's scope groups and scope tags.
3. **App permissions.** An app registration granted the Microsoft Graph permission `DeviceManagementManagedDevices.PrivilegedOperations.All` can wipe devices with no human signing in at all.

Then come the indirect routes:
- someone who can add themselves to a group that holds an Intune role;
- someone who can add a secret to an app that holds the Graph permission;
- someone who is PIM-eligible for a role and can activate it.

Each one is a path to the same button.

Counting devices is harder than listing roles. An Intune role assignment
reaches only the devices in its scope groups (plus those whose primary user
is in them), and only those carrying one of its scope tags. Two helpdesk
teams with the same role can have very different blast radii.

## Multi Admin Approval: a second key

Intune's Multi Admin Approval (MAA) adds a second key. With an access policy
in place, a protected action such as a wipe waits until a second
administrator approves it. Microsoft's documentation is clear that "An
administrator can't approve their own requests, even if they're a member of
the approver group"
([Microsoft Learn](https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/multi-admin-approval),
updated 2026-11-16).

That is a strong control, and you should turn it on. It covers device
wipe, retire and delete, apps, Windows scripts, RBAC changes and more,
according to the same page.

But a second key is only as strong as the hands that hold it. Ask four
questions:

1. **Who can join the approver group?** A group owner, a Groups Administrator or a User Administrator may be able to add members. Can the would-be attacker add a second account of their own?
2. **Who can create a new account?** If you can create a user and add it to the approver group, you hold both keys.
3. **Who can take over an approver?** Anyone who can reset an approver's password or authentication methods can approve as them.
4. **Which apps are excluded?** Microsoft says it plainly: "Excluding an application bypasses MAA protection for the affected resource type" (same page). An excluded automation app with wipe permission has no second key at all.

None of these needs malware or an exploit. Each uses the directory exactly
as designed.

## Measuring it: Ex Machina

[Ex Machina](https://github.com/danielguillaumont/ex-machina) is an open
source, read-only command-line tool that answers these questions for one
tenant. It reads Entra ID and Intune through Microsoft Graph with read
permissions only. Its HTTP client refuses anything but `GET` requests, so it
cannot change your tenant even by mistake.

One command does the whole run:

```bash
exmachina stryker-test
```

It prints a "doomsday list": every identity that can destroy devices, how
many, by which path, and whether MAA would stop it. Here is the top of a run
on BlueBook, a synthetic test tenant of 100 devices that ships with the
tool:

```
DOOMSDAY LIST  top 3 of 3 principals, by score
    # SCORE  PRINCIPAL                          DEVICES PERSONAL  BRAKE     2ND KEY  CAN
    1 100.0  BlueBook Autopatch                     100       10  none      add      wipe, retire +6
    2  90.0  nathan@forged.bluebook.test            100       10  none      forge    wipe, retire +6
    3  63.7  hal@forged.bluebook.test                40        0  none      forge    wipe, retire
```

Three things stand out:

- **BlueBook Autopatch is an app.** It holds the privileged Graph permission and is excluded from the wipe approval policy. It can wipe all 100 devices with no human and no approver.
- **Nathan is a standing Global Administrator.** Retire and delete have no approval policy, so nothing stops him there (BRAKE: none). Wipe needs approval, but he can create an account and add it to the approver group, so he can forge that second key too.
- **Hal reaches only 40 devices,** through an Intune role held by his group, Ops-Wipe, and scoped to a 40-device group. Like Nathan, he can retire them unopposed and forge an approval for wipe.

Each line has a finding with a stable ID, such as `EXM-F-016` for "one
identity can both destroy devices and forge its own approval". Each ID has a
page explaining the risk and the fix. Reports come out as an offline HTML
page, JSON, Markdown and SARIF for GitHub code scanning. The graph can be
exported to BloodHound CE to sit next to your other Entra attack paths.

## What to fix first

In the order we suggest:

1. **Cover the destructive actions with MAA.** Wipe, retire and delete first, then scripts, apps and RBAC changes.
2. **Remove or shrink exclusions.** An excluded app with wipe permission is the shortest path to a wiped fleet. If an app must be excluded, take away its wipe permission.
3. **Make the approver group role-assignable.** Fewer roles can then change its membership; a Groups Administrator, for example, no longer can.
4. **Move standing admin roles to PIM.** An eligible role still counts as reach, but it has to be activated before anyone can use it.
5. **Require phishing-resistant MFA for approvers.** A second key held through a phished password is not a second key.
6. **Scope Intune roles.** A helpdesk role scoped to all devices is a fleet-wide wipe in one account.

Run it again after each change. `exmachina diff old.exm.db new.exm.db` shows
what moved.

## What it does not tell you

Ex Machina models Microsoft's documented behaviour. It does not test it. The
Four Eyes checks are marked "modelled", and undocumented assumptions are
listed publicly. One example: when two MAA policies cover the same action,
it assumes one approval from either policy's approver group is enough.
Microsoft does not document this, so the tool takes the weaker reading and
says so.

It also does not cover every console that can wipe a device, such as
Configuration Manager or a third-party MDM. Those are on its roadmap, not in
this release.

## Try it

You can try it without a tenant:

```bash
git clone https://github.com/danielguillaumont/ex-machina && cd ex-machina
go run ./cmd/exmachina stryker-test --replay fixtures/bluebook-forged-key
```

Then point it at a tenant you administer, with the read-only permissions
listed in `docs/permissions.md`. On one laptop, replaying a synthetic tenant
of 100,000 devices took about 17 seconds to collect and analyze. A live run
also waits on Graph.

The question to bring to your next security review is the same one the
Stryker incident raised: **who can wipe our fleet, and what actually stops
them?**

---

*Sources (read 2026-12-02):*
- *BleepingComputer and Security Affairs, March 2026, on the Stryker incident.*
- *Microsoft Learn, the Intune Multi Admin Approval page linked above, updated 2026-11-16.*
- *Ex Machina documentation: `docs/methodology.md` and `docs/verify-list.md`.*

*Notes for review before publishing:*
- *The performance figure comes from docs/performance.md (PR #65). Restate it only after that PR merges.*
- *The sample output is from the synthetic BlueBook fixture, not a real tenant.*
- *The role-assignable advice relies on Microsoft's documentation for role-assignable groups. Add a citation before publishing.*
