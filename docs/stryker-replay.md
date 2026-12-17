# Replaying the Stryker wiper case

On 11 March 2026, attackers wiped about 80,000 Stryker devices through
Microsoft Intune between 05:00 and 08:00 UTC, as reported by
BleepingComputer and cited by glueckkanja (20 Mar 2026). The reporting says
a compromised administrator account with Intune access issued the wipes,
and no custom malware was used. Handala claimed more than 200,000 devices.

`fixtures/bluebook-stryker` rebuilds that tenant at 1:100 scale (800
devices) so every Ex Machina command can be run against it. This page walks
the attack step by step and shows what each command says.

## What is reported, and what is assumed

The public reporting does not name the account's role, or say whether MFA,
PIM or Multi Admin Approval (MAA) were in place. Where it is silent, the
fixture takes the worst case it allows, and labels it:

| | Assumption | Why |
|---|---|---|
| A1 | The account held Intune Administrator as a standing assignment | One account wiped the fleet, so it reached every device |
| A2 | No MAA policy covered wipe | A second approver would have had to be compromised too; CISA's advice afterwards was to require one |
| A3 | 15% of devices were personal | The glueckkanja post says personal devices were wiped but cites no source; the share is not reported |
| A4 | A scoped helpdesk role existed | A common pattern, and a decoy: it must not be read as reaching the fleet |

Conditional Access is not in the fixture, because nothing about MFA is
reported. With `Policy.Read.All`, Ex Machina would also report EXM-R-009 for
any admin whose MFA policy leaves a gap.

## Step by step

| Attacker step | What Ex Machina reports before the attack | Fix it proposes | Alert that would fire |
|---|---|---|---|
| 1. Take over an admin account (method not reported) | EXM-R-005: it-admin holds Intune Administrator permanently | Make the role PIM-eligible | (sign-in alerts are outside Ex Machina) |
| 2. Use Intune with that account | EXM-R-001: it-admin can wipe, retire and delete all 800 devices (120 personal) with no MAA. Doomsday list rank 1, score 90 | | |
| 3. Issue wipes to the whole fleet | EXM-F-001: no MAA policy covers wipe, retire or delete. EXM-R-004: 120 personal devices are in reach | `exmachina plan`: add MAA policies for wipe, delete and retire. After 3 changes, no identity can wipe, retire or delete without a second approver | EXM-D-001: 5 or more devices by one watched identity in 5 minutes |

The same snapshot also shows the next-worst routes: the PIM-eligible
Global Administrator (all 800 devices once activated) and each helpdesk
member (200 devices, 25% of the fleet).

The HTML report shows the same walk for any tenant's top identity, in its
**Kill chain** section: get in, reach the fleet, get past the second key,
and how to stop it, each step with the findings that show it.

## How fast the alert fires

`internal/detect/stryker_test.go` replays the reported tempo on the fixture:
it-admin wipes all 800 devices at an even pace from 05:00 to 08:00 UTC,
about 4.4 devices a minute.

- EXM-D-001 fires in the 05:00 to 05:05 bin. 23 of 800 devices (2.9%) are
  wiped by the end of that bin. At full scale that is about 2,300 of 80,000.
- It fires again in every 5-minute bin, 36 times in all, so one missed alert
  is not the end of it.
- A rule that counts wipes per hour cannot alert before 06:00, when about
  267 of 800 devices (a third of the fleet) are gone.

A detection only limits the damage. The fix that prevents it is MAA: with
the three policies the planner proposes, the wipe request waits for a second
admin.

## Run it yourself

```bash
exmachina stryker-test --replay fixtures/bluebook-stryker --out stryker.exm.db
exmachina plan stryker.exm.db
exmachina detections stryker.exm.db --out detections/
```

## Sources

Opened on 17 December 2026.

- glueckkanja, The Stryker Attack (20 Mar 2026), citing BleepingComputer, TechCrunch and CISA: <https://www.glueckkanja.com/en/posts/2026-03-20-stryker-attack-intune-privilege>
- Cloud Security Alliance research note on Handala and Stryker: <https://labs.cloudsecurityalliance.org/research/csa-research-note-handala-stryker-mois-wiper-healthcare-2026/>
- Splunk, Microsoft Intune Bulk Wipe (5 wipes per hour): <https://research.splunk.com/cloud/c3f48aa9-878e-443f-8889-e42a11a9bea9/>
