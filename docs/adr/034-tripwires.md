# ADR-034: Tripwires

Status: accepted, 2026-12-22

## Context

The detection rules (ADR-027) watch the last step: the wipe itself, or the
approver group. By then an attacker already holds the power. Every path to
wiping devices passes through a few objects first: a group someone joins,
a role someone is given, an app someone takes over. An alert there fires
earlier, and one alert can cover many identities.

BUILD_PLAN's Session 2 plans real canaries (Hedwig). Those write to a
tenant and need a lab. This is the read-only half: where to put them.

## Decisions

1. **Rank by identities caught, then devices.** For every principal and
   every path to wipe, retire or delete at least one device, each object a
   step lands on is counted once per principal, with that principal's best
   device count. Objects are ranked by principals, then by the largest
   device count. Script and app deployment paths are left out, like
   EXM-D-001, because they do not destroy a device by themselves.
2. **Only objects the logs can name.** Groups, users, apps (service
   principals) and Entra and Intune roles. The resource of an app
   permission (Microsoft Graph) is left out: watching it would alert on
   every consent.
3. **Two new rules, from verified activity names.** EXM-D-007 watches
   `Add member to group` on groups on a path. EXM-D-008 watches
   `Add member to role`, `Add eligible member to role` and
   `Add scoped member to role` on Entra roles on a path. The names are in
   Learn's audit activity reference. Which role ID the events carry is not
   (V-036), so EXM-D-008 lists both the definition and the template ID.
4. **Say when nothing watches.** A tripwire with no rule says "none yet"
   instead of inventing a log signal. Intune role assignments are the main
   gap until V-031 is checked in a lab.
5. **A plan, not an action.** `exmachina tripwires` writes text, Markdown
   or JSON and changes nothing.

## Consequences

- `exmachina detections` writes up to 8 rules instead of 6.
- Session 2 can place Hedwig canaries on the top rows and check that the
  rules fire.
