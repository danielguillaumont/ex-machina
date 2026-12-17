# ADR-025: The fix planner is greedy and proves every step

- Status: accepted
- Date: 2026-12-17

## Context

A report that lists 40 findings does not say which three changes to make
first. Defenders asked the same question after the Stryker wipe of March 2026,
in which one compromised admin account wiped about 80,000 devices, as reported
by BleepingComputer and cited by glueckkanja (20 March 2026). Ex Machina already
builds the model needed to answer it: it can analyze any snapshot, so it can
analyze a changed copy.

Choosing the fewest changes that remove all unprotected reach is a set-cover
problem, which is NP-hard in general. Changes also interact. Adding an MAA
policy for wipe makes removing a wipe role assignment worth less.

## Decision

- `exmachina plan` proposes changes of five kinds:
  - remove an Intune role assignment;
  - make a standing Entra role assignment PIM-eligible;
  - remove an app permission;
  - remove an MAA exclusion;
  - add an MAA access policy of a type the tenant lacks.
- The new MAA policy uses the existing approver group with the most enabled
  members. If there is none, it uses a planned new group: role-assignable,
  with two enabled human members. That way the plan does not swap
  unprotected reach for a weak approver group.
- **Greedy selection.** Each round tries every remaining candidate with the
  steps already chosen, and keeps the one whose state is best.
- **The state score** compares, in order:
  1. the devices summed over EXM-R-001;
  2. the worst single EXM-R-001 reach;
  3. the critical findings;
  4. the high findings;
  5. all findings.
- Once no EXM-R-001 is left, a step must remove a critical finding to be
  proposed. The plan stops after 10 steps by default.
- **Every step is proved.** A step's numbers come from the full analysis,
  Reach and Four Eyes, on a copy of the snapshot with that step and every
  earlier one applied. `plan --changes` runs the same proof on a list written
  by hand, and a test checks that replaying a plan this way gives the same
  numbers.
- A candidate that helps nothing in a round is dropped from later rounds.
  Reach only shrinks as changes accumulate (the metamorphic tests), so such
  a candidate rarely helps later.
- Candidates run in parallel, one worker per CPU. Only the metrics of each
  candidate are kept.
- The planner never touches a tenant or the snapshot file.
  `TestNoTenantAccess` fails if `internal/plan` depends on the Graph client
  or credential code.

## Consequences

- Plans are short and explainable: each step says what it fixes and what it
  adds. For example, making a Global Administrator eligible can add an
  EXM-F-013 finding, and the plan shows that.
- **The plan is not guaranteed minimal.** Two changes that each do nothing
  alone but together remove a path are missed. The verdict line says so
  when unprotected reach is left.
- **Cost:** about one analysis per candidate per step.
  - A BlueBook fixture plans in well under a second.
  - The 100,000-device scale tenant took 80 s with 107 candidates and 10 steps
    on 4 CPUs. It took 3 min 50 s on one CPU (measured 2026-12-17).
- Narrowing an Intune assignment's scope is proposed as "remove, or narrow
  its scope". Searching over scope groups is future work.
- **Not proposed:** replacing a non-role-assignable approver group, because a
  group cannot be made role-assignable after it is created.
