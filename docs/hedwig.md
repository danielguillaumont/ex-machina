# Hedwig: canary watcher (Session 2, read-only parts, proposed)

Hedwig watches canary devices. A canary is an enrolled device that nobody uses, so no one has a reason to send it a remote action. If someone wipes, retires or deletes devices in bulk, the canaries get hit too, and Hedwig raises the alarm (BUILD_PLAN.md §2.6).

This page covers only the read-only half: the cloud watcher logic and the agent's event-log parser. Creating canaries, enrolling devices and running the agent on a device wait for review under ADR-019 to ADR-021.

## Alerts

| ID | Raised when | Source of the signal |
|---|---|---|
| EXM-H-001 | A new remote action appears on a canary | `managedDevice.deviceActionResults` (Graph v1.0) |
| EXM-H-002 | A canary's device record is deleted | `GET` on the device answers 404 |
| EXM-H-003 | A canary has no successful read for one heartbeat | the watcher's own polls |
| EXM-H-004 | The canary's agent logs MDM wipe activity | Windows event export, `catalogs/hedwig/events.yaml` |

## How the cloud watcher decides

- It reads each canary with `GET /v1.0/deviceManagement/managedDevices/{id}`, through the read-only Graph client. The permission is `DeviceManagementManagedDevices.Read.All`.
- **Every remote action alerts, whatever its name.** Graph documents `actionName` as a free string and lists no values, so the watcher cannot tell a wipe from a sync. A canary has no legitimate actions, so this is the safe reading. The alert quotes the name.
- An action alerts once, on the first poll that shows it. Actions are keyed by device, name and start time. An action first seen as history alerts if it later shows up live again.
- A malformed action entry (no name, no start time, a time that does not parse) is kept and alerts. Refusing it would make the whole read an error and hide any real action next to it.
- Every canary needs a name of its own, because alerts name the canary. An empty canary list is refused.
- An action is history, and does not alert, only when all of these hold: its state is a documented finished one (`done`, `failed`, `canceled`, `notSupported` or `none`), and both its start and its last update are known and before watching began. Anything less certain alerts, including a state Graph adds later or a missing time.
- A canary that answers 404 alerts each time it disappears. If it comes back and disappears again, that is a second alert.
- Device IDs compare without regard to case. Polls dated before the watch began, or after "now", are refused.
- A failed read (throttling, network) is not a heartbeat. If a canary has no successful read for the full heartbeat, the watcher alerts once per silence. A read that lands exactly on the deadline is too late.
- Canary IDs must look like GUIDs before they go into a URL.

Microsoft notes that a wipe or retire can stay `Pending` and never update, because the device may reset before it reports back (Microsoft Learn, "Troubleshoot device actions in Intune", dated 2026-03-30). Hedwig alerts on `pending`, so this does not delay the alarm.

## How the agent parser decides

- It reads an XML export of Windows events (for example from `wevtutil qe <channel> /f:xml`). It accepts a stream of `<Event>` elements, optionally inside one `<Events>` element, in UTF-8. It refuses anything else at the top level, including a DTD there. (Go's XML decoder never expands custom entities anywhere.) Each event, and any other top-level item, is capped at 64 KiB while it is read, and an export at 100,000 events.
- A rule's `data_contains` searches named `<Data>`, unnamed `<Data>` and the raw text of `<UserData>`. A `<Data>` name used twice keeps both values. The same event in two overlapping exports alerts once. Events are keyed by computer, channel, event ID, record ID and time, because record IDs repeat across computers and after a log is cleared.
- `catalogs/hedwig/events.yaml` says which events matter. Each entry has a `source:` and a `verified:` date.
- **Microsoft documents no event for a wipe, reset or unenrollment that succeeds.** The only documented wipe event is a failure: event 400 in `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin` with the CSP URI `./Vendor/MSFT/RemoteWipe/doWipe` in its data (Microsoft Learn, "RemoteWipe fails when sending the doWipe command", dated 2026-03-30). That is the only rule today. A failed wipe still means someone sent one.
- Finding the success events needs one lab wipe on a canary (V2-003).

## Replay scenarios

`fixtures/hedwig/<name>/` holds `scenario.yaml`, `polls.jsonl` (each recorded read with its HTTP status and body), an optional `events.xml`, and `expected.yaml`. The recorded bodies go through the same parser as a live poll. Symlinked scenario files are refused. A test also pins the time of every alert.

| Scenario | What happens | Expected |
|---|---|---|
| `wipe-on-canary` | CANARY-01 gets a wipe, then its record goes; its agent logs the failed `doWipe` | H-001, H-002, H-004 on CANARY-01 |
| `quiet` | Two hours of quiet; an old finished retire; one throttled read, retried in time; unrelated MDM events | no alerts |
| `silent-watcher` | Reads of CANARY-02 fail, then stop | H-003 on CANARY-02, once |

The `actionName` values in the fixtures are synthetic, because Graph does not document them.

```bash
go run ./cmd/exmachina hedwig verify            # CI gate
go run ./cmd/exmachina hedwig run wipe-on-canary
```

## Open questions

- V2-002: the real `actionName` strings, whether `$select=deviceActionResults` works, and how soon an issued action shows up.
- V2-003: success events for a wipe, a reset and an unenrollment.
- The heartbeat length and the poll interval are not set yet. They trade alert speed against Graph throttling.

Sources and dates: `docs/research/hedwig-sources.md`.
