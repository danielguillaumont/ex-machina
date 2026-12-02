# Performance

How long Ex Machina takes, and how much memory it uses, on a large synthetic
tenant. Measured 2026-12-02.

## The test tenant: bluebook-large

`exmachina fixtures large --out <dir>` writes a synthetic tenant in the
fixture format. It is generated on demand and never committed (109 MB of
Graph JSON). The default size:

| Object | Count |
|---|---:|
| Users | 20,248 (20,000 staff, 248 admins, helpdesk and approvers) |
| Managed devices | 100,000 (85% Windows, 10% macOS, 5% personal iOS) |
| Groups | 153 (per region: staff, device scope, helpdesk; plus All-Staff, Fleet-Ops, MAA-Approvers) |
| Regions | 50, each with its own scope tag and a helpdesk with an Intune wipe/retire role scoped to the region |
| Entra role assignments | 35 (20 Global Administrators, 10 Intune Administrators of which 5 PIM-eligible, 5 Groups Administrators) |
| App registrations | 301 (10 with `PrivilegedOperations.All`, one of them excluded from the wipe MAA policy) |
| MAA policies | 3 (wipe, scripts, apps) |

The generator is `bluebook.LargeSpec` (`internal/bluebook/large.go`).
`--users`, `--devices-per-user` and `--regions` change the size.

## Results

Windows 11, Intel Core i7-11370H (4 cores, 8 threads), NVMe SSD, Go 1.27.3.
Each figure is the median of 3 runs. Peak memory is the process's peak
working set.

| Stage | Before | After | Change |
|---|---:|---:|---|
| `collect --replay` | 21.2 s, 332 MB | 13.3 s, 340 MB | 37% faster |
| `analyze` | 4.5 s, 765 MB | 4.0 s, 292 MB | 62% less memory |
| `report --format html` | 0.4 s, 18 MB | 0.4 s, 18 MB | (unchanged) |
| `report --format json` | 0.2 s, 23 MB | 0.2 s, 22 MB | (unchanged) |

"Before" is `main` at commit 49a8926 and "After" is this change. Generating
the tenant took 19 s. Outputs:
- The snapshot is 66 MB.
- The HTML report is 508 KB.
- The JSON report is 966 KB, with 321 findings.

Both builds produce the same JSON report apart from timestamps and the
snapshot's file name.

The report stage reads the analysis stored by `analyze`. A build that
cannot reuse it (a development build, or a snapshot whose stored analysis
does not match) analyzes again, so `report` then costs about as much as
`analyze`.

Timings on one machine vary by about 30% from run to run (antivirus,
thermal limits). Compare runs on the same machine, as the CI job does.

## What was fixed

1. **`collect`: one fsync per transaction.**
   - What happened: the collectors write in transactions of 1,000 records, and SQLite synced the file after each one. Syncing took 70% of the collection's CPU profile.
   - Fix: a new snapshot is now written with `synchronous=OFF` and synced once, when it is closed (`internal/store/store.go`).
   - Why it is safe: a collection that stops part way leaves an incomplete snapshot whether or not its pages reached the disk. An existing snapshot opened later keeps SQLite's default. The trade-off is recorded in [ADR-018](adr/018-snapshot-sync.md).
2. **`analyze`: a fleet-sized bitset per user.**
   - What happened: the device index kept a bitset per primary user. Device indexes are spread across the fleet, so each set grew to about 12.5 KB, and 20,000 users needed about 250 MB. Scoping an Intune role assignment then built a new full-size set for every member user.
   - Fix: each user now has a short list of device indexes, and the scope is built in place (`internal/reach/fleet.go`, `Set.UnionWith`).

## Where the time goes now

- **`collect`:**
  - SQLite inserts: about 55%.
  - Hashing the finished snapshot, for its seal: about 25%.
  - Decoding JSON: about 20%.

  In replay mode the whole recording is also held in memory. A live collection reads from the network instead, so Graph's response times and throttling probably matter more than CPU. This is not measured yet.
- **`analyze`:**
  - Hashing the snapshot, to check it was not changed after collection: about 35%.
  - Loading it: about 20%.
  - Reach and Four Eyes: about 40%.

## Run it

```bash
go build -o exmachina ./cmd/exmachina
scripts/scale.sh ./exmachina                 # one binary
scripts/scale.sh ./exmachina ./exmachina-old # compare two builds
SCALE_USERS=2000 scripts/scale.sh ./exmachina  # 10,000 devices, a few seconds
```

`go test ./internal/collect -bench CollectLarge -benchtime 1x` measures the
collection in-process. `EXM_SCALE_USERS=20000` runs it at full size.

## In CI

The `scale test (100,000 devices)` job runs on every pull request:
- It builds the PR and its base branch.
- It runs `scripts/scale.sh` on both, on the same runner.
- It writes the comparison table to the job summary.

A stage more than 1.5 times slower, or using more than 1.3 times the memory, raises a warning annotation. It never fails the build, because shared runners are noisy and a person should judge. Stages under 1 second or 64 MB are not compared.
