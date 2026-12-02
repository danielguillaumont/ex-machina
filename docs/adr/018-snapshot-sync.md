# ADR-018: A new snapshot is synced once, on close

- Status: accepted
- Date: 2026-12-02

## Context

`collect` writes a new snapshot in transactions of 1,000 records. SQLite's
default, `synchronous=FULL`, syncs the file to disk at every commit. On the
100,000-device scale tenant (docs/performance.md), the syncs took about 70%
of the collection's CPU profile. On Windows, the collection took 21.2 s.

The store already uses `journal_mode=MEMORY` (ADR-003). It keeps tenant data
out of side files whose permissions we do not control. It also means a crash
in the middle of a commit can leave the file inconsistent, whatever the
sync setting.

## Decision

- A snapshot made by `store.Create` is opened with `synchronous=OFF`. Commits hand pages to the operating system without waiting for the disk.
- `Store.Close` on such a snapshot syncs the file once (`fsync`) after closing the database. A failed sync is returned as an error. `collect` and `stryker-test` close the snapshot, and check that error, before they print any success, so a failed sync fails the command. A test forces the failure.
- A snapshot opened with `store.Open`, for analysis, reports or the analysis cache, keeps SQLite's default.

## Consequences

- `collect` is 37% faster at 100,000 devices: 13.3 s, from 21.2 s.
- If the operating system or the machine crashes during a collection, the new snapshot may be corrupt. With `synchronous=OFF`, writing the seal last does not mean it reaches the disk last: after a crash, a file can carry its seal while earlier pages are missing. The real protection is that every analysis recomputes the content hash and refuses a snapshot whose hash does not match its seal. Either way the fix is the same: collect again.
- Once `collect` returns, the snapshot is on disk, as before.
- Writes to an existing snapshot (the stored analysis, after `store.Open`) are unchanged. `stryker-test` writes its analysis into the store it just created, so those writes also skip the per-commit sync, and they are covered by the same final sync.

## Alternatives considered

- **Larger transactions** (one per collector). Fewer syncs, but a big collector, such as managed devices, would hold its whole result in memory before writing. Rejected for memory.
- **`journal_mode=WAL` with `synchronous=NORMAL`.** This is the usual recommendation. But it creates `-wal` and `-shm` side files next to the snapshot, which ADR-003 avoids, and they can be left behind after a crash.
