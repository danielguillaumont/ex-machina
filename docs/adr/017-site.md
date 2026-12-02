# ADR-017: Project site build, data and accessibility gate

- Status: accepted
- Date: 2026-12-01
- Milestone: M10

## Context

BUILD_PLAN §1.15 asks for a Vite, React, TypeScript and D3 site that reads
the JSON report produced by CI, so the demo always matches the code. On
2026-12-01 the repo owner set the M10 gate: the site builds in CI, a preview
is uploaded as an artifact, and the Lighthouse accessibility score is at
least 90. Deploying to Pages moved to the v1.0 checklist. The repository is
private until then, and Pages on a private repository needs a paid plan
(GitHub Docs, "About GitHub Pages", read 2026-12-01).

## Decision

1. **The data is generated, not committed.** `npm run data` runs
   `exmachina stryker-test --replay fixtures/bluebook-forged-key` and writes
   `report.json` and the terminal output to `site/public/data/`, which git
   ignores. CI generates it on every build. Nothing can go stale, and the
   site shows exactly what the CLI prints.
2. **Hash routing** (`#/explorer`). GitHub Pages serves static files only.
   Hash routes need no 404.html trick and no server rewrite. The cost is URLs
   with a `#`.
3. **The accessibility gate covers every page in both colour schemes.**
   `scripts/a11y.mjs` serves `dist/` with `vite preview` and runs the pinned
   Lighthouse CLI on each route in `src/routes.json`, in light and dark
   mode. It fails below 0.90 and lists the failing audits.
   - A mutation check proves the gate fails: an image without `alt`, an
     unnamed button and a page without `lang` score 0.64.
   - Routes live in JSON so that the app and the gate read the same list.
4. **Pinned toolchain.** Exact versions in `package.json` and the lockfile:
   Vite 8.4.1, React 19.3.1, D3 7.9.2, Lighthouse 13.6.0, and TypeScript
   7.0.2 (the native compiler). `npm ci` installs exactly those versions.
5. **No external requests.** System fonts only, no CDN and no analytics, the
   same rule as the HTML report.

## Consequences

- Building the site needs Go as well as Node, because the data comes from
  the CLI. CI sets up both.
- The accessibility check needs Chrome. GitHub's Ubuntu runners have it;
  locally, `CHROME_PATH` can point at it.
- A Lighthouse score is a floor, not proof of accessibility. The explorer
  also has component tests for keyboard use, and the text alternatives
  (identity list, path list) are part of the page, not hidden.
