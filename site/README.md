# Ex Machina site

The project site: a home page with the CLI's own output on the BlueBook
"forged key" tenant, and the BlueBook explorer (`#/explorer`), a graph of who
can reach the devices and who can forge the MAA second key. The next pull
request in M10 adds the Four Eyes matrix, docs pages and the roadmap. It is built with Vite, React,
TypeScript and D3, and served from GitHub Pages at `/ex-machina/`.

## Data

The site has no hand-written data. `npm run data` runs, from the repository
root:

```bash
go run ./cmd/exmachina stryker-test --replay fixtures/bluebook-forged-key --format json
```

It writes the JSON report and the terminal output to `public/data/`. That
folder is not committed; CI makes it fresh on every build, so the site always
matches the code. Everything in it is synthetic.

## Commands

Run these from `site/`:

| Command | What it does |
|---|---|
| `npm ci` | install the pinned dependencies |
| `npm run data` | generate `public/data/` (needs Go) |
| `npm run dev` | dev server with hot reload |
| `npm test` | unit and component tests (Vitest, jsdom; no network) |
| `npm run build` | type-check, then build into `dist/` |
| `npm run a11y` | serve `dist/` and require a Lighthouse accessibility score of at least 0.90 on every page in `src/routes.json`, in light and dark mode |

## Rules

- **Self-contained.** No CDN, no web fonts, no trackers. Only system fonts.
- **Accessible.** Every page works with the keyboard. Colour never carries
  meaning alone: shapes, labels and dashes back it up. Light and dark colour
  schemes are both checked.
- **Hash routes** (`#/explorer`), so GitHub Pages needs no 404 fallback.
- **New pages** go in `src/routes.json`, so the accessibility check covers them.
