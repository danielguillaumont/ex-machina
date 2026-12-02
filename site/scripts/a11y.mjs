// Accessibility gate (BUILD_PLAN M10): Lighthouse's accessibility score must
// be 100 (1.00) on every page, in light and dark colour schemes.
//
// Run from site/ after `npm run build`: `npm run a11y`. It serves dist/ with
// `vite preview` and runs the pinned Lighthouse CLI against each route in
// src/routes.json. Chrome comes from CHROME_PATH, or Lighthouse finds it.
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { preview } from "vite";

const MIN = 1; // 100: every page passed at 1.00 on 2026-12-02
const run = promisify(execFile);
const site = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const routes = JSON.parse(readFileSync(join(site, "src", "routes.json"), "utf8"));
const lighthouse = join(site, "node_modules", "lighthouse", "cli", "index.js");
const schemes = {
  light: "--headless=new",
  dark: "--headless=new --force-dark-mode --blink-settings=preferredColorScheme=0",
};

const server = await preview({ root: site, preview: { port: 4173, strictPort: true } });
const base = "http://localhost:4173/ex-machina/";
const work = mkdtempSync(join(tmpdir(), "exm-a11y-"));
let failed = false;
try {
  for (const r of routes) {
    for (const [scheme, flags] of Object.entries(schemes)) {
      const url = `${base}#/${r.path}`;
      const out = join(work, "lh.json");
      // Async, so that the preview server in this process keeps serving.
      await run(process.execPath, [lighthouse, url, "--only-categories=accessibility",
        `--chrome-flags=${flags}`, "--output=json", `--output-path=${out}`, "--quiet"]);
      const lh = JSON.parse(readFileSync(out, "utf8"));
      const score = lh.categories.accessibility.score;
      const fails = Object.entries(lh.audits)
        .filter(([, a]) => a.scoreDisplayMode === "binary" && a.score !== null && a.score < 1)
        .map(([id, a]) => `${id}: ${a.title}`);
      const ok = score >= MIN;
      failed ||= !ok;
      console.log(`${ok ? "PASS" : "FAIL"} ${score.toFixed(2)} ${scheme.padEnd(5)} #/${r.path}`);
      for (const f of fails) console.log(`       ${f}`);
    }
  }
} finally {
  rmSync(work, { recursive: true, force: true });
  await new Promise((done) => server.httpServer.close(done));
}
if (failed) {
  console.error(`accessibility score below ${MIN} on at least one page`);
  process.exit(1);
}
