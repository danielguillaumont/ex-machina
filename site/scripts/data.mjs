// Generates the site's data from the CLI itself, so the demo always matches
// the code (BUILD_PLAN §1.15). Run from site/: `npm run data`. Needs Go.
//
// It runs `exmachina stryker-test --replay fixtures/bluebook-forged-key` from
// the repository root and writes, under site/public/data/ (gitignored):
//   report.json        the JSON report (schemas/report.v1.json)
//   stryker-test.txt   the terminal output, without colour
//
// Everything is synthetic BlueBook data. No network, no tenant.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const site = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repo = resolve(site, "..");
const work = join(site, ".data");
const out = join(site, "public", "data");
const fixture = "fixtures/bluebook-forged-key";

rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });
mkdirSync(out, { recursive: true });

// Paths are relative to the repository root, so the report shows
// "replay:fixtures/bluebook-forged-key", not a path on this machine.
const snapshot = "site/.data/bluebook-forged-key.exm.db";
const terminal = execFileSync(
  "go",
  ["run", "./cmd/exmachina", "stryker-test", "--replay", fixture, "--out", snapshot,
    "--report-dir", "site/.data", "--format", "json", "--no-color"],
  { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
);

copyFileSync(join(work, "exmachina-report.json"), join(out, "report.json"));
writeFileSync(join(out, "stryker-test.txt"), terminal.replaceAll("\r\n", "\n"));
console.log(`wrote ${join("public", "data", "report.json")} and stryker-test.txt`);
