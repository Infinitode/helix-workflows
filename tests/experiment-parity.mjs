// The scanner must report exactly what the Helix Secrets experiment reports.
//
//   node tests/experiment-parity.mjs
//
// experiment-findings.json was recorded by running the experiment's own,
// unmodified worker.js (https://infinitode.netlify.app/experiments/helix-secrets/)
// in Chromium over the repository that fixture-repo.mjs writes. Each finding is
// [file, first line, last line, band, reasons, value length, lines shown], in order.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { writeFixtureRepo } from "./fixture-repo.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const recorded = JSON.parse(fs.readFileSync(path.join(here, "experiment-findings.json"), "utf8"));
const repo = fs.mkdtempSync(path.join(os.tmpdir(), "helix-parity-"));

try {
  writeFixtureRepo(repo);
  for (const [preset, expected] of Object.entries(recorded)) {
    const run = spawnSync(process.execPath, [path.join(here, "../scripts/scan.mjs"), "--preset", preset, "--format", "sarif"], { cwd: repo, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(fs.readFileSync(path.join(repo, "helix.redacted.json"), "utf8"));
    const findings = report.findings.map((f) => [
      f.file, f.line, f.lineEnd, f.band, f.reasons.join(" "), f.valueLength,
      f.snippet.map((l) => (l.target ? "*" : "") + (l.n ?? "…")).join(" "),
    ]);
    assert.deepEqual(findings, expected.findings, `${preset}: findings differ from the experiment`);
    assert.equal(report.filesScanned, expected.fileCount);
    assert.equal(report.stats.skippedLarge, expected.skippedLarge);
    assert.equal(report.stats.skippedBinary, expected.skippedBinary);
    console.log(`  ok   ${preset}: ${findings.length} findings in ${report.filesScanned} files, same as the experiment`);
  }
  console.log("\nexperiment parity passed");
} finally {
  fs.rmSync(repo, { recursive: true, force: true });
}
