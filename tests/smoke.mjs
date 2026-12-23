// Smoke test: full-model scanner + heuristic fallback on a temp fixture.
// Tokens are generated at runtime (deterministic PRNG) so this file contains
// no literal secret-shaped strings for the scanner to flag in self-scans.
//
//   npm ci && npm test
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const scanFull = path.join(root, "scripts/scan.mjs");
const scanHeuristics = path.join(root, "scripts/scan-heuristics.mjs");

// Deterministic pseudo-random token parts (seeded LCG).
function genToken(prefix, alphabet, len, seed) {
  let s = seed >>> 0;
  const next = () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return alphabet[s % alphabet.length];
  };
  return prefix + Array.from({ length: len }, next).join("");
}
const awsLike = genToken("AKIA", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16, 1234567);
const apiSecret = genToken("", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 32, 987654321);
const longSecret = genToken("", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 600, 555777);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "helix-smoke-"));
function readJson(p) { return JSON.parse(fs.readFileSync(p, "utf8")); }

try {
  fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
  fs.writeFileSync(path.join(tmp, "src/app.js"), [
    `const awsKey = "${awsLike}";`,
    `const api_key = "${apiSecret}";`,
    `const greeting = "hello world";`,
    "const md = '" + "`".repeat(3) + "js';",
    `const api_key = "${longSecret}";`,
    ``,
  ].join("\n"));
  fs.writeFileSync(path.join(tmp, "src/clean.js"), `export const answer = 42;\n`);

  const hasOrt = fs.existsSync(path.join(root, "node_modules/onnxruntime-node"));

  // ── Full-model scanner ──
  const runFull = spawnSync(process.execPath, [
    scanFull, "--preset", "balanced", "--paths", ".",
    "--format", "sarif", "--output", "helix.sarif",
    "--redacted-json", "helix.redacted.json", "--summary",
  ], { cwd: tmp, encoding: "utf8" });
  assert.equal(runFull.status, 0, `full scanner exit=${runFull.status}\n${runFull.stdout}\n${runFull.stderr}`);

  const redacted = readJson(path.join(tmp, "helix.redacted.json"));
  const sarif = readJson(path.join(tmp, "helix.sarif"));
  assert.equal(redacted.filesScanned, 2, `expected 2 files scanned, got ${redacted.filesScanned}`);
  assert.ok(redacted.findings.length >= 1, `expected >=1 finding, got ${redacted.findings.length}: ${JSON.stringify(redacted.findings)}`);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "Helix Secrets");
  assert.equal(sarif.runs[0].results.length, redacted.findings.length);
  const first = redacted.findings[0];
  assert.ok(Array.isArray(first.snippet) && first.snippet.length >= 1, "finding carries a diff snippet");
  const targetLine = first.snippet.find(l => l.target);
  assert.ok(targetLine && targetLine.n === first.line, "snippet target is the flagged line");
  assert.ok(targetLine.text.includes("…"), `snippet target line should contain the masked preview, got: ${targetLine.text}`);
  assert.ok(sarif.runs[0].results[0].locations[0].physicalLocation.region.snippet?.text?.includes("…"), "SARIF region carries masked snippet");
  for (const r of sarif.runs[0].results) {
    assert.ok(r.locations[0].physicalLocation.region.startLine >= 1, "SARIF startLine >= 1");
  }
  const rawOutputs = fs.readFileSync(path.join(tmp, "helix.sarif"), "utf8") + fs.readFileSync(path.join(tmp, "helix.redacted.json"), "utf8");
  assert.ok(!rawOutputs.includes(awsLike) && !rawOutputs.includes(apiSecret), "raw token leaked into outputs");
  assert.ok(!rawOutputs.includes(longSecret.slice(-80)), "long-token tail leaked into full-model outputs");
  assert.ok(!redacted.findings.flatMap(f => f.snippet || []).map(l => l.text).join("\n").includes("```"), "snippet backticks neutralized (full)");
  if (hasOrt) {
    assert.equal(redacted.scanned.onnx, true, "expected ONNX session loaded (onnxruntime-node installed)");
  } else {
    console.log("  skip onnx assertion (onnxruntime-node not installed; run npm ci)");
  }
  console.log(`  ok   full scanner: ${redacted.findings.length} finding(s), masked, SARIF valid, onnx=${redacted.scanned.onnx}`);

  // ── Heuristic fallback scanner ──
  const runHeur = spawnSync(process.execPath, [
    scanHeuristics, "--preset", "balanced", "--paths", ".",
    "--format", "sarif", "--output", "heur.sarif",
    "--redacted-json", "heur.redacted.json", "--summary",
  ], { cwd: tmp, encoding: "utf8" });
  assert.equal(runHeur.status, 0, `heuristic scanner exit=${runHeur.status}\n${runHeur.stdout}\n${runHeur.stderr}`);
  const heur = readJson(path.join(tmp, "heur.redacted.json"));
  assert.ok(heur.findings.length >= 1, `heuristics: expected >=1 finding, got ${heur.findings.length}`);
  assert.ok(Array.isArray(heur.findings[0].snippet) && heur.findings[0].snippet.length >= 1, "heuristics finding carries a diff snippet");
  const heurRaw = fs.readFileSync(path.join(tmp, "heur.sarif"), "utf8") + fs.readFileSync(path.join(tmp, "heur.redacted.json"), "utf8");
  assert.ok(!heurRaw.includes(awsLike) && !heurRaw.includes(apiSecret), "heuristics raw token leaked");
  assert.ok(!heurRaw.includes(longSecret.slice(-80)), "heuristics long-token tail leaked (snippet span regression)");
  assert.ok(!heur.findings.flatMap(f => f.snippet || []).map(l => l.text).join("\n").includes("```"), "snippet backticks neutralized (heuristics)");
  console.log(`  ok   heuristic fallback: ${heur.findings.length} finding(s), masked`);

  console.log("\nsmoke test passed");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
