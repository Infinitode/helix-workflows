// Behaviour of both scanners from the command line: masking, options, file
// selection and failure. Run with `npm ci && npm test`.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { writeFixtureRepo } from "./fixture-repo.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "helix-smoke-"));
const folder = (name, files = {}) => {
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir, { recursive: true });
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), text);
  }
  return dir;
};
function run(cwd, script, ...args) {
  const summary = path.join(tmp, "summary.md");
  fs.rmSync(summary, { force: true });
  const r = spawnSync(process.execPath, [script, ...args], { cwd, encoding: "utf8", env: { ...process.env, GITHUB_ACTIONS: "true", GITHUB_STEP_SUMMARY: summary, HELIX_PRESET: "" } });
  const read = (f) => (fs.existsSync(path.join(cwd, f)) ? fs.readFileSync(path.join(cwd, f), "utf8") : "");
  const json = read("helix.redacted.json");
  return {
    status: r.status,
    log: r.stdout + r.stderr,
    report: json && JSON.parse(json),
    summary: fs.existsSync(summary) ? fs.readFileSync(summary, "utf8") : "",
    comment: read("helix.comment.md"),
    everything: () => [r.stdout, r.stderr, json, read("helix.sarif"), read("helix.comment.md"), fs.existsSync(summary) ? fs.readFileSync(summary, "utf8") : ""].join("\n"),
  };
}
const files = (r) => [...new Set(r.report.findings.map((f) => f.file))].sort();
const token = (n, seed = 7) => { let s = seed; return Array.from({ length: n }, () => "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"[(s = (s * 48271) % 2147483647) % 56]).join(""); };
const awsKey = (seed) => `AKIA${token(40, seed).toUpperCase().replace(/[^A-Z2-7]/g, "").slice(0, 16)}`;
const test = (name, body) => { body(); console.log(`  ok   ${name}`); };

try {
  for (const name of ["scan.mjs", "scan-heuristics.mjs"]) {
    const script = path.join(root, "scripts", name);
    console.log(name);

    test("no raw value reaches any output", () => {
      const repo = folder(`mask-${name}`);
      writeFixtureRepo(repo);
      const r = run(repo, script, "--preset", "sensitive", "--comment", "helix.comment.md");
      assert.equal(r.status, 0, r.log);
      assert.ok(r.report.findings.length > 20);
      const out = r.everything().replaceAll('\\"', '"');
      for (const file of fs.readdirSync(repo, { recursive: true }).map(String)) {
        if (file.startsWith("helix.") || !fs.statSync(path.join(repo, file)).isFile()) continue;
        for (const [run] of fs.readFileSync(path.join(repo, file), "utf8").matchAll(/[A-Za-z0-9+/]{16,}/g)) {
          if (/^(.)\1+$/.test(run)) continue;
          for (let i = 0; i + 12 <= run.length; i += 4) assert.ok(!out.includes(run.slice(i, i + 12)), `${file}: part of a ${run.length}-character value was printed`);
        }
      }
    });

    test("a long token and a password next to a finding are masked too", () => {
      const long = token(600, 99);
      const repo = folder(`near-${name}`, { "a.js": `const x = "${long}";\nconst k = "${awsKey(5)}";\nconst password = "Winter24!";\n` });
      const r = run(repo, script);
      assert.ok(r.report.findings.length >= 1);
      for (let i = 0; i < 600; i += 10) assert.ok(!r.everything().includes(long.slice(i, i + 10)));
      assert.ok(!r.everything().includes("Winter24"));
    });

    test("--help prints usage and writes nothing", () => {
      const dir = folder(`help-${name}`);
      const r = run(dir, script, "--help");
      assert.equal(r.status, 0);
      assert.match(r.log, /usage:/);
      assert.deepEqual(fs.readdirSync(dir), []);
    });

    test("backticks in source and file names cannot break the diff blocks", () => {
      const repo = folder(`ticks-${name}`, { "a`b.md": `\`\`\`js\nconst k = "${awsKey(11)}";\n\`\`\`\n` });
      const r = run(repo, script, "--comment", "helix.comment.md");
      for (const md of [r.summary, r.comment]) {
        assert.equal(md.match(/```/g).length, 2 * r.report.findings.length);
        assert.ok(md.includes("`a'b.md:2`"));
      }
    });

    test("an unknown preset warns and is reported as balanced", () => {
      const r = run(folder(`preset-${name}`, { "a.js": "x\n" }), script, "--preset", "nope");
      assert.equal(r.status, 0);
      assert.match(r.log, /::warning.*unknown preset 'nope'/);
      assert.equal(r.report.preset, "balanced");
      assert.equal(run(folder(`preset-${name}`), script, "--preset=strict").report.preset, "strict");
    });
  }

  const scan = path.join(root, "scripts/scan.mjs");
  const line = (seed) => `const k = "${awsKey(seed)}";\n`;
  console.log("file selection");

  test("--paths takes files, folders and globs", () => {
    const repo = folder("paths", { "src/a.js": line(21), "src/deep/b.js": line(22), "src/c.py": line(23), "lib/d.js": line(24), "e.env": line(25) });
    const pick = (paths) => files(run(repo, scan, "--paths", paths));
    assert.deepEqual(pick("src/**/*.js"), ["src/a.js", "src/deep/b.js"]);
    assert.deepEqual(pick("src/*.js"), ["src/a.js"]);
    assert.deepEqual(pick("*.py"), ["src/c.py"]);
    assert.deepEqual(pick("lib, e.env"), ["e.env", "lib/d.js"]);
    assert.deepEqual(pick("missing,lib"), ["lib/d.js"]);
    fs.rmSync(path.join(repo, "helix.redacted.json"));
    const none = run(repo, scan, "--paths", "missing/**");
    assert.equal(none.status, 2, "a path that matches nothing must not pass as clean");
    assert.equal(none.report, "");
  });

  test("a consumer repository: Git-ignored files, the scanner checkout and old reports are left out", () => {
    const repo = folder("consumer", {
      ".gitignore": "node_modules/\n", "src/a.js": line(31), "dist/b.js": line(32), "inference/c.js": line(33), "my dir/d é.js": line(34),
      "node_modules/x/index.js": line(35), "helix.sarif": line(36),
    });
    assert.equal(spawnSync("git", ["init", "-q"], { cwd: repo }).status, 0);
    fs.cpSync(root, path.join(repo, ".helix-secrets"), { recursive: true, filter: (f) => !/[\\/]\.git$/.test(f) && !f.includes("node_modules") });
    fs.symlinkSync(path.join(root, "node_modules"), path.join(repo, ".helix-secrets/node_modules"));
    const r = run(repo, path.join(repo, ".helix-secrets/scripts/scan.mjs"));
    assert.deepEqual(files(r), ["dist/b.js", "inference/c.js", "my dir/d é.js", "src/a.js"]);
    const uris = JSON.parse(fs.readFileSync(path.join(repo, "helix.sarif"), "utf8")).runs[0].results.map((x) => x.locations[0].physicalLocation.artifactLocation.uri);
    assert.ok(uris.includes("my%20dir/d%20%C3%A9.js"));
  });

  test("every example of calling the reusable workflow grants all the permissions it requests", () => {
    // GitHub does not start a called workflow that requests more than its caller allows.
    const read = (file) => fs.readFileSync(path.join(root, file), "utf8").replaceAll("\r", "");
    const reusable = ".github/workflows/helix-secrets-reusable.yml";
    const grants = (text) => [...text.matchAll(/^[ #]*([a-z-]+): (read|write)\b/gm)].map((m) => `${m[1]}: ${m[2]}`);
    const [header, body] = read(reusable).split("\non:\n");
    const requested = grants(body);
    assert.equal(requested.length, 4);
    const snippets = [[reusable, header]];
    for (const file of fs.readdirSync(path.join(root, "examples"))) snippets.push([file, read(`examples/${file}`)]);
    for (const file of ["README.md", "docs/workflow-guide.md"])
      for (const [, code] of read(file).matchAll(/```yaml\n(.*?)```/gs)) snippets.push([file, code]);
    const callers = snippets.filter(([, text]) => /jobs:/.test(text) && /uses: \S+helix-secrets-reusable\.yml@/.test(text));
    assert.equal(callers.length, 7);
    for (const [file, text] of callers) assert.deepEqual(requested.filter((p) => !grants(text).includes(p)), [], file);
  });

  test("large binary files do not use up the text limit", () => {
    const repo = folder("binaries", { "z.js": line(61) });
    for (let i = 0; i < 65; i++) { // 130 MiB, sorted before z.js; empty space takes no room on disk
      const file = path.join(repo, `image-${i}.bin`);
      fs.writeFileSync(file, "");
      fs.truncateSync(file, 2 * 1024 * 1024);
    }
    const r = run(repo, scan);
    assert.deepEqual(files(r), ["z.js"]);
    assert.equal(r.report.stats.skippedBinary, 65);
    assert.equal(r.report.stats.truncated, false);
  });

  test("the repository's own config can exclude files, and the report says so", () => {
    const repo = folder("config", { "a.js": line(41), "fixtures/b.js": line(42), "config/helix.config.json": '{"scan":{"exclude_globs":["fixtures/**"]}}' });
    const r = run(repo, scan);
    assert.deepEqual(files(r), ["a.js"]);
    assert.equal(r.report.stats.excludedByConfig, 1);
    assert.match(r.summary, /1 excluded by this repository's config/);
  });

  test("without the model the scan fails instead of guessing", () => {
    const copy = folder("no-model");
    for (const d of ["scripts", "inference", "model", "package.json"]) fs.cpSync(path.join(root, d), path.join(copy, d), { recursive: true });
    const r = run(folder("no-model-repo", { "a.js": line(51) }), path.join(copy, "scripts/scan.mjs"));
    assert.equal(r.status, 2);
    assert.match(r.log, /::error.*nothing was scanned/);
    assert.equal(r.report, "");
  });

  console.log("\nsmoke test passed");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
