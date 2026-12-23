/**
 * Shared by scan.mjs (full model) and scan-heuristics.mjs (no model): options,
 * file selection, masking, snippets and every output format.
 *
 * File limits, text decoding, line numbers and snippet line selection mirror
 * the Helix Secrets experiment's worker.js, so both report the same findings.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));

// Same limits as the experiment when it loads a repository from GitHub.
const MAX_FILES = 12_000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TEXT_BYTES = 120 * 1024 * 1024; // images, models and other binaries do not count
const BINARY_PROBE_BYTES = 8192;

const WORKBENCH = "https://infinitode.netlify.app/experiments/helix-secrets/";
const inActions = process.env.GITHUB_ACTIONS === "true";
const posix = (p) => p.replaceAll("\\", "/");
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));

// Annotations must stay on one line, or the rest is lost.
const annotation = (level, message) => `::${level} title=Helix Secrets::${message.replace(/%/g, "%25").replace(/\r?\n/g, "%0A")}`;
export function warn(message) {
  console.warn(`[helix] ${message}`);
  if (inActions) console.log(annotation("warning", message));
}
/** Stop with an error. A scan that could not run must never look like a clean one. */
export function fail(message) {
  console.error(`[helix] ${message}`);
  if (inActions) console.log(annotation("error", message));
  process.exit(2);
}

// ── Options ──
export function readOptions(title, presets) {
  const args = process.argv.slice(2);
  const has = (name) => args.some((a) => a === `--${name}` || a.startsWith(`--${name}=`));
  const value = (name, fallback) => {
    const inline = args.find((a) => a.startsWith(`--${name}=`));
    if (inline) return inline.slice(name.length + 3) || fallback;
    const next = args[args.indexOf(`--${name}`) + 1];
    return has(name) && next && !next.startsWith("--") ? next : fallback;
  };
  if (has("help") || args.includes("-h")) {
    console.log([
      `${title} — usage:`,
      `  node ${path.basename(process.argv[1])} [--preset balanced|strict|sensitive] [--paths <dir|file|glob,...>]`,
      "       [--format sarif|both|summary] [--output <file>] [--redacted-json <file>] [--comment <file>] [--summary]",
      "Defaults: preset=balanced, paths=. (whole repo), format=both. Outputs are always masked.",
    ].join("\n"));
    process.exit(0);
  }
  const asked = value("preset", process.env.HELIX_PRESET || "balanced").toLowerCase();
  const preset = Object.hasOwn(presets, asked) ? asked : "balanced";
  if (preset !== asked) warn(`unknown preset '${asked}' — using balanced`);
  const format = value("format", "both");
  return {
    preset,
    review: Number(presets[preset].review_threshold),
    high: Number(presets[preset].high_threshold),
    paths: value("paths", "."),
    sarif: format === "sarif" || format === "both" ? value("output", "helix.sarif") : "",
    json: value("redacted-json", "helix.redacted.json"),
    comment: value("comment", ""),
    summary: has("summary") || format !== "sarif",
  };
}

// ── File selection ──
function globToRegex(glob) {
  const body = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\/|\*\*|\*|\?/g, (m) => ({ "**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]" })[m]);
  // Like .gitignore: without a slash the pattern applies at any depth.
  return new RegExp(`^${glob.includes("/") ? "" : "(?:.*/)?"}${body}$`);
}

function walk(dir, cwd) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (e.name === ".git") return [];
    const full = path.join(dir, e.name);
    return e.isDirectory() ? walk(full, cwd) : e.isFile() ? [posix(path.relative(cwd, full))] : [];
  });
}

// In a Git repository, take what Git knows about: that is what the experiment
// sees when it loads the repository, and it leaves out ignored folders such as
// node_modules. Anywhere else, take every file below the folder.
function repositoryFiles(cwd) {
  const git = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd, encoding: "utf8", maxBuffer: 1 << 28 });
  const files = git.status === 0 ? git.stdout.split("\0").filter(Boolean) : [];
  return files.length ? files : walk(cwd, cwd);
}

function selectFiles(cwd, options) {
  const all = repositoryFiles(cwd);
  const chosen = new Set();
  for (const part of options.paths.split(",").map((s) => s.trim()).filter(Boolean)) {
    const stat = fs.statSync(path.resolve(cwd, part), { throwIfNoEntry: false });
    const rel = posix(path.relative(cwd, path.resolve(cwd, part)));
    let found;
    if (stat?.isFile()) found = [rel];
    else if (stat?.isDirectory()) {
      found = rel ? all.filter((f) => f.startsWith(`${rel}/`)) : all;
      if (!found.length) found = walk(path.resolve(cwd, part), cwd);
    } else {
      const regex = globToRegex(posix(part).replace(/^\.\//, ""));
      found = all.filter((f) => regex.test(f));
    }
    if (!found.length) warn(`--paths '${part}' matches no files`);
    for (const f of found) chosen.add(f);
  }
  if (!chosen.size && options.paths !== ".") fail(`nothing to scan: --paths '${options.paths}' matches no files`);

  // Leave out the scanner's own checkout and its reports, then whatever the
  // scanned repository lists in its own config/helix.config.json.
  const scanner = posix(path.relative(cwd, ROOT));
  const reports = new Set(["helix.sarif", "helix.redacted.json", "helix.comment.md", options.sarif, options.json, options.comment]
    .filter(Boolean).map((f) => posix(path.relative(cwd, path.resolve(cwd, f)))));
  const configFile = path.join(cwd, "config/helix.config.json");
  let excludes = [];
  if (fs.existsSync(configFile)) {
    try { excludes = (readJson(configFile).scan?.exclude_globs || []).map((g) => globToRegex(g)); }
    catch (e) { fail(`config/helix.config.json could not be read: ${e.message}`); }
  }
  const scanned = [...chosen].filter((f) => !reports.has(f) && !(scanner && !scanner.startsWith("..") && (f === `${scanner}/` || f.startsWith(`${scanner}/`))));
  const kept = scanned.filter((f) => !excludes.some((regex) => regex.test(f)));
  return { files: kept.sort(byBytes), excluded: scanned.length - kept.length };
}

/** Calls scan(path, text) for every text file, and returns what was read and skipped. */
export async function eachTextFile(options, scan) {
  const cwd = process.cwd();
  const { files, excluded } = selectFiles(cwd, options);
  const stats = { filesScanned: 0, skippedLarge: 0, skippedBinary: 0, excludedByConfig: excluded, truncated: false };
  let read = 0, textBytes = 0;
  for (const rel of files) {
    const full = path.resolve(cwd, rel);
    const stat = fs.lstatSync(full, { throwIfNoEntry: false });
    if (!stat?.isFile()) continue; // deleted, symlink or submodule
    if (stat.size > MAX_FILE_BYTES) { stats.skippedLarge++; continue; }
    if (read >= MAX_FILES) { stats.truncated = true; break; }
    read++;
    const bytes = fs.readFileSync(full);
    if (bytes.subarray(0, BINARY_PROBE_BYTES).includes(0)) { stats.skippedBinary++; continue; }
    if (textBytes + bytes.length > MAX_TEXT_BYTES) { stats.truncated = true; continue; }
    textBytes += bytes.length;
    stats.filesScanned++;
    await scan(rel, new TextDecoder("utf-8").decode(bytes));
  }
  if (excluded) warn(`${excluded} file(s) left out by this repository's config/helix.config.json`);
  if (stats.truncated) warn("safety limit reached (12,000 files or 120 MiB of text) — results may be incomplete");
  return stats;
}

// ── Masking ──
/** First 4 and last 2 characters of long values; short ones show only their length. */
export function maskValue(value) {
  const s = String(value ?? "");
  return s.length < 16 ? `*** (len ${s.length})` : `${s.slice(0, 4)}…${s.slice(-2)} (len ${s.length})`;
}

function entropy(s) {
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) || 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / s.length) * Math.log2(n / s.length);
  return bits;
}

const SECRET_ASSIGNMENT = /((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|credential)[\w-]*["']?\s*(?:=>|[:=])\s*)(["'])((?:(?!\2).){4,})\2/gi;
const looksRandom = (s) => /\d/.test(s) && /[a-z]/i.test(s) && entropy(s) >= (s.includes("/") ? 4.1 : 3.3);

// Context lines can hold secrets the scanner did not extract: a second copy of
// a value, a token beyond the supported length, a password it did not flag.
function scrub(text, values) {
  for (const v of values) if (text.includes(v)) text = text.split(v).join(maskValue(v));
  return text
    .replace(SECRET_ASSIGNMENT, (whole, key, quote, value) => (/…|\*\*\*/.test(value) ? whole : key + quote + maskValue(value) + quote))
    .replace(/[A-Za-z0-9+/_=-]{20,}/g, (run) => (looksRandom(run) ? maskValue(run) : run));
}

/** Turns character spans in one file into line numbers and masked snippets. */
export function describeFile(text, candidates) {
  const starts = [0];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  const lineAt = (offset) => {
    let lo = 0, hi = starts.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (starts[mid] <= offset) lo = mid + 1; else hi = mid; }
    return Math.max(0, lo - 1);
  };
  const spans = candidates.map((c) => ({ start: Number(c.start), end: Number(c.end), value: String(c.value || "") })).sort((a, b) => a.start - b.start);
  const values = [...new Set(spans.map((s) => s.value).filter((v) => v.length >= 6))].sort((a, b) => b.length - a.length);

  const masked = new Map();
  function maskLine(index) {
    if (masked.has(index)) return masked.get(index);
    const from = starts[index];
    const to = index + 1 < starts.length ? starts[index + 1] - 1 : text.length;
    const merged = [];
    for (const s of spans) {
      if (s.start >= to || s.end <= from) continue;
      const a = Math.max(from, s.start), b = Math.min(to, s.end), last = merged.at(-1);
      if (last && a < last.b) { last.b = Math.max(last.b, b); last.value = null; }
      else merged.push({ a, b, value: s.start >= from && s.end <= to ? s.value : null });
    }
    let out = "", at = from;
    const marks = [];
    for (const m of merged) {
      out += scrub(text.slice(at, m.a), values);
      marks.push({ offset: m.a, column: out.length });
      out += m.value ? maskValue(m.value) : `*** (len ${m.b - m.a})`;
      at = m.b;
    }
    out += scrub(text.slice(at, to), values);
    const line = { text: out.replace(/\r$/, "").replaceAll("`", "'"), marks }; // backticks would end the ```diff block
    masked.set(index, line);
    return line;
  }
  function clip({ text: line, marks }, focusOffset) {
    if (line.length <= 220) return line;
    const mark = marks.findLast((m) => m.offset <= focusOffset) || marks[0];
    const from = Math.max(0, Math.min((mark?.column ?? 0) - 80, line.length - 216));
    return `${from ? "…" : ""}${line.slice(from, from + 216)}${from + 216 < line.length ? "…" : ""}`;
  }

  /** Location, masked preview and snippet of one span (offsets as in the experiment). */
  return function describe({ start, end, value }) {
    const first = lineAt(start), last = lineAt(Math.max(start, end - 1));
    const show = [];
    const push = (a, b) => { for (let i = a; i <= b; i++) show.push({ n: i + 1, text: clip(maskLine(i), start), target: i >= first && i <= last }); };
    const top = Math.max(0, first - 2), bottom = Math.min(starts.length - 1, last + 2);
    if (last - first <= 7) push(top, bottom);
    else {
      push(top, first + 2);
      show.push({ n: null, text: `… ${last - first - 5} lines not shown`, target: false });
      push(last - 2, bottom);
    }
    return {
      line: first + 1, lineEnd: last + 1,
      col: start - starts[first] + 1, colEnd: end - starts[last] + 1,
      valueLength: String(value || "").length,
      previewMasked: maskValue(value),
      snippet: show,
    };
  };
}

// ── Outputs ──
function toSarif(report, version) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "Helix Secrets",
          version,
          informationUri: WORKBENCH,
          rules: [{
            id: "HS001",
            name: "AdvisorySecretTriage",
            shortDescription: { text: "Advisory secret-like pattern (masked, human review required)" },
            fullDescription: { text: `Deterministic prefilter + ${report.scanned.onnx ? "ONNX" : "heuristic"} scoring. Advisory-only. No finding ≠ clean.` },
            helpUri: WORKBENCH,
          }],
        },
      },
      columnKind: "utf16CodeUnits",
      invocations: [{ executionSuccessful: true }],
      results: report.findings.map((f) => ({
        ruleId: "HS001",
        level: f.band === "High" ? "error" : "warning",
        message: { text: `[${f.band}] ${f.file}:${f.line} — ${reasonText(f)} score ${f.score.toFixed(3)} — ${f.previewMasked}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.file.split("/").map(encodeURIComponent).join("/") },
            region: {
              startLine: f.line, startColumn: f.col, endLine: f.lineEnd, endColumn: f.colEnd,
              snippet: { text: f.snippet.filter((l) => l.target).map((l) => l.text).join("\n") },
            },
          },
        }],
        properties: { band: f.band, preset: report.preset, reasons: f.reasons, tags: ["security", "advisory"] },
      })),
    }],
  };
}

const reasonText = (f) => f.reasons.join(", ") || "MODEL_SCORE";
const count = (n, one) => `${n} ${one}${n === 1 ? "" : "s"}`;
const skippedText = (s) => [
  s.skippedLarge && `${s.skippedLarge} over 2 MiB`,
  s.skippedBinary && `${s.skippedBinary} binary`,
  s.excludedByConfig && `${s.excludedByConfig} excluded by this repository's config`,
].filter(Boolean).join(", ");

function toMarkdown(report, limit) {
  const { findings, stats } = report;
  const high = findings.filter((f) => f.band === "High").length;
  const skipped = skippedText(stats);
  const code = (s) => `\`${s.replace(/[`\r\n]/g, "'")}\``;
  return [
    `### Helix Secrets — ${count(findings.length, "finding")} (${high} High, ${findings.length - high} Review)`,
    `Preset **${report.preset}** (Review ≥ ${report.thresholds.review}, High ≥ ${report.thresholds.high}) · **${stats.filesScanned}** files scanned${skipped ? ` · skipped: ${skipped}` : ""}${report.scanned.onnx ? "" : " · heuristic scan, no model scores"}`,
    stats.truncated && "**Safety limit reached — results may be incomplete.**",
    high > 0 && `**${high} High — prioritize review before merge.**`,
    ...findings.slice(0, limit).map((f) => [
      `#### ${code(`${f.file}:${f.line}${f.lineEnd > f.line ? `-${f.lineEnd}` : ""}`)} — ${f.band} · ${reasonText(f)} · score ${f.score}`,
      "",
      "```diff",
      ...f.snippet.map((l) => `${l.target ? "-" : " "} ${l.n ?? ""} ${l.text}`),
      "```",
    ].join("\n")),
    findings.length > limit && `… and ${findings.length - limit} more — see the \`helix-secrets-redacted\` artifact for all findings.`,
    `Advisory only: no findings does not mean clean.${findings.length ? " Values are masked; `-` marks the flagged line." : ""} Same model and rules as the [workbench](${WORKBENCH}).`,
  ].filter(Boolean).join("\n\n");
}

export function writeReport(options, stats, findings, { version, onnx }) {
  const report = {
    schema: "helix-secrets/1.0.0",
    preset: options.preset,
    thresholds: { review: options.review, high: options.high },
    scanned: { head: process.env.GITHUB_SHA || "", at: new Date().toISOString(), onnx, model: onnx ? "model/model.onnx" : null },
    filesScanned: stats.filesScanned,
    stats,
    findings,
    disclaimer: "Advisory-only. Masked by default. No findings ≠ clean. Human review required. Source never leaves runner.",
  };
  const write = (file, body, label) => {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    fs.writeFileSync(file, body);
    console.log(`[helix] ${label} → ${file}`);
  };
  if (options.sarif) write(options.sarif, JSON.stringify(toSarif(report, version), null, 2), "SARIF");
  write(options.json, JSON.stringify(report, null, 2), "redacted JSON");
  if (options.comment) write(options.comment, `${toMarkdown(report, 10)}\n`, "PR comment");
  if (!options.summary) return;

  const high = findings.filter((f) => f.band === "High").length;
  const skipped = skippedText(stats);
  console.log(`\n## Helix Secrets — ${options.preset} — ${count(findings.length, "finding")} (${high} High, ${findings.length - high} Review)`);
  console.log(`Thresholds: Review ≥ ${options.review}, High ≥ ${options.high} · Files: ${stats.filesScanned}${skipped ? ` · Skipped: ${skipped}` : ""} · ONNX: ${onnx ? "yes" : "no (heuristic)"}`);
  for (const f of findings.slice(0, 80)) console.log(`- [${f.band}] ${f.file}:${f.line} ${reasonText(f)} ${f.previewMasked} score=${f.score}`);
  if (findings.length > 80) console.log(`… and ${findings.length - 80} more (see ${options.json})`);
  if (!findings.length) console.log("No findings in this preset — advisory only, does not imply clean.");
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${toMarkdown(report, 25)}\n`);
}
