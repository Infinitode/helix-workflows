#!/usr/bin/env node
/**
 * Helix Secrets — full-model scanner for GitHub Actions + local use
 * - Real ONNX inference: model/model.onnx (50 features) via inference/preprocess.js + inference/scorer.js
 * - Falls back to a heuristic proxy when onnxruntime-node/model is unavailable (see scripts/scan-heuristics.mjs for the standalone heuristic scanner)
 * - Always masked output: SARIF + redacted JSON, never raw values
 * Layout (relative to this script): ../model/{model.onnx,config.json,rules.json}, ../inference/{preprocess,scorer}.js
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(scriptDir, "..");
const MODEL_ONNX = path.join(ROOT, "model/model.onnx");
const MODEL_CONFIG = path.join(ROOT, "model/config.json");
const MODEL_RULES = path.join(ROOT, "model/rules.json");
const PREPROCESS_JS = path.join(ROOT, "inference/preprocess.js");
const SCORER_JS = path.join(ROOT, "inference/scorer.js");

const args = process.argv.slice(2);
function flag(name, def = "") {
  const i = args.indexOf(`--${name}`);
  if (i === -1) return def;
  const v = args[i + 1];
  if (!v || v.startsWith("--")) return "true";
  return v;
}
function hasFlag(name) { return args.includes(`--${name}`); }

if (hasFlag("help") || args.includes("-h")) {
  console.log([
    "Helix Secrets scanner (full ONNX model) — usage:",
    `  node ${path.basename(process.argv[1] || "scan.mjs")} [--preset balanced|strict|sensitive] [--paths <dir|file|glob,...>]`,
    "                                 [--format sarif|both|summary] [--output <file>] [--redacted-json <file>] [--summary]",
    "Defaults: preset=balanced, paths=. (whole repo), format=both. Outputs are always masked.",
    "Heuristic-only fallback: scripts/scan-heuristics.mjs (zero dependencies).",
  ].join("\n"));
  process.exit(0);
}

const presetArg = (flag("preset", process.env.HELIX_PRESET || "balanced") || "balanced").toLowerCase();
const pathsArg = flag("paths", ".");
const outSarif = flag("output", flag("o", "helix.sarif"));
const outRedacted = flag("redacted-json", "helix.redacted.json");
const format = flag("format", "both");
// Explicit --summary is honoured even with --format sarif (the workflows rely on this).
const wantSummary = hasFlag("summary") || format === "summary" || format === "both" || format === "human";

// ── Model config (presets source of truth) + rules ──
function readJson(p) {
  try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return null; }
}
const modelConfig = readJson(MODEL_CONFIG) || {};
const PRESETS = {
  strict:    { review: modelConfig.presets?.strict?.review_threshold ?? 0.78,    high: modelConfig.presets?.strict?.high_threshold ?? 0.86 },
  balanced:  { review: modelConfig.presets?.balanced?.review_threshold ?? 0.32,  high: modelConfig.presets?.balanced?.high_threshold ?? 0.70 },
  sensitive: { review: modelConfig.presets?.sensitive?.review_threshold ?? 0.28, high: modelConfig.presets?.sensitive?.high_threshold ?? 0.70 },
};
if (!PRESETS[presetArg]) console.warn(`[helix] unknown preset '${presetArg}' — using balanced`);
const T = PRESETS[presetArg] || PRESETS.balanced;
const modelVersion = modelConfig.version || "1.0.0";

// ── Preprocessor + scorer (reference inference stack) ──
let SecretsPreprocessor, effectiveBand;
try {
  ({ SecretsPreprocessor } = await import(pathToFileURL(PREPROCESS_JS).href));
  ({ effectiveBand } = await import(pathToFileURL(SCORER_JS).href));
} catch (e) {
  console.error(`[helix] failed to load inference stack (${e.message}) — check inference/preprocess.js + inference/scorer.js next to model/`);
  process.exit(2);
}
if (typeof SecretsPreprocessor !== "function" || typeof effectiveBand !== "function") {
  console.error("[helix] inference stack must export SecretsPreprocessor + effectiveBand — check bundle");
  process.exit(2);
}
const prep = new SecretsPreprocessor(readJson(MODEL_RULES) || {}, "current");

// ── ONNX session — lazy, with graceful fallback ──
let ort = null;
let session = null;
let ortAvailable = false;
try {
  ort = await import("onnxruntime-node");
  if (!fs.existsSync(MODEL_ONNX)) throw new Error(`Model not found: ${MODEL_ONNX}`);
  const buf = fs.readFileSync(MODEL_ONNX);
  session = await ort.InferenceSession.create(buf, { executionProviders: ["cpu"] });
  ortAvailable = true;
  console.log(`[helix] ONNX loaded: model/model.onnx (${(buf.length / 1024).toFixed(0)} KB) opset=${modelConfig.opset ?? "?"}`);
} catch (e) {
  console.warn(`[helix] ONNX not available (${e.message}) — heuristic proxy mode (no ML scores). Install with: npm ci (onnxruntime-node)`);
}

// ── Config + excludes ──
// The workflows check the scanner out into `.helix-secrets/` inside the caller's
// workspace, so that directory must never be scanned as part of the caller repo.
// Config resolution: caller's ./config/helix.config.json (explicit override)
// → config next to this scanner → legacy layouts.
let excludeGlobs = ["node_modules/**", ".git/**", "dist/**", "build/**", ".next/**", ".nuxt/**", "vendor/**", "coverage/**", "*.min.js", "*.min.css", "**/*.map", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "helix.sarif", "helix.redacted.json", ".helix-secrets/**", "helix-secrets-workflow/**"];
for (const cfgPath of [
  path.resolve("config/helix.config.json"),
  path.join(ROOT, "config/helix.config.json"),
  path.resolve("helix-secrets-workflow/config/helix.config.json"),
]) {
  const cfg = readJson(cfgPath);
  if (cfg?.scan?.exclude_globs) { excludeGlobs = cfg.scan.exclude_globs; break; }
}
for (const p of [".helix-secrets/**", "helix-secrets-workflow/**"]) {
  if (!excludeGlobs.includes(p)) excludeGlobs.push(p);
}
function globMatch(file, pattern) {
  const esc = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "§§").replace(/\*/g, "[^/]*").replace(/§§/g, ".*");
  return new RegExp(`^${esc}$`).test(file) || new RegExp(`(^|/)${esc}($|/)`).test(file);
}
function isExcluded(rel) {
  return excludeGlobs.some(p => globMatch(rel, p) || globMatch(path.basename(rel), p));
}

// ── File enumeration ──
function walk(dir, base = ".") {
  let out = [];
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    const rel = path.relative(base, full).replace(/\\/g, "/");
    if (isExcluded(rel) || isExcluded(e.name)) continue;
    if (e.isDirectory()) out.push(...walk(full, base));
    else if (e.isFile()) {
      try {
        const st = fs.statSync(full);
        if (st.size > 1_048_576) continue;
        out.push({ full, rel, size: st.size });
      } catch {}
    }
  }
  return out;
}
function resolveRoots() {
  const raw = pathsArg && pathsArg !== "." ? pathsArg : ".";
  const parts = raw.split(",").map(s => s.trim()).filter(Boolean);
  let files = [];
  for (const p of parts) {
    const abs = path.resolve(p);
    try {
      const st = fs.statSync(abs);
      if (st.isDirectory()) files.push(...walk(abs, path.resolve(".")));
      else if (st.isFile()) files.push({ full: abs, rel: path.relative(path.resolve("."), abs).replace(/\\/g, "/"), size: st.size });
    } catch {
      const all = walk(path.resolve("."), path.resolve("."));
      const prefix = p.replace(/\*\*|\*.*$/, "").replace(/\/$/, "");
      files.push(...all.filter(f => !prefix || f.rel.startsWith(prefix)));
      break;
    }
  }
  const seen = new Set();
  return files.filter(f => (seen.has(f.rel) ? false : (seen.add(f.rel), true)));
}

// ── Helpers ──
function maskValue(v) {
  if (!v) return "(empty)";
  const s = String(v);
  if (s.length <= 8) return `${s[0] || ""}*** (len ${s.length})`;
  return `${s.slice(0, 4)}…${s.slice(-2)} (len ${s.length})`;
}
function isBinary(buf) {
  for (let i = 0; i < Math.min(buf.length, 1024); i++) if (buf[i] === 0) return true;
  return false;
}
function positionAt(text, start, fallbackLine) {
  if (typeof start !== "number" || start < 0 || start > text.length) {
    return { line: fallbackLine || 1, col: 1 };
  }
  const prefix = text.slice(0, start);
  const line = prefix.split("\n").length;
  const col = start - prefix.lastIndexOf("\n");
  return { line, col: Math.max(1, col) };
}
// Masked diff snippet: target line ±2 context lines, every candidate span on
// those lines replaced by its masked preview (never raw values). Lines are
// truncated so comments/artifacts stay small and quick to scan.
function buildSnippet(content, lineStarts, targetLineIdx, allCands) {
  const lines = content.split("\n");
  const from = Math.max(0, targetLineIdx - 2);
  const to = Math.min(lines.length - 1, targetLineIdx + 2);
  const out = [];
  for (let idx = from; idx <= to; idx++) {
    const ls = lineStarts[idx] ?? 0;
    const le = idx + 1 < lineStarts.length ? lineStarts[idx + 1] - 1 : content.length;
    let text = content.slice(ls, le).replace(/\r$/, "");
    const spans = (allCands || [])
      .filter(c => typeof c?.start === "number" && typeof c?.end === "number" && c.start < le && c.end > ls)
      .sort((a, b) => b.start - a.start);
    for (const c of spans) {
      const s = Math.max(c.start, ls) - ls;
      const e = Math.min(c.end, le) - ls;
      if (e > s) text = text.slice(0, s) + maskValue(c.value) + text.slice(e);
    }
    text = text.replace(/`/g, "'"); // keep markdown fences in summaries/comments intact
    if (text.length > 220) text = text.slice(0, 217) + "…";
    out.push({ n: idx + 1, text, target: idx === targetLineIdx });
  }
  return out;
}
function positiveProbabilities(out, count) {
  // Model outputs: label [1,*] + probabilities [n,2]; positive class is index 1.
  const probs = out.probabilities || out[Object.keys(out).find(k => k !== "label")];
  if (!probs?.data) throw new Error("model output missing probabilities");
  const stride = probs.dims?.length >= 2 ? probs.dims[probs.dims.length - 1] : 2;
  return Array.from({ length: count }, (_, i) => Number(probs.data[i * stride + 1]));
}

// ── Scan ──
const files = resolveRoots();
let filesScanned = 0;
let findings = [];

for (const f of files) {
  let content;
  try {
    const buf = fs.readFileSync(f.full);
    if (isBinary(buf)) continue;
    content = buf.toString("utf8");
  } catch { continue; }
  filesScanned++;

  const lineStarts = [0];
  for (let i = 0; i < content.length; i++) if (content[i] === "\n") lineStarts.push(i + 1);

  let candidates = [];
  try { candidates = prep.extractCandidates(content, f.rel) || []; } catch (e) { console.warn(`[helix] extractCandidates failed for ${f.rel}: ${e.message}`); continue; }
  if (!candidates.length) continue;

  const featsList = candidates.map(c => prep.featurizeCandidate(c));

  // One batched ONNX run per file; per-file failure falls back to the proxy.
  let probs = null;
  if (ortAvailable && session) {
    try {
      const flat = new Float32Array(featsList.length * 50);
      featsList.forEach((feats, i) => flat.set(feats, i * 50));
      const out = await session.run({ input: new ort.Tensor("float32", flat, [featsList.length, 50]) });
      probs = positiveProbabilities(out, candidates.length);
    } catch (e) {
      console.warn(`[helix] inference failed for ${f.rel}: ${e.message} — heuristic proxy for this file`);
      probs = null;
    }
  }

  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    const feats = featsList[i];
    // Without ONNX: entropy/prefix proxy via the same banding (never claimed as ML score).
    const prob = probs ? probs[i] : (feats[16] === 1 || feats[17] === 1 ? 0.45 : 0.18);
    const [band, score] = effectiveBand(prob, feats, T.review, T.high);
    if (band === "Low") continue;
    const reasons = prep.extractReasonCodes(feats) || [];
    const pos = positionAt(content, c.start, c.line);
    findings.push({
      file: f.rel,
      line: pos.line,
      col: pos.col,
      band,
      score: Number(score.toFixed(3)),
      prob: Number(prob.toFixed(4)),
      reason: reasons[0] || "SENSITIVE_ASSIGNMENT_CONTEXT",
      pattern: c.pattern || c.id || "candidate",
      previewMasked: maskValue(c.value),
      snippet: buildSnippet(content, lineStarts, pos.line - 1, candidates),
    });
  }
}

// Dedupe same file:line:preview:reason
{
  const seen = new Set();
  findings = findings.filter(f => {
    const k = `${f.file}:${f.line}:${f.previewMasked}:${f.reason}`;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  });
}

// ── SARIF ──
function toSarif(findings) {
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: {
        driver: {
          name: "Helix Secrets",
          version: modelVersion,
          informationUri: "https://infinitode.netlify.app/experiments/helix-secrets/",
          rules: [
            { id: "HS001", name: "AdvisorySecretTriage", shortDescription: { text: "Advisory secret-like pattern (masked, human review required)" }, fullDescription: { text: `Deterministic prefilter + ${ortAvailable ? "ONNX" : "heuristic proxy"} scoring (50 features). Advisory-only. No finding ≠ clean.` }, helpUri: "https://infinitode.netlify.app/experiments/helix-secrets/" }
          ]
        }
      },
      invocations: [{ executionSuccessful: true }],
      results: findings.map(f => ({
        ruleId: "HS001",
        level: f.band === "High" ? "error" : "warning",
        message: { text: `[${f.band}] ${f.file}:${f.line} — ${f.reason} score ${f.score.toFixed(3)} (p=${f.prob}) — ${f.previewMasked}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.col || 1, ...(f.snippet?.find(l => l.target)?.text ? { snippet: { text: f.snippet.find(l => l.target).text } } : {}) } } }],
        properties: { band: f.band, preset: presetArg, reason: f.reason, tags: ["security", "advisory"] }
      }))
    }]
  };
}

const head = process.env.GITHUB_SHA || "";
const sarif = toSarif(findings);
if (format === "sarif" || format === "both") {
  fs.mkdirSync(path.dirname(path.resolve(outSarif)) || ".", { recursive: true });
  fs.writeFileSync(outSarif, JSON.stringify(sarif, null, 2), "utf8");
  console.log(`[helix] SARIF → ${outSarif} (${findings.length} findings, preset=${presetArg}, onnx=${ortAvailable})`);
}
const redacted = {
  schema: "helix-secrets/1.0.0",
  preset: presetArg,
  thresholds: { review: T.review, high: T.high },
  scanned: { head, at: new Date().toISOString(), filesScanned, onnx: ortAvailable, model: "model/model.onnx" },
  filesScanned,
  findings,
  disclaimer: "Advisory-only. Masked by default. No findings ≠ clean. Human review required. Source never leaves runner.",
};
fs.mkdirSync(path.dirname(path.resolve(outRedacted)) || ".", { recursive: true });
fs.writeFileSync(outRedacted, JSON.stringify(redacted, null, 2), "utf8");
console.log(`[helix] redacted JSON → ${outRedacted}`);

if (wantSummary) {
  const high = findings.filter(f => f.band === "High").length;
  const review = findings.length - high;
  console.log(`\n## Helix Secrets — ${presetArg} — ${findings.length} findings (${high} High, ${review} Review)`);
  console.log(`Thresholds: Review ≥ ${T.review}, High ≥ ${T.high} · Files: ${filesScanned} · ONNX: ${ortAvailable ? "yes" : "no (heuristic proxy)"}`);
  if (findings.length) {
    for (const f of findings.slice(0, 80)) {
      console.log(`- [${f.band}] ${f.file}:${f.line} ${f.reason} ${f.previewMasked} score=${f.score} p=${f.prob}`);
    }
    if (findings.length > 80) console.log(`… and ${findings.length - 80} more (see SARIF artifact)`);
  } else {
    console.log("No findings in this preset — advisory only, does not imply clean.");
  }
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    try {
      const diffBlocks = findings.slice(0, 25).map(f => [
        `\n#### \`${f.file}:${f.line}\` — ${f.band} · ${f.reason} · score ${f.score}`,
        "",
        "```diff",
        ...(f.snippet?.length ? f.snippet : [{ n: f.line, text: f.previewMasked, target: true }]).map(l => `${l.target ? "-" : " "} ${l.n} ${l.text}`),
        "```",
      ].join("\n"));
      const md = [
        `### Helix Secrets — ${presetArg} — ${findings.length} findings (${high} High, ${review} Review)`,
        ``,
        `Advisory-only, masked, no findings ≠ clean. Scanned **${filesScanned}** files (Review ≥ ${T.review}, High ≥ ${T.high}; ONNX: ${ortAvailable ? "yes" : "heuristic proxy"}).`,
        findings.length ? `Secret values are masked in the snippets below — \`- \` marks the flagged line.` : ``,
        high > 0 ? `\n**${high} High — prioritize review before merge.**\n` : ``,
        ...diffBlocks,
        findings.length > 25 ? `\n… and ${findings.length - 25} more — see SARIF artifact for all findings.` : ``,
      ].filter(Boolean).join("\n");
      fs.appendFileSync(summaryPath, md + "\n");
    } catch {}
  }
}
