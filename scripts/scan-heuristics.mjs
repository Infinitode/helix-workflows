#!/usr/bin/env node
/**
 * Helix Secrets — heuristic fallback scanner (no ONNX, zero dependencies)
 * Use when onnxruntime-node/model is unavailable, or for a fast local pass.
 * The primary scanner is scripts/scan.mjs (full ONNX model).
 * - Zero dependencies, Node 18+
 * - Enumerates workspace files (respects exclude globs + binary skip)
 * - Regex prefilter for ~25 provider/sensitive patterns + entropy heuristic
 * - Bands via presets (strict/balanced/sensitive) matching Helix 1.0.0 thresholds
 * - Always masked output: SARIF + redacted JSON, never raw values
 */
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
function flag(name, def="") {
  const i = args.indexOf(`--${name}`);
  if (i === -1) return def;
  const v = args[i+1];
  if (!v || v.startsWith("--")) return "true";
  return v;
}
function hasFlag(name){ return args.includes(`--${name}`); }

if (hasFlag("help") || args.includes("-h")) {
  console.log([
    "Helix Secrets heuristic scanner (zero dependencies) — usage:",
    `  node ${path.basename(process.argv[1] || "scan-heuristics.mjs")} [--preset balanced|strict|sensitive] [--paths <dir|file|glob,...>]`,
    "                                 [--format sarif|both|summary] [--output <file>] [--redacted-json <file>] [--summary]",
    "Defaults: preset=balanced, paths=. (whole repo), format=both. Outputs are always masked.",
    "Full ONNX model scanner: scripts/scan.mjs.",
  ].join("\n"));
  process.exit(0);
}

const preset = (flag("preset", process.env.HELIX_PRESET || "balanced") || "balanced").toLowerCase();
const pathsArg = flag("paths", ".");
const outSarif = flag("output", flag("o", "helix.sarif"));
const outRedacted = flag("redacted-json", "helix.redacted.json");
const format = flag("format", "both");
// Explicit --summary is honoured even with --format sarif (the workflows rely on this).
const wantSummary = hasFlag("summary") || format === "summary" || format === "both" || format === "human";

// ── Presets (Helix Secrets 1.0.0) ──
const PRESETS = {
  strict:    { review: 0.78, high: 0.86, label: "strict" },
  balanced:  { review: 0.32, high: 0.70, label: "balanced" },
  sensitive: { review: 0.28, high: 0.70, label: "sensitive" },
};
if (!PRESETS[preset]) console.warn(`[helix] unknown preset '${preset}' — using balanced`);
const T = PRESETS[preset] || PRESETS.balanced;

// ── Config + excludes ──
// The workflows check the scanner out into `.helix-secrets/` inside the caller's
// workspace, so that directory must never be scanned as part of the caller repo.
// Config resolution order: caller's ./config/helix.config.json (explicit override)
// → config next to this script (central checkout / standalone repo) → legacy
// helix-secrets-workflow/ subfolder layout from the original bundle.
let excludeGlobs = ["node_modules/**",".git/**","dist/**","build/**",".next/**",".nuxt/**","vendor/**","coverage/**","*.min.js","*.min.css","**/*.map","package-lock.json","pnpm-lock.yaml","yarn.lock","helix.sarif","helix.redacted.json",".helix-secrets/**","helix-secrets-workflow/**"];
try {
  const scriptCfg = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../config/helix.config.json");
  const cfgCandidates = [
    path.resolve("config/helix.config.json"),
    scriptCfg,
    path.resolve("helix-secrets-workflow/config/helix.config.json"),
  ];
  for (const cfgPath of cfgCandidates) {
    if (fs.existsSync(cfgPath)) {
      const cfg = JSON.parse(fs.readFileSync(cfgPath,"utf8"));
      if (cfg.scan?.exclude_globs) excludeGlobs = cfg.scan.exclude_globs;
      break;
    }
  }
} catch {}
// Always exclude the scanner's own checkout, even if a caller-supplied config
// replaced the default exclude list above.
for (const p of [".helix-secrets/**", "helix-secrets-workflow/**"]) {
  if (!excludeGlobs.includes(p)) excludeGlobs.push(p);
}
function globMatch(file, pattern){
  // minimal glob: handles **, *, exact
  const esc = pattern.replace(/[.+^${}()|[\]\\]/g,"\\$&").replace(/\*\*/g,"§§").replace(/\*/g,"[^/]*").replace(/§§/g,".*");
  return new RegExp(`^${esc}$`).test(file) || new RegExp(`(^|/)${esc}($|/)`).test(file);
}
function isExcluded(rel){
  return excludeGlobs.some(p => globMatch(rel, p) || globMatch(path.basename(rel), p));
}

// ── File enumeration ──
function walk(dir, base="."){
  let out=[];
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes:true }); } catch { return out; }
  for (const e of entries){
    const full = path.join(dir, e.name);
    const rel = path.relative(base, full).replace(/\\/g,"/");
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
function resolveRoots(){
  const raw = pathsArg && pathsArg !== "." ? pathsArg : ".";
  // support comma-separated or single glob
  const parts = raw.split(",").map(s=>s.trim()).filter(Boolean);
  let files=[];
  for (const p of parts){
    const abs = path.resolve(p);
    try {
      const st = fs.statSync(abs);
      if (st.isDirectory()) files.push(...walk(abs, path.resolve(".")));
      else if (st.isFile()) files.push({ full: abs, rel: path.relative(path.resolve("."), abs).replace(/\\/g,"/"), size: st.size });
    } catch {
      // treat as glob prefix heuristic: scan cwd and filter
      const all = walk(path.resolve("."), path.resolve("."));
      const prefix = p.replace(/\*\*|\*.*$/,"").replace(/\/$/,"");
      files.push(...all.filter(f=> !prefix || f.rel.startsWith(prefix)));
      break;
    }
  }
  // dedupe by rel
  const seen = new Set();
  return files.filter(f=> (seen.has(f.rel) ? false : (seen.add(f.rel), true)));
}

// ── Patterns (subset of 108 provider formats; advisory) ──
const PATTERNS = [
  { id:"aws_access_key",   re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.92 },
  { id:"aws_secret",       re: /aws_secret_access_key\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}["']?/gi, reason:"SENSITIVE_ASSIGNMENT_CONTEXT", w:0.88 },
  { id:"github_pat",       re: /\bgh[opsu]_[A-Za-z0-9_]{36,255}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.95 },
  { id:"github_pat_classic", re: /\bghp_[A-Za-z0-9]{36,255}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.95 },
  { id:"stripe_sk",        re: /\bsk_(live|test)_[A-Za-z0-9]{20,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.95 },
  { id:"stripe_pk",        re: /\bpk_(live|test)_[A-Za-z0-9]{20,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.75 },
  { id:"slack_token",      re: /\bxox[bpras]-[0-9A-Za-z-]{10,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.93 },
  { id:"private_key",      re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, reason:"PEM_PRIVATE_KEY_HEADER", w:0.98 },
  { id:"jwt",              re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, reason:"STRUCTURED_JWT_TOKEN", w:0.82 },
  { id:"npm_token",        re: /\bnpm_[A-Za-z0-9]{36,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.92 },
  { id:"gcp_sa_key",       re: /"type"\s*:\s*"service_account"/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.85 },
  { id:"twilio",           re: /\bSK[a-f0-9]{32}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.90 },
  { id:"sendgrid",         re: /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.92 },
  { id:"generic_secret_assign", re: /(?:api[_-]?key|apikey|secret|password|passwd|pwd)\s*[:=]\s*["'][^"']{8,}["']/gi, reason:"SENSITIVE_ASSIGNMENT_CONTEXT", w:0.62 },
  { id:"url_creds",        re: /https?:\/\/[^/\s:]+:[^@\s\/]+@[^\s]+/g, reason:"URL_OR_BASIC_AUTH_CREDENTIAL", w:0.84 },
  { id:"discord_webhook",  re: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.92 },
  { id:"openai_key",       re: /\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{20,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.90 },
  { id:"anthropic_key",    re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, reason:"PROVIDER_TOKEN_SIGNATURE", w:0.90 },
];

// Entropy helper
function shannon(s){
  if (!s || s.length < 8) return 0;
  const freq={}; for(const c of s) freq[c]=(freq[c]||0)+1;
  let e=0; for(const k in freq){ const p=freq[k]/s.length; e -= p*Math.log2(p); }
  return e;
}
function maskValue(v){
  if (!v) return "(empty)";
  const s = String(v);
  if (s.length <= 8) return `${s[0]||""}*** (len ${s.length})`;
  return `${s.slice(0,4)}…${s.slice(-2)} (len ${s.length})`;
}
// Masked diff snippet: target line ±2 context lines, match span on the target
// line (and any literal repeats of the value elsewhere) replaced by the masked
// preview — never raw values. Lines truncated to keep output concise.
function buildSnippet(lines, li, start, value, preview){
  const out = [];
  for (let idx = Math.max(0, li - 2); idx <= Math.min(lines.length - 1, li + 2); idx++) {
    let text = lines[idx];
    if (idx === li) text = text.slice(0, start) + preview + text.slice(start + value.length);
    else if (value) text = text.split(value).join(preview);
    text = text.replace(/`/g, "'"); // keep markdown fences in summaries/comments intact
    if (text.length > 220) text = text.slice(0, 217) + "…";
    out.push({ n: idx + 1, text, target: idx === li });
  }
  return out;
}
function isBinary(buf){
  // null byte heuristic
  for(let i=0;i<Math.min(buf.length, 1024);i++) if(buf[i]===0) return true;
  return false;
}

// Score: pattern weight adjusted by entropy + context downgrades
function scoreMatch(m, line, fileRel){
  let s = m.w;
  const ent = shannon(m.value);
  if (ent > 4.2) s = Math.min(0.98, s + 0.06);
  else if (ent < 3.2) s = Math.max(0.15, s - 0.12);
  // fixture/test path downgrade
  if (/(?:__tests__|__fixtures__|test|spec|fixture|example|mock)/i.test(fileRel)) s -= 0.18;
  if (/example|placeholder|dummy|fake/i.test(line)) s -= 0.15;
  return Math.max(0, Math.min(1, s));
}
function bandFor(score){
  if (score >= T.high) return "High";
  if (score >= T.review) return "Medium";
  return "Low";
}

// ── Scan ──
const files = resolveRoots();
let filesScanned = 0;
let findings = [];
const allMatches = []; // every regex match (incl. suppressed) — used to mask snippet context lines

for (const f of files){
  let content;
  try {
    const buf = fs.readFileSync(f.full);
    if (isBinary(buf)) continue;
    content = buf.toString("utf8");
  } catch { continue; }
  filesScanned++;
  const lines = content.split(/\r?\n/);
  for (let li=0; li<lines.length; li++){
    const line = lines[li];
    if (line.length > 4096) continue; // skip minified blobs
    for (const pat of PATTERNS){
      pat.re.lastIndex = 0;
      let m;
      while ((m = pat.re.exec(line)) !== null){
        const value = m[0]; // full match: snippet spans/masking must cover the whole match, not a truncated copy
        allMatches.push({ value, preview: maskValue(value) });
        const sc = scoreMatch({ ...pat, value }, line, f.rel);
        const band = bandFor(sc);
        if (band === "Low") continue; // suppressed
        findings.push({
          file: f.rel,
          line: li+1,
          col: m.index+1,
          band,
          score: Number(sc.toFixed(3)),
          reason: pat.reason,
          pattern: pat.id,
          previewMasked: maskValue(value),
          snippet: buildSnippet(lines, li, m.index, value, maskValue(value)),
        });
        if (m[0].length === 0) pat.re.lastIndex++;
      }
    }
  }
}

// Dedupe same file:line:pattern
{
  const seen=new Set();
  findings = findings.filter(f=>{
    const k=`${f.file}:${f.line}:${f.pattern}:${f.previewMasked}`;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  });
}

// Mask every matched value everywhere in snippet lines (context lines can
// contain other matches — emitted or suppressed — not just this finding's).
{
  const unique = [...new Map(allMatches.filter(m => m.value).map(m => [m.value, m.preview])).entries()]
    .map(([value, preview]) => ({ value, preview }))
    .sort((a, b) => b.value.length - a.value.length);
  for (const f of findings) {
    for (const l of f.snippet || []) {
      for (const m of unique) {
        if (l.text.includes(m.value)) l.text = l.text.split(m.value).join(m.preview);
      }
    }
  }
}

// ── SARIF ──
function toSarif(findings){
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: {
        driver: {
          name: "Helix Secrets",
          version: "1.0.0",
          informationUri: "https://infinitode.netlify.app/experiments/helix-secrets/",
          rules: [
            { id:"HS001", name:"AdvisorySecretTriage", shortDescription:{ text:"Advisory secret-like pattern (masked, human review required)" }, fullDescription:{ text:"Heuristic prefilter + banding; always masked. No finding ≠ clean." }, helpUri:"https://infinitode.netlify.app/experiments/helix-secrets/" }
          ]
        }
      },
      invocations: [{ executionSuccessful:true }],
      results: findings.map(f=> ({
        ruleId: "HS001",
        level: f.band === "High" ? "error" : "warning",
        message: { text: `[${f.band}] ${f.file}:${f.line} — ${f.reason} (${f.pattern}) score ${f.score.toFixed(3)} — ${f.previewMasked}` },
        locations: [{ physicalLocation:{ artifactLocation:{ uri: f.file }, region:{ startLine: f.line, startColumn: f.col || 1, ...(f.snippet?.find(l=>l.target)?.text ? { snippet:{ text: f.snippet.find(l=>l.target).text } } : {}) } } }],
        properties: { band: f.band, preset, reason: f.reason, tags:["security","advisory"] }
      }))
    }]
  };
}

const head = process.env.GITHUB_SHA || "";
const sarif = toSarif(findings);
if (format === "sarif" || format === "both") {
  fs.mkdirSync(path.dirname(path.resolve(outSarif)) || ".", { recursive: true });
  fs.writeFileSync(outSarif, JSON.stringify(sarif, null, 2), "utf8");
  console.log(`[helix] SARIF → ${outSarif} (${findings.length} findings, preset=${preset})`);
}
const redacted = {
  schema: "helix-secrets/1.0.0",
  preset,
  thresholds: { review: T.review, high: T.high },
  scanned: { head, at: new Date().toISOString(), filesScanned },
  filesScanned,
  findings,
  disclaimer: "Advisory-only. Masked by default. No findings ≠ clean. Human review required. Source never leaves runner.",
};
fs.mkdirSync(path.dirname(path.resolve(outRedacted)) || ".", { recursive:true });
fs.writeFileSync(outRedacted, JSON.stringify(redacted, null, 2), "utf8");
console.log(`[helix] redacted JSON → ${outRedacted}`);

if (wantSummary){
  const high = findings.filter(f=>f.band==="High").length;
  const review = findings.length - high;
  const line = `## Helix Secrets — ${preset} — ${findings.length} findings (${high} High, ${review} Review)`;
  console.log(`\n${line}`);
  console.log(`Thresholds: Review ≥ ${T.review}, High ≥ ${T.high} · Files: ${filesScanned}`);
  if (findings.length){
    for (const f of findings.slice(0, 80)){
      console.log(`- [${f.band}] ${f.file}:${f.line} ${f.reason} ${f.previewMasked} score=${f.score}`);
    }
    if (findings.length > 80) console.log(`… and ${findings.length-80} more (see SARIF artifact)`);
  } else {
    console.log("No findings in this preset — advisory only, does not imply clean.");
  }
  // GitHub Actions job summary
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath){
    try {
      const diffBlocks = findings.slice(0, 25).map(f => [
        `\n#### \`${f.file}:${f.line}\` — ${f.band} · ${f.reason} · score ${f.score}`,
        "",
        "```diff",
        ...(f.snippet?.length ? f.snippet : [{ n: f.line, text: f.previewMasked, target: true }]).map(l => `${l.target ? "-" : " "} ${l.n} ${l.text}`),
        "```",
      ].join("\n"));
      const md = [
        `### Helix Secrets — ${preset} — ${findings.length} findings (${high} High, ${review} Review)`,
        ``,
        `Advisory-only, masked, no findings ≠ clean. Scanned **${filesScanned}** files (Review ≥ ${T.review}, High ≥ ${T.high}).`,
        findings.length ? `Secret values are masked in the snippets below — \`- \` marks the flagged line.` : ``,
        high>0 ? `\n**${high} High — prioritize review before merge.**\n` : ``,
        ...diffBlocks,
        findings.length > 25 ? `\n… and ${findings.length - 25} more — see SARIF artifact for all findings.` : ``,
      ].filter(Boolean).join("\n");
      fs.appendFileSync(summaryPath, md + "\n");
    } catch {}
  }
}
