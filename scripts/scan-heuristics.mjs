#!/usr/bin/env node
/**
 * Helix Secrets — heuristic scanner. No npm packages needed (Node 18+).
 *
 * A quick local pass for machines without ONNX Runtime. It scores a small set
 * of patterns by hand, so its findings do NOT match the Helix Secrets model.
 * The workflows never use it; they run scan.mjs.
 */
import path from "node:path";
import { SecretsPreprocessor } from "../inference/preprocess.js";
import { ROOT, readJson, readOptions, eachTextFile, describeFile, writeReport } from "./lib.mjs";

const config = readJson(path.join(ROOT, "model/config.json"));
const options = readOptions("Helix Secrets heuristic scanner (no dependencies, no model)", config.presets);
const prep = new SecretsPreprocessor(readJson(path.join(ROOT, "model/rules.json")), "current");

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

function shannon(s) {
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  return Object.values(freq).reduce((e, n) => e - (n / s.length) * Math.log2(n / s.length), 0);
}
// Pattern weight adjusted by entropy and context.
function scoreMatch(weight, value, line, file) {
  let s = weight;
  const ent = shannon(value);
  if (ent > 4.2) s = Math.min(0.98, s + 0.06);
  else if (ent < 3.2) s = Math.max(0.15, s - 0.12);
  if (/(?:__tests__|__fixtures__|test|spec|fixture|example|mock)/i.test(file)) s -= 0.18;
  if (/example|placeholder|dummy|fake/i.test(line)) s -= 0.15;
  return Math.max(0, Math.min(1, s));
}
const findings = [];
const stats = await eachTextFile(options, (file, text) => {
  const matches = PATTERNS.flatMap((p) => [...text.matchAll(p.re)].map((m) => ({ start: m.index, end: m.index + m[0].length, value: m[0], reason: p.reason, weight: p.w })))
    .sort((a, b) => a.start - b.start);
  if (!matches.length) return;
  // The preprocessor finds whole values (such as a private key's body) that the
  // patterns only match in part, so its spans are masked as well.
  const describe = describeFile(text, [...matches, ...prep.extractCandidates(text, file)]);
  const seen = new Set();
  for (const m of matches) {
    const line = text.slice(text.lastIndexOf("\n", m.start - 1) + 1, (text.indexOf("\n", m.start) + text.length + 1) % (text.length + 1));
    const score = scoreMatch(m.weight, m.value, line, file);
    if (score < options.review || seen.has(m.start)) continue;
    seen.add(m.start); // two patterns can match the same token
    findings.push({ file, band: score >= options.high ? "High" : "Medium", score: Number(score.toFixed(3)), reasons: [m.reason], ...describe(m) });
  }
});

writeReport(options, stats, findings, { version: config.version, onnx: false });
