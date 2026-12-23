#!/usr/bin/env node
/**
 * Helix Secrets — full-model scanner for GitHub Actions and local use.
 *
 * Reports the same findings as the Helix Secrets experiment: same model, rules,
 * preprocessor and scorer, and the same file limits (see lib.mjs).
 * tests/experiment-parity.mjs holds it to that.
 *
 * Without the model there is no result: if ONNX Runtime or the model cannot be
 * loaded, the scan stops with exit code 2 instead of reporting guesses.
 */
import path from "node:path";
import { SecretsPreprocessor } from "../inference/preprocess.js";
import { effectiveBand } from "../inference/scorer.js";
import { ROOT, readJson, readOptions, eachTextFile, describeFile, writeReport, fail } from "./lib.mjs";

const FEATURES = 50;
const config = readJson(path.join(ROOT, "model/config.json"));
const options = readOptions("Helix Secrets scanner (full ONNX model)", config.presets);
const prep = new SecretsPreprocessor(readJson(path.join(ROOT, "model/rules.json")), "current");

let ort, session;
try {
  ort = await import("onnxruntime-node");
  session = await ort.InferenceSession.create(path.join(ROOT, "model/model.onnx"), { executionProviders: ["cpu"] });
} catch (e) {
  fail(`the model could not be loaded, so nothing was scanned (${e.message.split("\n")[0]}). Run 'npm ci' in the scanner folder.`);
}

// The model has two outputs: `label` (int64, the predicted class) and
// `probabilities` (float32, [n, 2]). Banding needs the probability of class 1.
// Read it by name: `label` comes first, so taking "the first output" gives the
// class instead of the probability.
async function secretProbabilities(features) {
  const flat = new Float32Array(features.length * FEATURES);
  features.forEach((f, i) => flat.set(f, i * FEATURES));
  const { probabilities } = await session.run({ input: new ort.Tensor("float32", flat, [features.length, FEATURES]) });
  if (probabilities?.type !== "float32" || probabilities.dims.join() !== `${features.length},2`) throw new Error("unexpected model output");
  return features.map((_, i) => probabilities.data[i * 2 + 1]);
}

const findings = [];
const stats = await eachTextFile(options, async (file, text) => {
  try {
    const candidates = prep.extractCandidates(text, file);
    if (!candidates.length) return;
    const features = candidates.map((c) => prep.featurizeCandidate(c));
    const probabilities = await secretProbabilities(features);
    const describe = describeFile(text, candidates);
    candidates.forEach((c, i) => {
      const [band, score] = effectiveBand(probabilities[i], features[i], options.review, options.high);
      if (band === "Low") return;
      findings.push({ file, band, score: Number(score.toFixed(3)), reasons: prep.extractReasonCodes(features[i]), ...describe(c) });
    });
  } catch (e) {
    fail(`scanning ${file} failed: ${e.message}`);
  }
});

writeReport(options, stats, findings, { version: config.version, onnx: true });
