// Scorer parity — frozen effectiveBand vectors.
//
//   node tests/scorer-parity.mjs
//
// The original Python parity harness (check_scorer_parity.py) is not part of
// this checkout, so this test embeds the expected [band, score] pairs derived
// from the frozen 1.0.0 decision table (README_FOR_WEB_AGENT.md: thresholds,
// suppression rules, multi-signal High guard). If scorer.js ever drifts from
// the frozen logic, one of these vectors will fail.
//
// (Adapted from the full-runtime bundle's browser parity test: the single
// scorer copy in this repo lives at inference/scorer.js.)

import { effectiveBand } from "../inference/scorer.js";
import assert from "node:assert/strict";

// --- frozen threshold presets (config.json) --------------------------------
const BALANCED = { thMed: 0.32, thHi: 0.7 };
const SENSITIVE = { thMed: 0.28, thHi: 0.7 };
const STRICT = { thMed: 0.78, thHi: 0.86 };

// 50-slot feature vector; override by index.
const features = (overrides = {}) => {
  const f = new Array(50).fill(0);
  for (const [index, value] of Object.entries(overrides)) f[Number(index)] = value;
  return f;
};

// Indices used below (config.json feature_names):
//  0 len_chars · 2 shannon_entropy · 16 has_strong_vendor_prefix
// 17 has_medium_vendor_prefix · 18 is_valid_jwt_structure · 19 is_pem_private_key
// 20 is_public_key_or_cert · 21 is_uuid_format · 22 is_hash_digest_context
// 23 is_data_uri_or_asset · 24 is_placeholder_or_example · 25 is_url_userinfo_cred
// 28 key_has_secret_word · 30 key_has_nonsecret_word · 31 line_has_auth_header
// 32 file_is_test_or_fixture · 33 file_is_crypto_vector · 34 file_is_lock_or_minified
// 35 file_is_config_or_env · 37 camel_or_ident_score · 39 prefix_test_or_sandbox
// 43 human_password_likeness · 47 has_valid_token_checksum
// 48 repeated_in_doc_count · 49 window_fixture_marker_hits

const cases = [
  // --- plain candidates ----------------------------------------------------
  ["below review threshold is Low at its own score", 0.1, BALANCED, {}, ["Low", 0.1]],
  ["mid score with no signals stays Medium", 0.5, BALANCED, {}, ["Medium", 0.5]],
  ["high probability without any signal is NOT High", 0.9, BALANCED, {}, ["Medium", 0.9]],

  // --- branch 1: strong vendor prefix force-high ---------------------------
  ["strong vendor prefix promotes to High, floored at thHi", 0.5, BALANCED, { 16: 1 }, ["High", 0.7]],
  ["strong vendor prefix keeps a higher score", 0.95, BALANCED, { 16: 1 }, ["High", 0.95]],
  ["vendor prefix with unknown checksum (f47=-1) is suppressed", 0.9, BALANCED, { 16: 1, 47: -1 }, ["Low", 0.02]],
  ["vendor prefix on a placeholder is suppressed", 0.9, BALANCED, { 16: 1, 24: 1 }, ["Low", 0.02]],

  // --- branch 2: URL userinfo credential -----------------------------------
  ["userinfo URL below threshold lifts to Medium at thMed", 0.2, BALANCED, { 25: 1, 0: 20, 2: 4 }, ["Medium", 0.32]],
  ["userinfo URL mid score stays Medium at its score", 0.5, BALANCED, { 25: 1, 0: 20, 2: 4 }, ["Medium", 0.5]],
  ["userinfo URL above thHi becomes High", 0.75, BALANCED, { 25: 1, 0: 20, 2: 4 }, ["High", 0.75]],

  // --- branch 3: format suppressions (all floor to 0.02) -------------------
  ["public key / certificate is Low", 0.9, BALANCED, { 20: 1 }, ["Low", 0.02]],
  ["UUID is Low", 0.9, BALANCED, { 21: 1 }, ["Low", 0.02]],
  ["hash digest context is Low", 0.9, BALANCED, { 22: 1 }, ["Low", 0.02]],
  ["data URI / asset is Low", 0.9, BALANCED, { 23: 1 }, ["Low", 0.02]],
  ["placeholder / example is Low", 0.95, BALANCED, { 24: 1 }, ["Low", 0.02]],
  ["test/sandbox prefix is Low", 0.9, BALANCED, { 39: 1 }, ["Low", 0.02]],
  ["human-password likeness is Low", 0.9, BALANCED, { 43: 1 }, ["Low", 0.02]],
  ["unknown checksum without userinfo is Low", 0.9, BALANCED, { 47: -1 }, ["Low", 0.02]],

  // --- branches 4-8: fixture-style suppressions ----------------------------
  ["crypto test vector floors to 0.03", 0.85, BALANCED, { 33: 1 }, ["Low", 0.03]],
  ["two fixture marker hits floor to 0.04", 0.6, BALANCED, { 49: 2 }, ["Low", 0.04]],
  ["one fixture marker hit floors to 0.04", 0.6, BALANCED, { 49: 1 }, ["Low", 0.04]],
  ["repeated-in-doc on a test file floors to 0.04", 0.7, BALANCED, { 32: 1, 48: 1 }, ["Low", 0.04]],
  ["lockfile / minified floors to 0.04", 0.55, BALANCED, { 34: 1 }, ["Low", 0.04]],

  // --- branches 9-10: low-score rescues ------------------------------------
  [
    "secret-word + entropy rescue lifts below-threshold to Medium at thMed",
    0.1,
    BALANCED,
    { 28: 1, 0: 30, 2: 4 },
    ["Medium", 0.32],
  ],
  [
    "secret-word rescue does not fire on a placeholder (branch 3 wins)",
    0.1,
    BALANCED,
    { 28: 1, 24: 1, 0: 30, 2: 4 },
    ["Low", 0.02],
  ],
  [
    "secret-word rescue needs len_chars >= 24",
    0.1,
    BALANCED,
    { 28: 1, 0: 12, 2: 4 },
    ["Low", 0.1],
  ],

  // --- branch 13: multi-signal High ----------------------------------------
  ["valid JWT structure + high probability is High", 0.85, BALANCED, { 18: 1 }, ["High", 0.85]],
  ["PEM private key + high probability is High", 0.9, BALANCED, { 19: 1 }, ["High", 0.9]],
  ["PEM key below thHi stays Medium", 0.6, BALANCED, { 19: 1 }, ["Medium", 0.6]],
  [
    "medium vendor prefix + config file + high probability is High",
    0.85,
    BALANCED,
    { 17: 1, 35: 1 },
    ["High", 0.85],
  ],
  [
    "entropy + ident score multi-signal + high probability is High",
    0.9,
    BALANCED,
    { 25: 1, 0: 5, 2: 4, 37: 0.1 },
    ["High", 0.9],
  ],
  [
    "same candidate without the entropy multi-signal is only Medium",
    0.9,
    BALANCED,
    { 25: 1, 0: 5, 2: 3, 37: 0.1 },
    ["Medium", 0.9],
  ],
  [
    "test-file guard blocks High even with multi signals",
    0.9,
    BALANCED,
    { 18: 1, 32: 1 },
    ["Medium", 0.9],
  ],

  // --- preset thresholds ----------------------------------------------------
  ["sensitive preset: just above 0.28 is Medium", 0.3, SENSITIVE, {}, ["Medium", 0.3]],
  ["sensitive preset: just below 0.28 is Low", 0.2, SENSITIVE, {}, ["Low", 0.2]],
  ["strict preset: 0.80 clears 0.78 review, no High without signals", 0.8, STRICT, {}, ["Medium", 0.8]],
  ["strict preset: 0.70 is below 0.78 review → Low", 0.7, STRICT, {}, ["Low", 0.7]],
];

let failures = 0;
for (const [name, prob, thresholds, overrides, expected] of cases) {
  const got = effectiveBand(prob, features(overrides), thresholds.thMed, thresholds.thHi);
  try {
    assert.deepEqual(got, expected);
    console.log(`  ok   ${name}`);
  } catch {
    failures += 1;
    console.error(`  FAIL ${name} — expected ${JSON.stringify(expected)}, got ${JSON.stringify(got)}`);
  }
}

console.log(`\n${cases.length - failures}/${cases.length} checks passed`);
if (failures) process.exit(1);
