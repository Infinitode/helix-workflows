// Port of helix-secrets/retrain.py::effective_band_and_score for the local browser scanner.
// Keep this logic in parity with the frozen Python runtime; do not change thresholds here.
export function effectiveBand(prob, f, thMed, thHi) {
  if (f[16] === 1.0 && f[47] !== -1.0 && f[24] === 0.0 && f[32] === 0.0 && f[43] === 0.0 && f[39] === 0.0 && f[49] === 0.0) return ['High', Math.max(prob, thHi)];
  if (f[25] === 1.0 && f[24] === 0.0 && f[43] === 0.0 && f[39] === 0.0 && f[0] >= 12 && f[2] >= 3.4) return [prob < thMed ? 'Medium' : (prob >= thHi ? 'High' : 'Medium'), Math.max(prob, thMed)];
  if (f[20] === 1.0 || f[21] === 1.0 || f[22] === 1.0 || f[23] === 1.0 || f[24] === 1.0 || f[39] === 1.0 || f[43] === 1.0 || (f[47] === -1.0 && f[25] === 0.0)) return ['Low', Math.min(prob, 0.02)];
  if (f[33] === 1.0 && f[19] === 0.0 && f[47] !== 1.0) return ['Low', Math.min(prob, 0.03)];
  if (f[49] >= 2.0 && f[16] === 0.0 && f[19] === 0.0 && f[47] !== 1.0) return ['Low', Math.min(prob, 0.04)];
  if (f[49] >= 1.0 && f[16] === 0.0 && f[19] === 0.0 && f[47] !== 1.0) return ['Low', Math.min(prob, 0.04)];
  if (f[32] === 1.0 && f[48] >= 1.0 && f[16] === 0.0 && f[19] === 0.0 && f[47] !== 1.0) return ['Low', Math.min(prob, 0.04)];
  if (f[34] === 1.0 && f[19] === 0.0 && f[16] === 0.0) return ['Low', Math.min(prob, 0.04)];
  if (prob < thMed && f[28] === 1.0 && f[30] === 0.0 && f[24] === 0.0 && f[32] === 0.0 && f[0] >= 24 && f[2] >= 3.8) return ['Medium', Math.max(prob, thMed)];
  if (prob < thMed && f[25] === 1.0 && f[24] === 0.0 && f[0] >= 12 && f[2] >= 3.4) return ['Medium', Math.max(prob, thMed)];
  if (prob < thMed) return ['Low', prob];
  const multi = f[19] === 1.0 || f[16] === 1.0 || f[18] === 1.0 || (f[17] === 1.0 && (f[28] === 1.0 || f[31] === 1.0 || f[35] === 1.0)) || ((f[28] === 1.0 || f[31] === 1.0 || f[25] === 1.0) && f[2] >= 3.85 && f[37] < 0.4);
  if (prob >= thHi && multi && f[32] === 0.0 && f[33] === 0.0 && f[34] === 0.0 && f[39] === 0.0 && f[48] === 0.0 && f[49] === 0.0) return ['High', prob];
  return ['Medium', prob];
}
