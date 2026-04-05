/**
 * dkg_fixture.js — Mock Chunk 5 outputs for Phase II development.
 *
 * Provides a deterministic DKG fixture with n=5, t=3 using real BabyJubjub
 * arithmetic (circomlibjs). No ZK proofs are generated — those are handled
 * by MockVerifier on-chain.
 *
 * Usage:
 *   const { buildFixture } = require("../../lib/dkg_fixture");
 *   const fixture = await buildFixture();
 *   // fixture.commitments[l][k]  — commitment of participant l at coefficient k
 *   // fixture.aggShares[idx]     — aggregate share at 1-indexed evaluation point idx
 *   // fixture.Di[idx]            — D_{idx} commitment point
 *   // fixture.pk                 — DKG public key point
 *
 * Recovery seam (when Chunk 5 is done):
 *   Replace MockVerifier with the real Groth16 verifier and pass actual proofs
 *   to submitContribution. All Phase II logic (computePublicKey, ThresholdDecrypt)
 *   is independent of how proofs were generated.
 */

const { buildBabyjub } = require("circomlibjs");
const { mod }          = require("./elgamal");

// ── Constants ──────────────────────────────────────────────────────────────

const BJJ_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// Deterministic polynomial coefficients [a0, a1, a2] for each of 5 participants.
// f_l(x) = a0 + a1*x + a2*x^2  (degree t-1 = 2)
// Secret = a0;  PK = (Σ a0_l) · G
const FIXED_COEFFS = [
  [7n, 3n, 2n],
  [11n, 5n, 4n],
  [13n, 7n, 6n],
  [17n, 9n, 8n],
  [19n, 11n, 10n],
];

// ── Helpers ────────────────────────────────────────────────────────────────

function evalPoly(coeffs, x, modulus) {
  // Horner's method: a0 + x*(a1 + x*(a2 + ...))
  let acc = 0n;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    acc = mod(acc * x + coeffs[i], modulus);
  }
  return acc;
}

// Normalise a circomlibjs field element to a plain BigInt
function toObj(babyjub, v) {
  return typeof v === "bigint" ? v : babyjub.F.toObject(v);
}

// Convert a BigInt coordinate pair to field elements for circomlibjs ops
function toFieldPt(babyjub, pt) {
  return [babyjub.F.e(pt[0]), babyjub.F.e(pt[1])];
}

// ── Main export ────────────────────────────────────────────────────────────

/**
 * Build the fixture.
 *
 * @returns {object} {
 *   n, t,
 *   polys,       // polys[l]    — coefficient array for participant l
 *   commitments, // commitments[l][k] — [x, y] bigint point (Ci_l(k) = a_lk · G)
 *   shares,      // shares[l][j]     — f_l(j+1) — share from l for eval point j+1
 *   aggShares,   // aggShares[j]     — Σ_l f_l(j+1) — aggregate share at index j+1
 *   cagg,        // cagg[k]          — [x,y] aggregate commitment at coeff k
 *   pk,          // [pkX, pkY]       — DKG public key = Σ_l C_l(0)
 *   Di,          // Di[j]            — D_{j+1} = aggregate Feldman commitment at index j+1
 *   babyjub,
 * }
 */
async function buildFixture() {
  const babyjub = await buildBabyjub();
  const G       = babyjub.Base8;
  const n = 5, t = 3;

  // Reduce coefficients mod BJJ_ORDER
  const polys = FIXED_COEFFS.map(coeffs =>
    coeffs.map(c => mod(c, BJJ_ORDER))
  );

  // commitments[l][k] = a_lk · G  (as BigInt [x, y])
  const commitments = polys.map(coeffs =>
    coeffs.map(a => {
      const pt = babyjub.mulPointEscalar(G, a);
      return [toObj(babyjub, pt[0]), toObj(babyjub, pt[1])];
    })
  );

  // shares[l][j] = f_l(j+1)  for j = 0..n-1
  const shares = polys.map(coeffs =>
    Array.from({ length: n }, (_, j) =>
      evalPoly(coeffs, BigInt(j + 1), BJJ_ORDER)
    )
  );

  // aggShares[j] = Σ_l f_l(j+1)  (aggregate share for evaluation point j+1)
  const aggShares = Array.from({ length: n }, (_, j) =>
    mod(
      shares.reduce((sum, sh) => sum + sh[j], 0n),
      BJJ_ORDER
    )
  );

  // cagg[k] = Σ_l commitments[l][k]  (aggregate commitment at coefficient k)
  const identity = [babyjub.F.zero, babyjub.F.one];
  const cagg = Array.from({ length: t }, (_, k) => {
    let pt = identity;
    for (let l = 0; l < n; l++) {
      pt = babyjub.addPoint(pt, toFieldPt(babyjub, commitments[l][k]));
    }
    return [toObj(babyjub, pt[0]), toObj(babyjub, pt[1])];
  });

  // pk = cagg[0]  (constant-term aggregate commitment = secret · G)
  const pk = cagg[0];

  // Di[j] = D_{j+1} = Σ_k (j+1)^k · cagg[k]  for j = 0..n-1
  // Equivalently: evaluate the aggregate commitment polynomial at i = j+1
  const Di = Array.from({ length: n }, (_, j) => {
    const i = BigInt(j + 1);
    let pt   = identity;
    let iPow = 1n;
    for (let k = 0; k < t; k++) {
      const term = babyjub.mulPointEscalar(toFieldPt(babyjub, cagg[k]), iPow);
      pt   = babyjub.addPoint(pt, term);
      iPow = mod(iPow * i, BJJ_ORDER);
    }
    return [toObj(babyjub, pt[0]), toObj(babyjub, pt[1])];
  });

  // Sanity check: Di[j] must equal aggShares[j] · G
  for (let j = 0; j < n; j++) {
    const expected = babyjub.mulPointEscalar(G, aggShares[j]);
    const ex = toObj(babyjub, expected[0]);
    const ey = toObj(babyjub, expected[1]);
    if (ex !== Di[j][0] || ey !== Di[j][1]) {
      throw new Error(
        `dkg_fixture: D_${j + 1} consistency check failed.\n` +
        `  Expected: (${ex}, ${ey})\n` +
        `  Got:      (${Di[j][0]}, ${Di[j][1]})`
      );
    }
  }

  return { n, t, polys, commitments, shares, aggShares, cagg, pk, Di, babyjub };
}

module.exports = { buildFixture, evalPoly, BJJ_ORDER, FIXED_COEFFS };
