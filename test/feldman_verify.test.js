// Acceptance test for circuits/lib/feldman_verify.circom
//
// FeldmanVerify(t) verifies:   share · G  ==  Σ idx^k · C[k]
//
// Strategy:
//   1. Compute polynomial coefficients, commitments, and share in JS.
//   2. Generate the Circom witness with {idx, C, share}.
//   3. Use snarkjs.wtns.check against the R1CS for authoritative constraint verification.
//
// Positive tests (5 trials, indices 1–5): valid inputs → wtns.check passes.
// Negative tests:
//   • Tampered commitment (C[0].x += 1)  → wtns.check throws.
//   • Wrong share (share + 1)            → wtns.check throws.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildBabyjub } = require("circomlibjs");
const snarkjs = require("snarkjs");

const ROOT = path.resolve(__dirname, "..");
const BUILD_DIR = path.join(ROOT, "build");
const R1CS_PATH = path.join(BUILD_DIR, "test_feldman_verify.r1cs");
const WASM_DIR = path.join(BUILD_DIR, "test_feldman_verify_js");
const WASM_PATH = path.join(WASM_DIR, "test_feldman_verify.wasm");
const WITNESS_CALCULATOR_PATH = path.join(WASM_DIR, "witness_calculator.js");

const T = 3; // matches `component main = FeldmanVerify(3)`

// ── helpers ──────────────────────────────────────────────────────────────────

function mod(v, m) {
  const r = v % m;
  return r >= 0n ? r : r + m;
}

function randomScalar(modulus) {
  while (true) {
    const c = BigInt(`0x${crypto.randomBytes(32).toString("hex")}`);
    if (c > 0n && c < modulus) return c;
  }
}

// Evaluate polynomial mod subOrder — matches what the prover computes off-chain.
function evalPoly(coeffs, x, m) {
  let acc = 0n;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    acc = mod(acc * x + coeffs[i], m);
  }
  return acc;
}

async function buildWitnessCalculator() {
  const wasm = fs.readFileSync(WASM_PATH);
  const builder = require(WITNESS_CALCULATOR_PATH);
  return builder(wasm);
}

async function generateWtnsFile(wc, input) {
  const bin = await wc.calculateWTNSBin(input, false);
  const tmp = path.join(
    os.tmpdir(),
    `feldman_${Date.now()}_${Math.random().toString(36).slice(2)}.wtns`
  );
  fs.writeFileSync(tmp, bin);
  return tmp;
}

// ── main ─────────────────────────────────────────────────────────────────────

async function main() {
  assert.ok(fs.existsSync(R1CS_PATH), `r1cs missing — run: circom circuits/test/test_feldman_verify.circom --r1cs --wasm --sym -o build/`);
  assert.ok(fs.existsSync(WASM_PATH), `wasm missing — same compile command`);

  const babyjub = await buildBabyjub();
  const subOrder = babyjub.subOrder;
  const wc = await buildWitnessCalculator();

  // ── positive tests ──────────────────────────────────────────────────────
  console.log(`FeldmanVerify(${T}) — positive witness tests`);

  const TRIALS = 5;
  const INDICES = [1n, 2n, 3n, 4n, 5n];

  for (let trial = 0; trial < TRIALS; trial++) {
    const a = Array.from({ length: T }, () => randomScalar(subOrder));

    // Feldman commitments C[k] = a[k] · G
    const C = a.map((coeff) => {
      const pt = babyjub.mulPointEscalar(babyjub.Base8, coeff);
      return [babyjub.F.toObject(pt[0]), babyjub.F.toObject(pt[1])];
    });

    const idx = INDICES[trial % INDICES.length];

    // share = f(idx) evaluated mod subOrder off-chain
    const share = evalPoly(a, idx, subOrder);

    // JS sanity: share · G must equal the point-level Horner
    const lhsPoint = babyjub.mulPointEscalar(babyjub.Base8, share);
    const lhsX = babyjub.F.toObject(lhsPoint[0]);

    let rhsPoint = [babyjub.F.e(C[T - 1][0]), babyjub.F.e(C[T - 1][1])];
    for (let k = T - 2; k >= 0; k--) {
      const scaled = babyjub.mulPointEscalar(rhsPoint, idx);
      rhsPoint = babyjub.addPoint(scaled, [babyjub.F.e(C[k][0]), babyjub.F.e(C[k][1])]);
    }
    const rhsX = babyjub.F.toObject(rhsPoint[0]);

    assert.equal(lhsX, rhsX, `JS sanity trial ${trial + 1}: share·G.x ≠ Σ idx^k·C[k].x`);

    const input = {
      idx: idx.toString(),
      C: C.map(([x, y]) => [x.toString(), y.toString()]),
      share: share.toString(),
    };

    const wtnsFile = await generateWtnsFile(wc, input);
    try {
      await snarkjs.wtns.check(R1CS_PATH, wtnsFile);
      console.log(`  ✓ trial ${trial + 1} (idx=${idx}): all R1CS constraints satisfied`);
    } catch (err) {
      throw new Error(`Trial ${trial + 1}: wtns.check FAILED for valid inputs — ${err.message}`);
    } finally {
      fs.unlinkSync(wtnsFile);
    }
  }

  // ── negative test: tampered commitment ──────────────────────────────────
  console.log("FeldmanVerify — negative test (tampered commitment)");
  {
    const a = Array.from({ length: T }, () => randomScalar(subOrder));
    const C = a.map((coeff) => {
      const pt = babyjub.mulPointEscalar(babyjub.Base8, coeff);
      return [babyjub.F.toObject(pt[0]), babyjub.F.toObject(pt[1])];
    });
    const idx = 3n;
    const share = evalPoly(a, idx, subOrder);

    // Flip x of C[0] — C[0] no longer equals a[0]·G
    const tamperedC = C.map((c, i) =>
      i === 0 ? [mod(c[0] + 1n, subOrder), c[1]] : c
    );

    const input = {
      idx: idx.toString(),
      C: tamperedC.map(([x, y]) => [x.toString(), y.toString()]),
      share: share.toString(),
    };

    let threw = false;
    let wtnsFile = null;
    try {
      wtnsFile = await generateWtnsFile(wc, input);
      await snarkjs.wtns.check(R1CS_PATH, wtnsFile);
    } catch (_) {
      threw = true;
    } finally {
      if (wtnsFile && fs.existsSync(wtnsFile)) fs.unlinkSync(wtnsFile);
    }
    assert.ok(threw, "Tampered commitment: expected failure");
    console.log("  ✓ tampered commitment: correctly rejected");
  }

  // ── negative test: wrong share ───────────────────────────────────────────
  console.log("FeldmanVerify — negative test (wrong share)");
  {
    const a = Array.from({ length: T }, () => randomScalar(subOrder));
    const C = a.map((coeff) => {
      const pt = babyjub.mulPointEscalar(babyjub.Base8, coeff);
      return [babyjub.F.toObject(pt[0]), babyjub.F.toObject(pt[1])];
    });
    const idx = 2n;
    const share = evalPoly(a, idx, subOrder);
    const wrongShare = mod(share + 1n, subOrder);

    const input = {
      idx: idx.toString(),
      C: C.map(([x, y]) => [x.toString(), y.toString()]),
      share: wrongShare.toString(),
    };

    let threw = false;
    let wtnsFile = null;
    try {
      wtnsFile = await generateWtnsFile(wc, input);
      await snarkjs.wtns.check(R1CS_PATH, wtnsFile);
    } catch (_) {
      threw = true;
    } finally {
      if (wtnsFile && fs.existsSync(wtnsFile)) fs.unlinkSync(wtnsFile);
    }
    assert.ok(threw, "Wrong share: expected failure");
    console.log("  ✓ wrong share: correctly rejected");
  }

  console.log("\nAll FeldmanVerify tests passed.");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
