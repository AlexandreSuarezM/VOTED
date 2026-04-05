// Acceptance test for circuits/lib/elgamal_enc_verify.circom
//
// Strategy:
//   1. Compute encryption outputs in JS using lib/elgamal.js (the reference impl).
//   2. Generate the Circom witness with those values.
//   3. Use snarkjs.wtns.check against the compiled R1CS — authoritative constraint check.
//
// Positive tests (5 trials): honest (r, share, pubJ, R, sigma) → wtns.check passes.
// Negative tests:
//   • Wrong R (different random r2·G)   → wtns.check throws.
//   • Wrong sigma (sigma + 1)           → wtns.check throws.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildBabyjub } = require("circomlibjs");
const snarkjs = require("snarkjs");
const { encryptShare } = require("../lib/elgamal");

const ROOT = path.resolve(__dirname, "..");
const BUILD_DIR = path.join(ROOT, "build");
const R1CS_PATH = path.join(BUILD_DIR, "test_elgamal_enc_verify.r1cs");
const WASM_DIR = path.join(BUILD_DIR, "test_elgamal_enc_verify_js");
const WASM_PATH = path.join(WASM_DIR, "test_elgamal_enc_verify.wasm");
const WITNESS_CALCULATOR_PATH = path.join(WASM_DIR, "witness_calculator.js");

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

async function buildWitnessCalculator() {
  const wasm = fs.readFileSync(WASM_PATH);
  const builder = require(WITNESS_CALCULATOR_PATH);
  return builder(wasm);
}

async function generateWtnsFile(wc, input) {
  const bin = await wc.calculateWTNSBin(input, false);
  const tmp = path.join(
    os.tmpdir(),
    `elgamal_${Date.now()}_${Math.random().toString(36).slice(2)}.wtns`
  );
  fs.writeFileSync(tmp, bin);
  return tmp;
}

// ── main ─────────────────────────────────────────────────────────────────────

async function main() {
  assert.ok(fs.existsSync(R1CS_PATH), `r1cs missing — run: circom circuits/test/test_elgamal_enc_verify.circom --r1cs --wasm --sym -o build/`);
  assert.ok(fs.existsSync(WASM_PATH), `wasm missing — same compile command`);

  const babyjub = await buildBabyjub();
  const subOrder = babyjub.subOrder;
  const wc = await buildWitnessCalculator();

  // ── positive tests ──────────────────────────────────────────────────────
  console.log("ElGamalEncVerify — positive witness tests");

  const TRIALS = 5;

  for (let trial = 0; trial < TRIALS; trial++) {
    const sk = randomScalar(subOrder);
    const pkPoint = babyjub.mulPointEscalar(babyjub.Base8, sk);
    const pk = [babyjub.F.toObject(pkPoint[0]), babyjub.F.toObject(pkPoint[1])];

    const share = randomScalar(subOrder);
    const r = randomScalar(subOrder);

    // JS reference — matches Poseidon(S.x, S.y) convention in the circuit
    const enc = await encryptShare(pk, share, r);

    // JS sanity: decrypt and verify round-trip
    const SPoint = babyjub.mulPointEscalar(
      [babyjub.F.e(enc.R[0]), babyjub.F.e(enc.R[1])],
      sk
    );
    const sX = babyjub.F.toObject(SPoint[0]);
    const sY = babyjub.F.toObject(SPoint[1]);
    assert.equal(sX, enc.sharedSecret[0], `JS sanity trial ${trial + 1}: sk·R.x ≠ r·pk.x`);
    assert.equal(sY, enc.sharedSecret[1], `JS sanity trial ${trial + 1}: sk·R.y ≠ r·pk.y`);

    const input = {
      r: r.toString(),
      share: share.toString(),
      pubJx: pk[0].toString(),
      pubJy: pk[1].toString(),
      R_outx: enc.R[0].toString(),
      R_outy: enc.R[1].toString(),
      sigma_out: enc.sigma.toString(),
    };

    const wtnsFile = await generateWtnsFile(wc, input);
    try {
      await snarkjs.wtns.check(R1CS_PATH, wtnsFile);
      console.log(`  ✓ trial ${trial + 1}: all R1CS constraints satisfied`);
    } catch (err) {
      throw new Error(`Trial ${trial + 1}: wtns.check FAILED for valid inputs — ${err.message}`);
    } finally {
      fs.unlinkSync(wtnsFile);
    }
  }

  // ── negative test: wrong R ──────────────────────────────────────────────
  console.log("ElGamalEncVerify — negative test (wrong R point)");
  {
    const sk = randomScalar(subOrder);
    const pkPoint = babyjub.mulPointEscalar(babyjub.Base8, sk);
    const pk = [babyjub.F.toObject(pkPoint[0]), babyjub.F.toObject(pkPoint[1])];
    const share = randomScalar(subOrder);
    const r = randomScalar(subOrder);
    const enc = await encryptShare(pk, share, r);

    // Replace R with r2·G (correct form but wrong randomness)
    const r2 = randomScalar(subOrder);
    const fakeRPoint = babyjub.mulPointEscalar(babyjub.Base8, r2);
    const fakeR = [babyjub.F.toObject(fakeRPoint[0]), babyjub.F.toObject(fakeRPoint[1])];

    const input = {
      r: r.toString(),
      share: share.toString(),
      pubJx: pk[0].toString(),
      pubJy: pk[1].toString(),
      R_outx: fakeR[0].toString(),   // ← r·G ≠ r2·G
      R_outy: fakeR[1].toString(),
      sigma_out: enc.sigma.toString(),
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
    assert.ok(threw, "Wrong R: expected failure (witness-gen assert or wtns.check)");
    console.log("  ✓ wrong R: correctly rejected");
  }

  // ── negative test: wrong sigma ──────────────────────────────────────────
  console.log("ElGamalEncVerify — negative test (wrong sigma)");
  {
    const sk = randomScalar(subOrder);
    const pkPoint = babyjub.mulPointEscalar(babyjub.Base8, sk);
    const pk = [babyjub.F.toObject(pkPoint[0]), babyjub.F.toObject(pkPoint[1])];
    const share = randomScalar(subOrder);
    const r = randomScalar(subOrder);
    const enc = await encryptShare(pk, share, r);

    // Tamper sigma by +1 in the BN254 field
    const BN254_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const tamperedSigma = mod(enc.sigma + 1n, BN254_FIELD);

    const input = {
      r: r.toString(),
      share: share.toString(),
      pubJx: pk[0].toString(),
      pubJy: pk[1].toString(),
      R_outx: enc.R[0].toString(),
      R_outy: enc.R[1].toString(),
      sigma_out: tamperedSigma.toString(),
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
    assert.ok(threw, "Wrong sigma: expected failure");
    console.log("  ✓ wrong sigma: correctly rejected");
  }

  console.log("\nAll ElGamalEncVerify tests passed.");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
