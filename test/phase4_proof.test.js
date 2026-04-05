const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { buildBabyjub, buildPoseidon } = require("circomlibjs");
const snarkjs = require("snarkjs");
const { encryptShare, mod } = require("../lib/elgamal");

const ROOT = path.resolve(__dirname, "..");
const BUILD_DIR = path.join(ROOT, "build");
const CONTRACTS_DIR = path.join(ROOT, "contracts");

const R1CS_PATH = path.join(BUILD_DIR, "dkg_phase4.r1cs");
const WASM_PATH = path.join(BUILD_DIR, "dkg_phase4_js", "dkg_phase4.wasm");
const PTAU_RAW_PATH = path.join(BUILD_DIR, "dkg_phase4_pot19_0000.ptau");
const PTAU_PATH = path.join(BUILD_DIR, "dkg_phase4_pot19_final.ptau");
const ZKEY_PATH = path.join(BUILD_DIR, "dkg_phase4.zkey");
const VK_PATH = path.join(BUILD_DIR, "dkg_phase4_vkey.json");
const VERIFIER_PATH = path.join(CONTRACTS_DIR, "DKGPhase4Verifier.sol");

const N = 5;
const T = 3;
const SELF_IDX = 3n;
const RID = 20260404n;
const BN254_FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function randomScalar(modulus) {
  while (true) {
    const candidate = BigInt(`0x${crypto.randomBytes(32).toString("hex")}`);
    if (candidate > 0n && candidate < modulus) return candidate;
  }
}

function evaluatePolynomial(coefficients, x, modulus) {
  let acc = 0n;
  for (let i = coefficients.length - 1; i >= 0; i -= 1) {
    acc = mod(acc * x + coefficients[i], modulus);
  }
  return acc;
}

function slotRecipients(selfIdx, n) {
  const recipients = [];
  for (let j = 1n; j <= BigInt(n); j += 1n) {
    if (j !== selfIdx) recipients.push(j);
  }
  return recipients;
}

async function ensureSetup() {
  assert.ok(fs.existsSync(R1CS_PATH), "Phase 4 R1CS is missing. Run `npm run build:phase4` first.");
  assert.ok(fs.existsSync(WASM_PATH), "Phase 4 WASM is missing. Run `npm run build:phase4` first.");
  assert.ok(fs.existsSync(PTAU_RAW_PATH), "Phase 4 raw ptau is missing. Run `npm run setup:phase4` first.");
  assert.ok(fs.existsSync(PTAU_PATH), "Phase 4 final ptau is missing. Run `npm run setup:phase4` first.");
  assert.ok(fs.existsSync(ZKEY_PATH), "Phase 4 zkey is missing. Run `npm run setup:phase4` first.");
  assert.ok(fs.existsSync(VK_PATH), "Phase 4 verification key is missing. Run `npm run setup:phase4` first.");
  assert.ok(fs.existsSync(VERIFIER_PATH), "Phase 4 Solidity verifier is missing. Run `npm run setup:phase4` first.");
}

async function findCompatibleCiphertext(pubJ, share, subOrder, poseidon) {
  for (let attempt = 0; attempt < 2000; attempt += 1) {
    const r = randomScalar(subOrder);
    const enc = await encryptShare(pubJ, share, r);
    const rawPad = poseidon.F.toObject(
      poseidon([enc.sharedSecret[0], enc.sharedSecret[1]])
    );

    if (rawPad < subOrder && share + rawPad < subOrder) {
      return { r, enc, rawPad };
    }
  }

  throw new Error("Failed to find a Phase-4-compatible ciphertext sample");
}

async function generateHonestInstance() {
  const babyjub = await buildBabyjub();
  const poseidon = await buildPoseidon();
  const subOrder = babyjub.subOrder;

  // Small coefficients keep shares comfortably below q while we search for
  // ciphertexts whose Poseidon output also lands below q.
  const a = [1n, 1n, 1n];
  const Ci = a.map((coeff) => {
    const point = babyjub.mulPointEscalar(babyjub.Base8, coeff);
    return [babyjub.F.toObject(point[0]), babyjub.F.toObject(point[1])];
  });

  const participantSecretKeys = [];
  const pub = [];
  for (let i = 0; i < N; i += 1) {
    const sk = randomScalar(subOrder);
    participantSecretKeys.push(sk);
    const pk = babyjub.mulPointEscalar(babyjub.Base8, sk);
    pub.push([babyjub.F.toObject(pk[0]), babyjub.F.toObject(pk[1])]);
  }

  const recipients = slotRecipients(SELF_IDX, N);
  const shares = recipients.map((idx) => evaluatePolynomial(a, idx, subOrder));

  const r = [];
  const Ei = [];
  for (let slot = 0; slot < recipients.length; slot += 1) {
    const recipientIdx = Number(recipients[slot] - 1n);
    const compatible = await findCompatibleCiphertext(pub[recipientIdx], shares[slot], subOrder, poseidon);
    r.push(compatible.r);
    Ei.push([
      compatible.enc.R[0],
      compatible.enc.R[1],
      compatible.enc.sigma,
    ]);
  }

  const input = {
    params: [RID.toString(), `${N}`, `${T}`],
    self_idx: SELF_IDX.toString(),
    pub: pub.map(([x, y]) => [x.toString(), y.toString()]),
    Ci: Ci.map(([x, y]) => [x.toString(), y.toString()]),
    Ei: Ei.map(([x, y, sigma]) => [x.toString(), y.toString(), sigma.toString()]),
    a: a.map((v) => v.toString()),
    r: r.map((v) => v.toString()),
    shares: shares.map((v) => v.toString()),
  };

  return { input };
}

async function main() {
  await ensureSetup();

  const { input } = await generateHonestInstance();
  console.log("Generating Groth16 proof for honest Phase 4 inputs...");

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
  const vkey = JSON.parse(fs.readFileSync(VK_PATH, "utf8"));

  const verified = await snarkjs.groth16.verify(vkey, publicSignals, proof);
  assert.equal(verified, true, "Honest Phase 4 proof must verify");
  console.log("Honest Phase 4 proof verified.");

  // Flattened public input order: params[3], self_idx, pub[5][2], Ci[3][2], Ei[4][3].
  const tamperedSignals = [...publicSignals];
  const ci0xIndex = 3 + 1 + 10;
  tamperedSignals[ci0xIndex] = mod(BigInt(tamperedSignals[ci0xIndex]) + 1n, BN254_FIELD).toString();

  const tamperedVerified = await snarkjs.groth16.verify(vkey, tamperedSignals, proof);
  assert.equal(
    tamperedVerified,
    false,
    "Tampering with a public commitment coefficient must invalidate verification"
  );
  console.log("Tampered commitment correctly rejected at verification.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
