const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { buildBabyjub, buildPoseidon } = require("circomlibjs");

const ROOT = path.resolve(__dirname, "..");
const BUILD_DIR = path.join(ROOT, "build", "circuits");
const SYM_PATH = path.join(BUILD_DIR, "test_scalar_mul.sym");
const WASM_DIR = path.join(BUILD_DIR, "test_scalar_mul_js");
const WASM_PATH = path.join(WASM_DIR, "test_scalar_mul.wasm");
const WITNESS_CALCULATOR_PATH = path.join(WASM_DIR, "witness_calculator.js");

function parseSymFile(symContents) {
  const indexes = {};
  for (const line of symContents.trim().split(/\r?\n/)) {
    const [witnessIndex, , , signalName] = line.split(",");
    if (!signalName.startsWith("main.")) continue;
    indexes[signalName] = Number(witnessIndex);
  }
  return indexes;
}

async function calculateWitness(input) {
  const wasmBuffer = fs.readFileSync(WASM_PATH);
  const builder = require(WITNESS_CALCULATOR_PATH);
  const witnessCalculator = await builder(wasmBuffer);
  return witnessCalculator.calculateWitness(input, false);
}

async function main() {
  assert.equal(fs.existsSync(SYM_PATH), true, "compiled symbol file must exist before witness checks run");
  assert.equal(fs.existsSync(WASM_PATH), true, "compiled wasm must exist before witness checks run");

  const babyjub = await buildBabyjub();
  const poseidon = await buildPoseidon();
  const sym = parseSymFile(fs.readFileSync(SYM_PATH, "utf8"));

  const scalarG = 123456789n;
  const scalarAny = 2n;
  const base8 = [
    babyjub.F.toObject(babyjub.Base8[0]),
    babyjub.F.toObject(babyjub.Base8[1]),
  ];

  const scalarGPoint = babyjub.mulPointEscalar(babyjub.Base8, scalarG);
  const scalarAnyPoint = babyjub.mulPointEscalar(babyjub.Base8, scalarAny);
  const sumPoint = babyjub.addPoint(babyjub.Base8, babyjub.Base8);
  const hash2 = poseidon([
    babyjub.F.toObject(sumPoint[0]),
    babyjub.F.toObject(sumPoint[1]),
  ]);
  const hash4 = poseidon([
    base8[0],
    base8[1],
    babyjub.F.toObject(sumPoint[0]),
    babyjub.F.toObject(sumPoint[1]),
  ]);

  const witness = await calculateWitness({
    scalarG: scalarG.toString(),
    scalarAny: scalarAny.toString(),
    Qx: base8[0].toString(),
    Qy: base8[1].toString(),
  });

  const read = (signalName) => witness[sym[`main.${signalName}`]];

  assert.equal(
    read("scalarGPx"),
    babyjub.F.toObject(scalarGPoint[0]),
    "ScalarMulG must match JS scalar multiplication on Base8"
  );
  assert.equal(
    read("scalarGPy"),
    babyjub.F.toObject(scalarGPoint[1]),
    "ScalarMulG must match JS scalar multiplication on Base8"
  );
  assert.equal(
    read("scalarAnyPx"),
    babyjub.F.toObject(scalarAnyPoint[0]),
    "ScalarMulAny must match JS scalar multiplication on an arbitrary point"
  );
  assert.equal(
    read("scalarAnyPy"),
    babyjub.F.toObject(scalarAnyPoint[1]),
    "ScalarMulAny must match JS scalar multiplication on an arbitrary point"
  );
  assert.equal(
    read("sumPx"),
    babyjub.F.toObject(sumPoint[0]),
    "PointAdd must match JS point addition"
  );
  assert.equal(
    read("sumPy"),
    babyjub.F.toObject(sumPoint[1]),
    "PointAdd must match JS point addition"
  );
  assert.equal(
    read("hash2"),
    poseidon.F.toObject(hash2),
    "PoseidonHash2 must match the 2-input JS Poseidon result"
  );
  assert.equal(
    read("hash4"),
    poseidon.F.toObject(hash4),
    "PoseidonHash4 must match the 4-input JS Poseidon result"
  );

  assert.equal(
    read("scalarAnyPx"),
    read("sumPx"),
    "ScalarMulAny(2, G) must equal G + G on x"
  );
  assert.equal(
    read("scalarAnyPy"),
    read("sumPy"),
    "ScalarMulAny(2, G) must equal G + G on y"
  );

  console.log("Circom leaf subcircuit witness checks passed.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
