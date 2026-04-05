const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { buildBabyjub, buildPoseidon } = require("circomlibjs");

const EXPECTED_SUBGROUP_ORDER_HEX =
  "0x060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f1";
const EXPECTED_BASE_FIELD_HEX =
  "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

function toHex(value) {
  return `0x${value.toString(16).padStart(64, "0")}`;
}

function mod(value, modulus) {
  const result = value % modulus;
  return result >= 0n ? result : result + modulus;
}

function modPow(base, exponent, modulus) {
  let result = 1n;
  let x = mod(base, modulus);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = mod(result * x, modulus);
    x = mod(x * x, modulus);
    e >>= 1n;
  }
  return result;
}

function modInverse(value, modulus) {
  let t = 0n;
  let newT = 1n;
  let r = modulus;
  let newR = mod(value, modulus);

  while (newR !== 0n) {
    const quotient = r / newR;
    [t, newT] = [newT, t - quotient * newT];
    [r, newR] = [newR, r - quotient * newR];
  }

  assert.equal(r, 1n, "value must be invertible modulo the subgroup order");
  return mod(t, modulus);
}

function randomScalar(modulus) {
  while (true) {
    const candidate = BigInt(`0x${crypto.randomBytes(32).toString("hex")}`);
    if (candidate < modulus) return candidate;
  }
}

function evaluatePolynomial(coefficients, x, modulus) {
  let acc = 0n;
  for (let i = coefficients.length - 1; i >= 0; i -= 1) {
    acc = mod(acc * x + coefficients[i], modulus);
  }
  return acc;
}

function reconstructSecret(shares, modulus) {
  let secret = 0n;

  for (let i = 0; i < shares.length; i += 1) {
    const { x: xi, y: yi } = shares[i];
    let numerator = 1n;
    let denominator = 1n;

    for (let j = 0; j < shares.length; j += 1) {
      if (i === j) continue;
      const xj = shares[j].x;
      numerator = mod(numerator * -xj, modulus);
      denominator = mod(denominator * (xi - xj), modulus);
    }

    const lambda = mod(numerator * modInverse(denominator, modulus), modulus);
    secret = mod(secret + yi * lambda, modulus);
  }

  return secret;
}

function combinations(values, size) {
  const result = [];

  function visit(start, current) {
    if (current.length === size) {
      result.push([...current]);
      return;
    }

    for (let i = start; i < values.length; i += 1) {
      current.push(values[i]);
      visit(i + 1, current);
      current.pop();
    }
  }

  visit(0, []);
  return result;
}

async function testBabyJubjubPrimitives() {
  const babyjub = await buildBabyjub();
  const poseidon = await buildPoseidon();

  const subgroupOrderHex = toHex(babyjub.subOrder);
  const baseFieldHex = toHex(babyjub.F.p);

  console.log(`babyjub.subOrder = ${subgroupOrderHex}`);
  console.log(`babyjub.F.p      = ${baseFieldHex}`);

  assert.equal(subgroupOrderHex, EXPECTED_SUBGROUP_ORDER_HEX);
  assert.equal(baseFieldHex, EXPECTED_BASE_FIELD_HEX);
  assert.notEqual(babyjub.subOrder, babyjub.F.p, "base field must differ from subgroup order");

  const sk = 123456789n;
  const tweak = 987654321n;

  const pk = babyjub.mulPointEscalar(babyjub.Base8, sk);
  assert.equal(babyjub.inCurve(pk), true, "public key must lie on BabyJubjub");

  const tweakPoint = babyjub.mulPointEscalar(babyjub.Base8, tweak);
  const sumPoint = babyjub.addPoint(pk, tweakPoint);

  const poseidonHash = poseidon([
    babyjub.F.toObject(sumPoint[0]),
    babyjub.F.toObject(sumPoint[1]),
  ]);
  const derivedScalar = mod(poseidon.F.toObject(poseidonHash), babyjub.subOrder);

  assert.equal(typeof derivedScalar, "bigint");
  assert.ok(derivedScalar >= 0n && derivedScalar < babyjub.subOrder);
}

async function testShamirSecretSharing() {
  const babyjub = await buildBabyjub();
  const modulus = babyjub.subOrder;
  const threshold = 3;
  const participantCount = 5;
  const deterministicSecret = 12345678901234567890n;
  const deterministicCoefficients = [
    deterministicSecret,
    98765432109876543210n,
    11111111111111111111n,
  ].map((value) => mod(value, modulus));

  console.log(`Shamir arithmetic modulus = ${toHex(modulus)}`);

  const deterministicShares = [];
  for (let x = 1n; x <= BigInt(participantCount); x += 1n) {
    deterministicShares.push({
      x,
      y: evaluatePolynomial(deterministicCoefficients, x, modulus),
    });
  }

  const subsets = combinations(deterministicShares, threshold);
  for (const subset of subsets) {
    const recovered = reconstructSecret(subset, modulus);
    assert.equal(
      recovered,
      deterministicSecret,
      "every threshold-sized subset must reconstruct the original secret modulo subOrder"
    );
  }

  for (let round = 0; round < 5; round += 1) {
    const secret = randomScalar(modulus);
    const coefficients = [secret];

    for (let i = 1; i < threshold; i += 1) {
      coefficients.push(randomScalar(modulus));
    }

    const shares = [];
    for (let x = 1n; x <= BigInt(participantCount); x += 1n) {
      shares.push({
        x,
        y: evaluatePolynomial(coefficients, x, modulus),
      });
    }

    const recovered = reconstructSecret(shares.slice(0, threshold), modulus);

    assert.equal(
      recovered,
      secret,
      `round ${round}: Lagrange interpolation should recover f(0) modulo subOrder`
    );

    for (const share of shares) {
      assert.equal(
        share.y,
        evaluatePolynomial(coefficients, share.x, modulus),
        "share evaluation must stay in the subgroup field"
      );
    }
  }
}

async function main() {
  await testBabyJubjubPrimitives();
  console.log("BabyJubjub primitive checks passed.");

  await testShamirSecretSharing();
  console.log("Shamir secret sharing checks passed.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
