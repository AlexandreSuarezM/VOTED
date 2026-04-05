const assert = require("node:assert/strict");
const { buildBabyjub, buildPoseidon } = require("circomlibjs");

let cachedContextPromise;

function mod(value, modulus) {
  const result = value % modulus;
  return result >= 0n ? result : result + modulus;
}

async function getContext() {
  if (!cachedContextPromise) {
    cachedContextPromise = Promise.all([buildBabyjub(), buildPoseidon()]).then(
      ([babyjub, poseidon]) => ({ babyjub, poseidon })
    );
  }

  return cachedContextPromise;
}

function normalizePoint(babyjub, point) {
  assert.ok(Array.isArray(point) && point.length === 2, "pubJ must be a [x, y] point");
  return [
    typeof point[0] === "bigint" ? point[0] : babyjub.F.toObject(point[0]),
    typeof point[1] === "bigint" ? point[1] : babyjub.F.toObject(point[1]),
  ];
}

async function encryptShare(pubJ, share, r) {
  const { babyjub, poseidon } = await getContext();
  const subgroupOrder = babyjub.subOrder;
  const scalar = mod(r, subgroupOrder);
  const normalizedPubJ = normalizePoint(babyjub, pubJ);
  const normalizedShare = mod(share, subgroupOrder);

  assert.equal(
    babyjub.inCurve([
      babyjub.F.e(normalizedPubJ[0]),
      babyjub.F.e(normalizedPubJ[1]),
    ]),
    true,
    "pubJ must be a valid BabyJubjub point"
  );

  const RPoint = babyjub.mulPointEscalar(babyjub.Base8, scalar);
  const SPoint = babyjub.mulPointEscalar(
    [
      babyjub.F.e(normalizedPubJ[0]),
      babyjub.F.e(normalizedPubJ[1]),
    ],
    scalar
  );

  const R = normalizePoint(babyjub, RPoint);
  const S = normalizePoint(babyjub, SPoint);

  // pad is the raw BN254-field Poseidon output — NOT reduced mod subgroupOrder.
  // The circuit computes `sigma_out === share + h.out` in the native BN254 field,
  // so both sides must use the same field arithmetic (not subgroupOrder arithmetic).
  const fieldOrder = poseidon.F.p;
  const pad = poseidon.F.toObject(poseidon([S[0], S[1]]));
  const sigma = mod(normalizedShare + pad, fieldOrder);

  return {
    R,
    sigma,
    pad,
    sharedSecret: S,
    padInputs: "Poseidon(S.x, S.y)",
  };
}

async function decryptShare(skJ, R, sigma) {
  const { babyjub, poseidon } = await getContext();
  const subgroupOrder = babyjub.subOrder;
  const secretKey = mod(skJ, subgroupOrder);
  const normalizedR = normalizePoint(babyjub, R);
  const fieldOrder = poseidon.F.p;
  const normalizedSigma = mod(sigma, fieldOrder);

  assert.equal(
    babyjub.inCurve([
      babyjub.F.e(normalizedR[0]),
      babyjub.F.e(normalizedR[1]),
    ]),
    true,
    "R must be a valid BabyJubjub point"
  );

  const sharedSecretPoint = babyjub.mulPointEscalar(
    [
      babyjub.F.e(normalizedR[0]),
      babyjub.F.e(normalizedR[1]),
    ],
    secretKey
  );
  const sharedSecret = normalizePoint(babyjub, sharedSecretPoint);
  const pad = poseidon.F.toObject(poseidon([sharedSecret[0], sharedSecret[1]]));
  const share = mod(normalizedSigma - pad, fieldOrder);

  return {
    share,
    pad,
    sharedSecret,
    padInputs: "Poseidon(S.x, S.y)",
  };
}

module.exports = {
  decryptShare,
  encryptShare,
  getContext,
  mod,
};
