/**
 * chaum_pedersen.js — Fiat-Shamir Chaum-Pedersen DLEQ proof for BabyJubjub.
 *
 * Proves that the same discrete log s is used in:
 *   D     = s · G      (known from on-chain D_i = getShareCommitment)
 *   delta = s · C1     (partial decryption)
 *
 * Protocol:
 *   k    = deterministic per (participantIdx) for test reproducibility
 *   A    = k · G
 *   B    = k · C1
 *   e    = keccak256(G.x, G.y, C1.x, C1.y, Di.x, Di.y,
 *                   delta.x, delta.y, A.x, A.y, B.x, B.y) mod BJJ_ORDER
 *   z    = (k + e·s) mod BJJ_ORDER
 *
 * The challenge computation MUST match ThresholdDecrypt._verifyCPProof exactly.
 * Both use abi.encodePacked of the 12 coordinates in the same order.
 */

// Works both inside Hardhat (tests) and as a standalone Node.js process (node daemons).
let ethers;
try { ({ ethers } = require("hardhat")); } catch { ethers = require("ethers"); }
const { mod } = require("./elgamal");

const BJJ_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// Generator Base8 (same as BabyJubjub.sol constants)
const GX = 5299619240641551281634865583518297030282874472190772894086521144482721001553n;
const GY = 16950150798460657717958625567821834550301663161624707787222815936182638968203n;

// Normalise circomlibjs field element → BigInt
function toObj(babyjub, v) {
  return typeof v === "bigint" ? v : babyjub.F.toObject(v);
}

// Convert BigInt [x,y] → circomlibjs field element pair
function toFieldPt(babyjub, pt) {
  return [babyjub.F.e(pt[0]), babyjub.F.e(pt[1])];
}

/**
 * Compute the Fiat-Shamir challenge e.
 * Must match abi.encodePacked order in ThresholdDecrypt._verifyCPProof.
 */
function computeChallenge(G_pt, C1, Di, delta, A, B) {
  const encoded = ethers.solidityPacked(
    [
      "uint256", "uint256",   // G
      "uint256", "uint256",   // C1
      "uint256", "uint256",   // Di
      "uint256", "uint256",   // delta
      "uint256", "uint256",   // A
      "uint256", "uint256",   // B
    ],
    [
      G_pt[0], G_pt[1],
      C1[0],   C1[1],
      Di[0],   Di[1],
      delta[0], delta[1],
      A[0],    A[1],
      B[0],    B[1],
    ]
  );
  return mod(BigInt(ethers.keccak256(encoded)), BJJ_ORDER);
}

/**
 * Generate a Chaum-Pedersen DLEQ proof.
 *
 * @param {object}   babyjub        circomlibjs babyjub instance
 * @param {bigint}   s              secret share (aggregate, mod BJJ_ORDER)
 * @param {bigint[]} C1             ciphertext ephemeral key [C1x, C1y] as BigInts
 * @param {bigint[]} Di             on-chain D_i = s · G  [Dx, Dy] as BigInts
 * @param {number}   participantIdx 1-indexed participant index (used to derive k)
 * @returns {{ delta, A, B, z, e }}  all as BigInt pairs / scalars
 */
async function prove(babyjub, s, C1, Di, participantIdx) {
  const G = [GX, GY];

  // Deterministic k per participant — different for each to avoid leaking s.
  // (Use cryptographically random k in production.)
  const k = mod(
    12345678901234567890n + BigInt(participantIdx) * 98765432109876543n,
    BJJ_ORDER
  );

  const C1Field = toFieldPt(babyjub, C1);
  const GField  = babyjub.Base8;

  // A = k · G,  B = k · C1
  const Apt = babyjub.mulPointEscalar(GField, k);
  const Bpt = babyjub.mulPointEscalar(C1Field, k);
  const A   = [toObj(babyjub, Apt[0]), toObj(babyjub, Apt[1])];
  const B   = [toObj(babyjub, Bpt[0]), toObj(babyjub, Bpt[1])];

  // delta = s · C1
  const deltaPt = babyjub.mulPointEscalar(C1Field, s);
  const delta   = [toObj(babyjub, deltaPt[0]), toObj(babyjub, deltaPt[1])];

  // e = H(G, C1, Di, delta, A, B) mod BJJ_ORDER
  const e = computeChallenge(G, C1, Di, delta, A, B);

  // z = k + e·s  (mod BJJ_ORDER)
  const z = mod(k + e * s, BJJ_ORDER);

  return { delta, A, B, z, e };
}

module.exports = { prove, computeChallenge, BJJ_ORDER };
