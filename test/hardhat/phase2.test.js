/**
 * phase2.test.js — Acceptance tests for Phase II (Chunks 7 & 8)
 *
 * Tests DKGCoordinator Chunk 7 additions:
 *   [C7-1] participantIndex is assigned in computeParticipants
 *   [C7-2] D_i = Σ_k i^k · C_agg(k) is computed in computePublicKey
 *   [C7-3] getShareCommitment returns the real D_i (not placeholder)
 *
 * Tests ThresholdDecrypt (Chunk 8):
 *   - registerCiphertext stores ciphertext and only works after round is Done
 *   - submitPartialDecryption validates CP proof and rejects bad proofs
 *   - completeDecryption recovers the original message via Lagrange interpolation
 *
 * Mock strategy (standing in for Chunk 5):
 *   MockVerifier accepts all proofs; commitments come from dkg_fixture.js.
 *   Recovery seam: replace MockVerifier → real Groth16 verifier + real proofs.
 */

const { expect }     = require("chai");
const { ethers }     = require("hardhat");
const { mine }       = require("@nomicfoundation/hardhat-network-helpers");
const { buildFixture, BJJ_ORDER, evalPoly } = require("../../lib/dkg_fixture");
const { prove }      = require("../../lib/chaum_pedersen");
const { mod }        = require("../../lib/elgamal");

// ── Shared zero proof (MockVerifier accepts everything) ──────────────────────

const ZERO_PROOF = {
  pA:  [0n, 0n],
  pB:  [[0n, 0n], [0n, 0n]],
  pC:  [0n, 0n],
  pub: Array(32).fill(0n),
};

// ── Deploy helper ─────────────────────────────────────────────────────────────

async function deployAll() {
  const MockVerifier    = await ethers.getContractFactory("MockVerifier");
  const mockVerifier    = await MockVerifier.deploy();

  const DKGCoordinator  = await ethers.getContractFactory("DKGCoordinator");
  const coordinator     = await DKGCoordinator.deploy(await mockVerifier.getAddress());

  const ThresholdDecrypt = await ethers.getContractFactory("ThresholdDecrypt");
  const decrypt          = await ThresholdDecrypt.deploy(await coordinator.getAddress());

  return { mockVerifier, coordinator, decrypt };
}

// ── Full DKG helper ───────────────────────────────────────────────────────────
//
// Runs phases 1-5 using mock contributions from dkg_fixture.
// Returns the rid and a mapping from each signer → its on-chain participant index.

async function runDKG({ coordinator, signers, fixture, t, n, phase2Blocks, phase4Blocks }) {
  const [org, ...nodes] = signers;

  // Phase 1
  const tx  = await coordinator.connect(org).initDKG(t, n, phase2Blocks, phase4Blocks, t);
  const rec = await tx.wait();
  const rid = rec.logs[0].args[0];

  // Phase 2 — all n nodes signal
  for (const node of nodes.slice(0, n)) {
    await coordinator.connect(node).signalReadiness(rid);
  }

  // Phase 3
  await mine(phase2Blocks + 1);
  await coordinator.computeParticipants(rid);

  // Read on-chain participant indices
  const idxOf = {};
  for (let l = 0; l < n; l++) {
    idxOf[nodes[l].address] = Number(
      await coordinator.participantIndex(rid, nodes[l].address)
    );
  }

  // Phase 4 — each node submits its fixture commitments (mock proof)
  for (let l = 0; l < n; l++) {
    const node = nodes[l];
    // commitments[l][k] is already [x, y] as BigInt
    const Ci = fixture.commitments[l].map(pt => [pt[0], pt[1]]);
    // Ei: n-1 dummy encrypted shares [[Rx, Ry, sigma], ...]  (not validated in Phase II)
    const Ei = Array.from({ length: n - 1 }, () => [0n, 1n, 0n]);

    await coordinator.connect(node).submitContribution(
      rid, Ci, Ei,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
    );
  }

  // Phase 5
  await mine(phase4Blocks + 1);
  await coordinator.computePublicKey(rid);

  return { rid, idxOf };
}

// ── ElGamal encryption (JS) ───────────────────────────────────────────────────

function encryptMessage(babyjub, M_pt, PK_pt, r_scalar) {
  // C1 = r · G
  const C1pt = babyjub.mulPointEscalar(babyjub.Base8, r_scalar);
  // C2 = M + r · PK
  const rPKpt = babyjub.mulPointEscalar(
    [babyjub.F.e(PK_pt[0]), babyjub.F.e(PK_pt[1])],
    r_scalar
  );
  const C2pt = babyjub.addPoint(
    [babyjub.F.e(M_pt[0]), babyjub.F.e(M_pt[1])],
    rPKpt
  );

  const toObj = (v) =>
    typeof v === "bigint" ? v : babyjub.F.toObject(v);

  return {
    C1: [toObj(C1pt[0]), toObj(C1pt[1])],
    C2: [toObj(C2pt[0]), toObj(C2pt[1])],
  };
}

// ─────────────────────────────────────────────────────────────────────────────

describe("Phase II — DKGCoordinator Chunk 7 + ThresholdDecrypt", function () {

  // These tests involve BabyJubjub scalar multiplications on-chain (many ModExp
  // precompile calls). Increase Mocha timeout to accommodate gas-heavy operations.
  this.timeout(300_000);

  let fixture;

  before(async function () {
    fixture = await buildFixture();
  });

  // ── [C7-1] participantIndex assignment ─────────────────────────────────────

  describe("[C7-1] participantIndex", function () {
    it("assigns non-zero 1-indexed value to each selected participant", async function () {
      const { coordinator } = await deployAll();
      const signers         = await ethers.getSigners();
      const { rid, idxOf }  = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      // All 5 nodes should have distinct indices in 1..5
      const indices = Object.values(idxOf);
      expect(indices).to.have.length(5);
      for (const idx of indices) {
        expect(idx).to.be.greaterThan(0);
        expect(idx).to.be.lessThanOrEqual(5);
      }
      expect(new Set(indices).size).to.equal(5); // all distinct
    });
  });

  // ── [C7-2] D_i computation in computePublicKey ─────────────────────────────

  describe("[C7-2] D_i computed in computePublicKey", function () {
    it("on-chain D_i matches JS-computed aggregate Feldman commitment", async function () {
      const { coordinator } = await deployAll();
      const signers         = await ethers.getSigners();
      const [, n1, n2, n3, n4, n5] = signers;
      const nodes           = [n1, n2, n3, n4, n5];

      const { rid, idxOf } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      // For each node, get on-chain D_i and compare with fixture Di[idx-1]
      for (let l = 0; l < 5; l++) {
        const addr       = nodes[l].address;
        const onchainIdx = idxOf[addr];

        // On-chain D_i (via getShareCommitment)
        const onchainDi  = await coordinator.getShareCommitment(rid, addr);

        // JS D_i: fixture.Di[onchainIdx - 1] (Di is indexed 0..4 for indices 1..5)
        const expectedDi = fixture.Di[onchainIdx - 1];

        expect(onchainDi[0]).to.equal(expectedDi[0],
          `D_${onchainIdx}.x mismatch for node ${l}`);
        expect(onchainDi[1]).to.equal(expectedDi[1],
          `D_${onchainIdx}.y mismatch for node ${l}`);
      }
    });

    it("on-chain PK matches JS-computed aggregate key", async function () {
      const { coordinator } = await deployAll();
      const signers         = await ethers.getSigners();

      const { rid } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      const onchainPK = await coordinator.getPublicKey(rid);
      expect(onchainPK[0]).to.equal(fixture.pk[0], "PK.x mismatch");
      expect(onchainPK[1]).to.equal(fixture.pk[1], "PK.y mismatch");
    });
  });

  // ── ThresholdDecrypt — registerCiphertext ──────────────────────────────────

  describe("registerCiphertext", function () {
    it("rejects if round not Done", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers = await ethers.getSigners();
      const [org, n1, n2, n3] = signers;

      // Only start phase 1-2 — don't call computePublicKey
      const tx  = await coordinator.connect(org).initDKG(2, 3, 5, 20, 2);
      const rec = await tx.wait();
      const rid = rec.logs[0].args[0];

      await expect(
        decrypt.registerCiphertext(rid, [0n, 1n], [0n, 1n])
      ).to.be.reverted;
    });

    it("succeeds after round is Done and returns a ctxtId", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers = await ethers.getSigners();

      const { rid } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      const tx  = await decrypt.registerCiphertext(rid, [1n, 2n], [3n, 4n]);
      const rec = await tx.wait();
      const evt = rec.logs.find(l => l.fragment?.name === "CiphertextRegistered");
      expect(evt).to.not.be.undefined;
      expect(evt.args[1]).to.equal(0n); // first ctxtId = 0
    });
  });

  // ── ThresholdDecrypt — CP proof rejection ──────────────────────────────────

  describe("submitPartialDecryption — CP proof validation", function () {
    it("rejects non-participant", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers  = await ethers.getSigners();
      const outsider = signers[signers.length - 1];

      const { rid } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      const tx  = await decrypt.registerCiphertext(rid, [1n, 2n], [3n, 4n]);
      const rec = await tx.wait();
      const ctxtId = rec.logs[0].args[1];

      await expect(
        decrypt.connect(outsider).submitPartialDecryption(
          rid, ctxtId, [0n, 1n], [0n, 1n], [0n, 1n], 0n, 1n
        )
      ).to.be.revertedWith("Not a participant");
    });

    it("rejects a tampered CP response", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers = await ethers.getSigners();
      const [, n1, n2, n3, n4, n5] = signers;
      const nodes   = [n1, n2, n3, n4, n5];

      const { rid, idxOf } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      // Register a valid ciphertext
      const { babyjub } = fixture;
      const r_scalar = 42n;
      const M_scalar = 99n;
      const Mpt      = babyjub.mulPointEscalar(babyjub.Base8, M_scalar);
      const M        = [babyjub.F.toObject(Mpt[0]), babyjub.F.toObject(Mpt[1])];
      const { C1, C2 } = encryptMessage(babyjub, M, fixture.pk, r_scalar);

      const ctxTx  = await decrypt.registerCiphertext(rid, C1, C2);
      const ctxRec = await ctxTx.wait();
      const ctxtId = ctxRec.logs[0].args[1];

      // Pick participant 0
      const node  = nodes[0];
      const idx   = idxOf[node.address];
      const s     = fixture.aggShares[idx - 1];
      const Di    = fixture.Di[idx - 1];

      // Generate valid proof
      const { delta, A, B, z } = await prove(babyjub, s, C1, Di, idx);

      // Tamper with z
      const badZ = mod(z + 1n, BJJ_ORDER);

      await expect(
        decrypt.connect(node).submitPartialDecryption(
          rid, ctxtId, delta, A, B, badZ, idx
        )
      ).to.be.revertedWith("Invalid CP proof");
    });
  });

  // ── Full decryption round-trip ─────────────────────────────────────────────

  describe("completeDecryption — full round-trip", function () {
    it("recovers the original message from t=3 partial decryptions", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers = await ethers.getSigners();
      const [, n1, n2, n3, n4, n5] = signers;
      const nodes   = [n1, n2, n3, n4, n5];

      const { rid, idxOf } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      const { babyjub } = fixture;

      // Choose a known message M = m_scalar · G
      const m_scalar = 12345n;
      const Mpt      = babyjub.mulPointEscalar(babyjub.Base8, m_scalar);
      const M        = [babyjub.F.toObject(Mpt[0]), babyjub.F.toObject(Mpt[1])];

      // Encrypt under the DKG public key
      const r_scalar   = 99999n;
      const { C1, C2 } = encryptMessage(babyjub, M, fixture.pk, r_scalar);

      // Register ciphertext
      const ctxTx  = await decrypt.registerCiphertext(rid, C1, C2);
      const ctxRec = await ctxTx.wait();
      const ctxtId = ctxRec.logs[0].args[1];

      // Choose t=3 participants (the first 3 nodes)
      const chosen = nodes.slice(0, 3);
      const chosenIndices = [];

      for (const node of chosen) {
        const idx = idxOf[node.address];
        chosenIndices.push(idx);

        // Aggregate share at this participant's on-chain evaluation index
        const s  = fixture.aggShares[idx - 1];
        const Di = fixture.Di[idx - 1];

        // Generate Chaum-Pedersen proof
        const { delta, A, B, z } = await prove(babyjub, s, C1, Di, idx);

        await decrypt.connect(node).submitPartialDecryption(
          rid, ctxtId, delta, A, B, z, idx
        );
      }

      // Combine and verify
      const completeTx  = await decrypt.completeDecryption(rid, ctxtId, chosenIndices);
      const completeRec = await completeTx.wait();
      const evt         = completeRec.logs.find(l => l.fragment?.name === "DecryptionComplete");
      expect(evt).to.not.be.undefined;

      const recoveredM = await decrypt.getRecoveredMessage(rid, ctxtId);
      expect(recoveredM[0]).to.equal(M[0], "Recovered M.x should match original");
      expect(recoveredM[1]).to.equal(M[1], "Recovered M.y should match original");
    });

    it("produces the same result with a different subset of t participants", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers = await ethers.getSigners();
      const [, n1, n2, n3, n4, n5] = signers;
      const nodes   = [n1, n2, n3, n4, n5];

      const { rid, idxOf } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      const { babyjub } = fixture;

      const m_scalar   = 77777n;
      const Mpt        = babyjub.mulPointEscalar(babyjub.Base8, m_scalar);
      const M          = [babyjub.F.toObject(Mpt[0]), babyjub.F.toObject(Mpt[1])];
      const { C1, C2 } = encryptMessage(babyjub, M, fixture.pk, 55555n);

      const ctxTx  = await decrypt.registerCiphertext(rid, C1, C2);
      const ctxRec = await ctxTx.wait();
      const ctxtId = ctxRec.logs[0].args[1];

      // Use nodes 1, 3, 5 (indices-by-position, not on-chain index)
      const chosen = [nodes[1], nodes[3], nodes[4]];
      const chosenIndices = [];

      for (const node of chosen) {
        const idx = idxOf[node.address];
        chosenIndices.push(idx);
        const s  = fixture.aggShares[idx - 1];
        const Di = fixture.Di[idx - 1];
        const { delta, A, B, z } = await prove(babyjub, s, C1, Di, idx);
        await decrypt.connect(node).submitPartialDecryption(
          rid, ctxtId, delta, A, B, z, idx
        );
      }

      await decrypt.completeDecryption(rid, ctxtId, chosenIndices);

      const recoveredM = await decrypt.getRecoveredMessage(rid, ctxtId);
      expect(recoveredM[0]).to.equal(M[0]);
      expect(recoveredM[1]).to.equal(M[1]);
    });

    it("rejects completeDecryption when a partial is missing", async function () {
      const { coordinator, decrypt } = await deployAll();
      const signers = await ethers.getSigners();
      const [, n1, n2, n3, n4, n5] = signers;
      const nodes   = [n1, n2, n3, n4, n5];

      const { rid, idxOf } = await runDKG({
        coordinator, signers, fixture,
        t: 3, n: 5, phase2Blocks: 10, phase4Blocks: 30,
      });

      const { babyjub } = fixture;
      const { C1, C2 } = encryptMessage(babyjub, [1n, 0n], fixture.pk, 111n);

      // Register — note (1, 0) is not a valid point, just need something non-zero
      // Use a real point instead: G itself as M
      const Mpt        = babyjub.mulPointEscalar(babyjub.Base8, 1n);
      const M          = [babyjub.F.toObject(Mpt[0]), babyjub.F.toObject(Mpt[1])];
      const { C1: C1v, C2: C2v } = encryptMessage(babyjub, M, fixture.pk, 333n);

      const ctxTx  = await decrypt.registerCiphertext(rid, C1v, C2v);
      const ctxRec = await ctxTx.wait();
      const ctxtId = ctxRec.logs[0].args[1];

      // Only submit 2 of 3 needed partials
      const chosen = nodes.slice(0, 2);
      const chosenIndices = [];

      for (const node of chosen) {
        const idx = idxOf[node.address];
        chosenIndices.push(idx);
        const s  = fixture.aggShares[idx - 1];
        const Di = fixture.Di[idx - 1];
        const { delta, A, B, z } = await prove(babyjub, s, C1v, Di, idx);
        await decrypt.connect(node).submitPartialDecryption(
          rid, ctxtId, delta, A, B, z, idx
        );
      }

      // Try to complete with 3 indices but only 2 submitted
      const missingIdx = idxOf[nodes[2].address];
      await expect(
        decrypt.completeDecryption(rid, ctxtId, [...chosenIndices, missingIdx])
      ).to.be.revertedWith("Missing partial decryption");
    });
  });
});
