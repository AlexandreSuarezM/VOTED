// Acceptance tests for DKGCoordinator.sol — Chunk 6
//
// Verifies all six Chunk 6 fixes:
//   [C6-1] Duplicate signalReadiness is rejected
//   [C6-2] Non-participants are rejected in submitContribution
//   [C6-3] Phase 4 window starts when computeParticipants is called, not at initDKG
//   [C6-4] Wrong commitment count is rejected
//   [C6-5] Insufficient contributions cause computePublicKey to revert
//   [C6-6] Commitments are stored as typed uint256[2][] points (verified via getter)
//
// Happy-path test covers the full 5-phase DKG flow with a mock verifier.

const { expect }      = require("chai");
const { ethers }      = require("hardhat");
const { mine, time }  = require("@nomicfoundation/hardhat-network-helpers");

// ── helpers ──────────────────────────────────────────────────────────────────

const ZERO_PROOF = {
  pA:  [0n, 0n],
  pB:  [[0n, 0n], [0n, 0n]],
  pC:  [0n, 0n],
  pub: Array(32).fill(0n),
};

// A valid-looking BabyJubjub point (Base8 from circomlib)
const BASE8X = 5299619240641551281634865583518297030282874472190772894086521144482721001553n;
const BASE8Y = 16950150798460657717958625567821834550301663161624707787222815936182638968203n;

function fakeCommitments(t) {
  // Return t BabyJubjub points (using Base8 for all — not a real polynomial, just type-correct)
  return Array.from({ length: t }, () => [BASE8X, BASE8Y]);
}

function fakeEncryptedShares(nMinus1) {
  return Array.from({ length: nMinus1 }, () => [BASE8X, BASE8Y, 42n]);
}

// ── fixtures ──────────────────────────────────────────────────────────────────

async function deployFixture() {
  const signers  = await ethers.getSigners();
  const [org, n1, n2, n3, n4, n5, n6, outsider] = signers;

  const MockVerifier   = await ethers.getContractFactory("MockVerifier");
  const mockVerifier   = await MockVerifier.deploy();

  const DKGCoordinator = await ethers.getContractFactory("DKGCoordinator");
  const coordinator    = await DKGCoordinator.deploy(await mockVerifier.getAddress());

  return { coordinator, mockVerifier, org, n1, n2, n3, n4, n5, n6, outsider };
}

// Initialise a round and complete phase 2 (show of hands), returning rid + nodes
async function initAndSignal({ coordinator, org, nodes, t, n, phase2Blocks = 10, phase4Blocks = 20, minC }) {
  const tx  = await coordinator.connect(org).initDKG(t, n, phase2Blocks, phase4Blocks, minC ?? t);
  const rec = await tx.wait();
  const rid = rec.logs[0].args[0]; // RoundInitiated event, first arg

  for (const node of nodes) {
    await coordinator.connect(node).signalReadiness(rid);
  }
  return rid;
}

// ── tests ─────────────────────────────────────────────────────────────────────

describe("DKGCoordinator", function () {

  // ── [C6-1] Duplicate signaling ─────────────────────────────────────────────
  describe("[C6-1] duplicate signalReadiness", function () {
    it("rejects second call from same address", async function () {
      const { coordinator, org, n1 } = await deployFixture();
      const tx  = await coordinator.connect(org).initDKG(2, 2, 50, 50, 2);
      const rec = await tx.wait();
      const rid = rec.logs[0].args[0];

      await coordinator.connect(n1).signalReadiness(rid);
      await expect(
        coordinator.connect(n1).signalReadiness(rid)
      ).to.be.revertedWith("Already signaled");
    });
  });

  // ── [C6-2] Non-participant submission ──────────────────────────────────────
  describe("[C6-2] non-participant submitContribution", function () {
    it("rejects submission from address not in the selected set", async function () {
      const { coordinator, org, n1, n2, n3, outsider } = await deployFixture();
      const nodes = [n1, n2, n3];
      const rid   = await initAndSignal({ coordinator, org, nodes, t: 2, n: 2, phase2Blocks: 5, phase4Blocks: 20 });

      // Advance past phase 2 window
      await mine(6);
      await coordinator.computeParticipants(rid);

      await expect(
        coordinator.connect(outsider).submitContribution(
          rid,
          fakeCommitments(2),
          fakeEncryptedShares(1),
          ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
        )
      ).to.be.revertedWith("Not a participant");
    });
  });

  // ── [C6-3] Phase 4 window timing ───────────────────────────────────────────
  describe("[C6-3] phase4EndBlock set at computeParticipants", function () {
    it("phase4EndBlock is 0 after initDKG and non-zero after computeParticipants", async function () {
      const { coordinator, org, n1, n2 } = await deployFixture();
      const nodes = [n1, n2];
      const rid   = await initAndSignal({ coordinator, org, nodes, t: 2, n: 2, phase2Blocks: 5, phase4Blocks: 20 });

      // Before computeParticipants: phase4EndBlock should be 0
      let params = await coordinator.getRoundParams(rid);
      expect(params.phase4EndBlock).to.equal(0n);

      await mine(6); // close phase 2
      const tx    = await coordinator.computeParticipants(rid);
      const block = (await tx.getBlock()).number;

      params = await coordinator.getRoundParams(rid);
      expect(params.phase4EndBlock).to.equal(BigInt(block) + 20n);
    });

    it("submission after phase4EndBlock is rejected", async function () {
      const { coordinator, org, n1, n2 } = await deployFixture();
      const nodes = [n1, n2];
      const rid   = await initAndSignal({ coordinator, org, nodes, t: 2, n: 2, phase2Blocks: 5, phase4Blocks: 3 });

      await mine(6);
      await coordinator.computeParticipants(rid);

      // Advance past the short phase 4 window
      await mine(4);

      const params = await coordinator.getRoundParams(rid);
      const contributors = await coordinator.getContributors(rid);
      // Find a participant
      const allCands = await coordinator.getCandidates(rid);
      const participant = await ethers.getSigner(allCands[0]);

      await expect(
        coordinator.connect(participant).submitContribution(
          rid,
          fakeCommitments(2),
          fakeEncryptedShares(1),
          ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
        )
      ).to.be.revertedWith("Phase 4 window closed");
    });
  });

  // ── [C6-4] Wrong commitment count ─────────────────────────────────────────
  describe("[C6-4] commitment count validation", function () {
    it("rejects Ci with wrong length", async function () {
      const { coordinator, org, n1, n2, n3 } = await deployFixture();
      const t = 2, n = 2;
      const nodes = [n1, n2, n3];
      const rid   = await initAndSignal({ coordinator, org, nodes, t, n, phase2Blocks: 5, phase4Blocks: 20 });

      await mine(6);
      await coordinator.computeParticipants(rid);

      const allCands   = await coordinator.getCandidates(rid);
      const participant = await ethers.getSigner(allCands[0]);

      // Pass t+1 commitments instead of t
      await expect(
        coordinator.connect(participant).submitContribution(
          rid,
          fakeCommitments(t + 1), // wrong: should be t=2
          fakeEncryptedShares(n - 1),
          ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
        )
      ).to.be.revertedWith("Wrong commitment count");
    });
  });

  // ── [C6-5] Insufficient contributions ─────────────────────────────────────
  describe("[C6-5] minContributions enforcement", function () {
    it("computePublicKey reverts if not enough contributions", async function () {
      const { coordinator, org, n1, n2, n3 } = await deployFixture();
      // Require 3 contributions but only 2 nodes will contribute
      const rid = await initAndSignal({
        coordinator, org,
        nodes: [n1, n2, n3],
        t: 2, n: 3,
        phase2Blocks: 5, phase4Blocks: 30,
        minC: 3,
      });

      await mine(6);
      await coordinator.computeParticipants(rid);

      const allCands = await coordinator.getCandidates(rid);
      // Only submit from first 2 of the 3 selected participants
      for (let i = 0; i < 2; i++) {
        const p = await ethers.getSigner(allCands[i]);
        await coordinator.connect(p).submitContribution(
          rid,
          fakeCommitments(2),
          fakeEncryptedShares(2),
          ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
        );
      }

      await mine(31); // close phase 4

      await expect(
        coordinator.computePublicKey(rid)
      ).to.be.revertedWith("Insufficient contributions");
    });
  });

  // ── [C6-6] Typed commitment storage ────────────────────────────────────────
  describe("[C6-6] typed uint256[2][] commitment storage", function () {
    it("stores commitments retrievable as uint256[2][] points", async function () {
      const { coordinator, org, n1, n2 } = await deployFixture();
      const t = 2, n = 2;
      const nodes = [n1, n2];
      const rid   = await initAndSignal({ coordinator, org, nodes, t, n, phase2Blocks: 5, phase4Blocks: 20 });

      await mine(6);
      await coordinator.computeParticipants(rid);

      const allCands    = await coordinator.getCandidates(rid);
      const participant = await ethers.getSigner(allCands[0]);
      const ci          = fakeCommitments(t);

      await coordinator.connect(participant).submitContribution(
        rid, ci, fakeEncryptedShares(n - 1),
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
      );

      const stored = await coordinator.getCommitments(rid, allCands[0]);
      expect(stored.length).to.equal(t);
      expect(stored[0][0]).to.equal(BASE8X);
      expect(stored[0][1]).to.equal(BASE8Y);
    });
  });

  // ── Happy path: full 5-phase DKG flow ────────────────────────────────────
  describe("full DKG flow (n=3, t=2)", function () {
    it("completes all phases and emits PublicKeyComputed", async function () {
      const { coordinator, org, n1, n2, n3 } = await deployFixture();
      const t = 2, n = 3;
      const nodes = [n1, n2, n3];

      // Phase 1
      const tx  = await coordinator.connect(org).initDKG(t, n, 10, 30, t);
      const rec = await tx.wait();
      const rid = rec.logs[0].args[0];
      expect(await coordinator.getPhase(rid)).to.equal(1); // ShowOfHands

      // Phase 2
      for (const node of nodes) {
        await coordinator.connect(node).signalReadiness(rid);
      }

      // Phase 3
      await mine(11);
      await coordinator.computeParticipants(rid);
      expect(await coordinator.getPhase(rid)).to.equal(2); // MainDKG

      const selected = await coordinator.getCandidates(rid);

      // Phase 4 — all 3 participants submit
      for (let i = 0; i < n; i++) {
        const p = await ethers.getSigner(selected[i]);
        await coordinator.connect(p).submitContribution(
          rid,
          fakeCommitments(t),
          fakeEncryptedShares(n - 1),
          ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
        );
      }
      expect((await coordinator.getContributors(rid)).length).to.equal(n);

      // Phase 5
      await mine(31);
      // Verify PublicKeyComputed is emitted with the correct rid
      const pkTx  = await coordinator.computePublicKey(rid);
      const pkRec = await pkTx.wait();
      const pkEvt = pkRec.logs.find(l => l.fragment?.name === "PublicKeyComputed");
      expect(pkEvt).to.not.be.undefined;
      expect(pkEvt.args[0]).to.equal(rid);

      expect(await coordinator.getPhase(rid)).to.equal(3); // Done
    });
  });

  // ── Invalid proof ─────────────────────────────────────────────────────────
  describe("ZK proof rejection", function () {
    it("rejects contribution when verifier returns false", async function () {
      const { coordinator, mockVerifier, org, n1, n2 } = await deployFixture();
      const t = 2, n = 2;
      const nodes = [n1, n2];
      const rid   = await initAndSignal({ coordinator, org, nodes, t, n, phase2Blocks: 5, phase4Blocks: 20 });

      await mine(6);
      await coordinator.computeParticipants(rid);

      // Make verifier reject
      await mockVerifier.setAccept(false);

      const allCands    = await coordinator.getCandidates(rid);
      const participant = await ethers.getSigner(allCands[0]);

      await expect(
        coordinator.connect(participant).submitContribution(
          rid, fakeCommitments(t), fakeEncryptedShares(n - 1),
          ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
        )
      ).to.be.revertedWith("Invalid ZK proof");
    });
  });

  // ── Abort path ────────────────────────────────────────────────────────────
  describe("abort on insufficient candidates", function () {
    it("emits RoundAborted when fewer than n candidates signal", async function () {
      const { coordinator, org, n1 } = await deployFixture();

      // Require n=3 but only 1 signals
      const tx  = await coordinator.connect(org).initDKG(2, 3, 5, 20, 2);
      const rec = await tx.wait();
      const rid = rec.logs[0].args[0];

      await coordinator.connect(n1).signalReadiness(rid);
      await mine(6);

      await expect(coordinator.computeParticipants(rid))
        .to.emit(coordinator, "RoundAborted")
        .withArgs(rid, "Insufficient candidates");

      expect(await coordinator.getPhase(rid)).to.equal(4); // Aborted
    });
  });

});
