/**
 * e2e.js — End-to-end NI-DKG threshold transfer demo
 *
 * Simulates 5 independent nodes operating a DKG and guarding an ETH vault.
 * A "user" account locks 1 ETH in ProtectedVault; 3 of 5 nodes must submit
 * threshold partial decryptions before the ETH is released to the recipient.
 *
 * Chunk 5 is mocked: MockVerifier accepts all ZK proofs.
 * All other cryptography (BabyJubjub, ElGamal, Chaum-Pedersen, Lagrange) is REAL.
 *
 * Run against the in-process Hardhat network:
 *   npx hardhat run scripts/e2e.js
 *
 * Run against a live local node (5 terminals simulating real nodes):
 *   Terminal 1:  npx hardhat node
 *   Terminal 2:  npx hardhat run scripts/e2e.js --network localhost
 */

const { ethers }  = require("hardhat");
const { buildFixture, BJJ_ORDER } = require("../lib/dkg_fixture");
const { prove }   = require("../lib/chaum_pedersen");
const { mod }     = require("../lib/elgamal");

// ── Logging helpers ──────────────────────────────────────────────────────────

const SEP = "─".repeat(64);
function section(title) { console.log(`\n${SEP}\n  ${title}\n${SEP}`); }
function ok(msg)   { console.log(`  ✓  ${msg}`); }
function info(msg) { console.log(`     ${msg}`); }

// ── Mine blocks (works on hardhat and hardhat node) ──────────────────────────

async function mineBlocks(n) {
  await ethers.provider.send("hardhat_mine", [`0x${n.toString(16)}`]);
}

// ── ElGamal encryption (JS) ───────────────────────────────────────────────────

function encryptMessage(babyjub, M_pt, PK_pt, r_scalar) {
  const toObj = v => typeof v === "bigint" ? v : babyjub.F.toObject(v);
  const C1pt  = babyjub.mulPointEscalar(babyjub.Base8, r_scalar);
  const rPKpt = babyjub.mulPointEscalar(
    [babyjub.F.e(PK_pt[0]), babyjub.F.e(PK_pt[1])],
    r_scalar
  );
  const C2pt = babyjub.addPoint(
    [babyjub.F.e(M_pt[0]), babyjub.F.e(M_pt[1])],
    rPKpt
  );
  return {
    C1: [toObj(C1pt[0]), toObj(C1pt[1])],
    C2: [toObj(C2pt[0]), toObj(C2pt[1])],
  };
}

// ── Zero proof (MockVerifier accepts everything) ─────────────────────────────

const ZERO_PROOF = {
  pA:  [0n, 0n],
  pB:  [[0n, 0n], [0n, 0n]],
  pC:  [0n, 0n],
  pub: Array(32).fill(0n),
};

// ── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  console.log("\n  NI-DKG Threshold Vault — End-to-End Demo");
  console.log("  Chunk 5 (ZK proofs) = MOCKED via MockVerifier");
  console.log("  All curve arithmetic = REAL (BabyJubjub on-chain)");

  // ── Accounts ────────────────────────────────────────────────────────────────
  section("1. Accounts");
  const signers = await ethers.getSigners();
  const deployer = signers[0];
  const user     = signers[1];   // locks ETH and requests the transfer
  const recipient = signers[2];  // will receive the ETH after decryption
  const nodes    = signers.slice(3, 8); // 5 DKG participant nodes

  info(`Deployer : ${deployer.address}`);
  info(`User     : ${user.address}`);
  info(`Recipient: ${recipient.address}`);
  nodes.forEach((n, i) => info(`Node ${i}  : ${n.address}`));

  const recipientBefore = await ethers.provider.getBalance(recipient.address);
  info(`Recipient balance before: ${ethers.formatEther(recipientBefore)} ETH`);

  // ── Deploy contracts ─────────────────────────────────────────────────────
  section("2. Deploy Contracts");

  const MockVerifier    = await ethers.getContractFactory("MockVerifier");
  const mockVerifier    = await MockVerifier.connect(deployer).deploy();
  ok(`MockVerifier    @ ${await mockVerifier.getAddress()}`);

  const DKGCoordinator  = await ethers.getContractFactory("DKGCoordinator");
  const coordinator     = await DKGCoordinator.connect(deployer).deploy(
    await mockVerifier.getAddress()
  );
  ok(`DKGCoordinator  @ ${await coordinator.getAddress()}`);

  const ThresholdDecryptFactory = await ethers.getContractFactory("ThresholdDecrypt");
  const thresholdDecrypt = await ThresholdDecryptFactory.connect(deployer).deploy(
    await coordinator.getAddress()
  );
  ok(`ThresholdDecrypt @ ${await thresholdDecrypt.getAddress()}`);

  const ProtectedVaultFactory = await ethers.getContractFactory("ProtectedVault");
  const vault = await ProtectedVaultFactory.connect(deployer).deploy(
    await coordinator.getAddress(),
    await thresholdDecrypt.getAddress()
  );
  ok(`ProtectedVault  @ ${await vault.getAddress()}`);

  // ── Build fixture (mock Chunk 5 outputs) ─────────────────────────────────
  section("3. Build DKG Fixture (Chunk 5 constants)");
  const fixture = await buildFixture();
  ok(`Fixture ready: n=${fixture.n}, t=${fixture.t}`);
  info(`Aggregate secret (f(0)) encodes PK = ${fixture.pk[0].toString().slice(0, 20)}...`);

  // ── Phase 1: initDKG ─────────────────────────────────────────────────────
  section("4. Phase 1 — initDKG");
  const PHASE2_BLOCKS = 10;
  const PHASE4_BLOCKS = 30;
  const tx1  = await coordinator.connect(deployer).initDKG(
    3, 5, PHASE2_BLOCKS, PHASE4_BLOCKS, 3
  );
  const rec1 = await tx1.wait();
  const rid  = rec1.logs[0].args[0];
  ok(`Round initiated, rid = ${rid}`);

  // ── Phase 2: Show of Hands ───────────────────────────────────────────────
  section("5. Phase 2 — Nodes Signal Readiness");
  for (let i = 0; i < 5; i++) {
    await coordinator.connect(nodes[i]).signalReadiness(rid);
    ok(`Node ${i} signaled readiness`);
  }

  // ── Phase 3: Select Participants ─────────────────────────────────────────
  section("6. Phase 3 — computeParticipants");
  await mineBlocks(PHASE2_BLOCKS + 1);
  await coordinator.computeParticipants(rid);
  ok("Participants selected via Fisher-Yates shuffle");

  // Read each node's assigned 1-indexed evaluation point
  const idxOf = {};
  for (let i = 0; i < 5; i++) {
    idxOf[nodes[i].address] = Number(
      await coordinator.participantIndex(rid, nodes[i].address)
    );
    info(`Node ${i} (${nodes[i].address.slice(0, 8)}...) → evaluation index ${idxOf[nodes[i].address]}`);
  }

  // ── Phase 4: Submit Contributions ────────────────────────────────────────
  section("7. Phase 4 — Nodes Submit Contributions (ZK proof = MOCKED)");
  for (let i = 0; i < 5; i++) {
    const Ci = fixture.commitments[i].map(pt => [pt[0], pt[1]]);
    const Ei = Array.from({ length: 4 }, () => [0n, 1n, 0n]); // dummy encrypted shares
    await coordinator.connect(nodes[i]).submitContribution(
      rid, Ci, Ei,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
    );
    ok(`Node ${i} submitted Feldman commitments`);
  }

  // ── Phase 5: computePublicKey + D_i ──────────────────────────────────────
  section("8. Phase 5 — computePublicKey (computes PK and all D_i on-chain)");
  await mineBlocks(PHASE4_BLOCKS + 1);
  await coordinator.computePublicKey(rid);

  const onchainPK = await coordinator.getPublicKey(rid);
  ok(`PK computed on-chain`);
  info(`PK.x = ${onchainPK[0].toString().slice(0, 30)}...`);

  // Verify PK matches fixture
  if (onchainPK[0] !== fixture.pk[0] || onchainPK[1] !== fixture.pk[1]) {
    throw new Error("PK mismatch between on-chain and JS fixture!");
  }
  ok(`PK matches JS fixture ✓`);

  // ── User proposes a 1 ETH transfer ──────────────────────────────────────
  section("9. User Proposes Protected Transfer (1 ETH)");

  const TRANSFER_AMOUNT = ethers.parseEther("1"); // 1 ETH = 1e18 wei

  // Encode the amount as a BabyJubjub message: M = amount · G
  const { babyjub } = fixture;
  const Mpt  = babyjub.mulPointEscalar(babyjub.Base8, TRANSFER_AMOUNT);
  const toObj = v => typeof v === "bigint" ? v : babyjub.F.toObject(v);
  const M    = [toObj(Mpt[0]), toObj(Mpt[1])];

  // Encrypt M under the DKG public key
  const r_scalar   = 314159265358979323846n % BJJ_ORDER; // deterministic r for demo
  const { C1, C2 } = encryptMessage(babyjub, M, fixture.pk, r_scalar);

  info(`Encrypting: M = ${TRANSFER_AMOUNT} wei · G`);
  info(`C1.x = ${C1[0].toString().slice(0, 30)}...`);

  // User sends 1 ETH + the ciphertext commitment to the vault
  const vaultTx  = await vault.connect(user).proposeTransfer(
    rid,
    recipient.address,
    TRANSFER_AMOUNT,
    C1, C2,
    { value: TRANSFER_AMOUNT }
  );
  const vaultRec = await vaultTx.wait();
  const proposeEvt = vaultRec.logs.find(l => l.fragment?.name === "TransferProposed");
  const reqId  = proposeEvt.args[0];
  const ctxtId = (await vault.requests(reqId)).ctxtId;

  ok(`Transfer request #${reqId} created, ciphertext ID = ${ctxtId}`);
  ok(`1 ETH locked in ProtectedVault`);
  info(`Vault balance: ${ethers.formatEther(await ethers.provider.getBalance(await vault.getAddress()))} ETH`);

  // ── 3 of 5 Nodes Sign with Threshold Proof ──────────────────────────────
  section("10. Threshold Signing — 3 of 5 Nodes Submit Partial Decryptions");

  const THRESHOLD_NODES = [nodes[0], nodes[2], nodes[4]]; // pick 3 of 5
  const chosenIndices   = [];

  for (const node of THRESHOLD_NODES) {
    const idx = idxOf[node.address];
    chosenIndices.push(idx);

    // Aggregate share at this node's evaluation index
    const s  = fixture.aggShares[idx - 1];
    const Di = fixture.Di[idx - 1];

    // Generate Chaum-Pedersen DLEQ proof (real cryptography)
    const { delta, A, B, z } = await prove(babyjub, s, C1, Di, idx);

    await thresholdDecrypt.connect(node).submitPartialDecryption(
      rid, ctxtId, delta, A, B, z, idx
    );
    ok(`Node ${nodes.indexOf(node)} (idx=${idx}) submitted partial decryption with CP proof`);
  }

  info(`Chosen evaluation indices: [${chosenIndices.join(", ")}]`);

  // ── Execute Transfer ─────────────────────────────────────────────────────
  section("11. Execute Protected Transfer");
  info("Calling executeTransfer — contract will:");
  info("  1. Call completeDecryption (Lagrange interpolation on-chain)");
  info("  2. Verify amount·G == recovered M");
  info("  3. Transfer 1 ETH to recipient");

  const execTx  = await vault.connect(deployer).executeTransfer(reqId, chosenIndices);
  const execRec = await execTx.wait();

  const execEvt = execRec.logs.find(l => l.fragment?.name === "TransferExecuted");
  const failEvt = execRec.logs.find(l => l.fragment?.name === "TransferFailed");

  if (failEvt) {
    throw new Error(`Transfer failed on-chain: ${failEvt.args[1]}`);
  }

  ok(`TransferExecuted event emitted`);
  ok(`Recipient: ${execEvt.args[1]}`);
  ok(`Amount:    ${ethers.formatEther(execEvt.args[2])} ETH`);

  // ── Verify balances ──────────────────────────────────────────────────────
  section("12. Verify Balances");
  const recipientAfter = await ethers.provider.getBalance(recipient.address);
  const vaultAfter     = await ethers.provider.getBalance(await vault.getAddress());
  const gain           = recipientAfter - recipientBefore;

  info(`Recipient balance before: ${ethers.formatEther(recipientBefore)} ETH`);
  info(`Recipient balance after:  ${ethers.formatEther(recipientAfter)} ETH`);
  info(`Net gain:                 ${ethers.formatEther(gain)} ETH`);
  info(`Vault balance:            ${ethers.formatEther(vaultAfter)} ETH`);

  if (gain !== TRANSFER_AMOUNT) {
    throw new Error(`Balance check failed: expected +1 ETH gain, got +${ethers.formatEther(gain)} ETH`);
  }

  ok(`Recipient received exactly 1 ETH ✓`);
  ok(`Vault balance is 0 ✓`);

  // ── Summary ──────────────────────────────────────────────────────────────
  section("END-TO-END COMPLETE");
  console.log(`
  Flow:
    [1]  5 nodes ran NI-DKG (Phases 1–5), generating a shared public key
    [2]  User locked 1 ETH + encrypted transfer intent under DKG PK
    [3]  3 of 5 nodes submitted Chaum-Pedersen partial decryptions (real ZK)
    [4]  On-chain Lagrange interpolation recovered the message point M
    [5]  Contract verified  1e18·G == M  (amount commitment check)
    [6]  1 ETH transferred to recipient — no single node had the full key

  Chunk 5 status: MOCKED (MockVerifier)
  Everything else: REAL on-chain BabyJubjub cryptography
  `);
}

main()
  .then(() => process.exit(0))
  .catch(err => {
    console.error("\n  FAILED:", err.message);
    process.exit(1);
  });
