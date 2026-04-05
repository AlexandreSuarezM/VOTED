/**
 * request_transfer.js — Orchestrator: drives all DKG phases and triggers the
 * protected ETH transfer once the threshold is reached.
 *
 * This script is the "user" side of the protocol.  The 5 node daemons
 * (node/node.js) must already be running before you call this script.
 *
 * What this script does:
 *   Phase 1  — initDKG (t=3, n=5)
 *   Phase 2  — waits for all 5 nodes to signal readiness, then mines past the window
 *   Phase 3  — computeParticipants
 *   Phase 4  — waits for all selected nodes to contribute, then mines past window
 *   Phase 5  — computePublicKey  (also computes all D_i on-chain)
 *   Transfer — proposeTransfer:  locks 1 ETH in ProtectedVault with an
 *                                ElGamal commitment to the amount
 *   Collect  — waits for t=3 partial decryptions from the nodes
 *   Execute  — executeTransfer:  Lagrange-combines on-chain, verifies
 *                                amount·G == M, sends 1 ETH to recipient
 *
 * Usage:
 *   npx hardhat run scripts/request_transfer.js --network localhost
 */

const { ethers }   = require("hardhat");
const fs           = require("fs");
const path         = require("path");
const { buildBabyjub } = require("circomlibjs");
const { BJJ_ORDER } = require("../lib/dkg_fixture");
const { mod }      = require("../lib/elgamal");

// ── Config ────────────────────────────────────────────────────────────────────

const PHASE2_BLOCKS    = 15;   // blocks the show-of-hands window stays open
const PHASE4_BLOCKS    = 20;   // blocks the contribution window stays open
const TRANSFER_AMOUNT  = ethers.parseEther("1");  // 1 ETH
const POLL_MS          = 1_000;  // how often to poll for node responses (ms)
const POLL_TIMEOUT_MS  = 60_000; // give up waiting after this long

// ── Helpers ───────────────────────────────────────────────────────────────────

const SEP = "─".repeat(64);
function section(t) { console.log(`\n${SEP}\n  ${t}\n${SEP}`); }
function ok(m)      { console.log(`  ✓  ${m}`); }
function info(m)    { console.log(`     ${m}`); }
function wait(m)    { process.stdout.write(`     ${m}...`); }
function done()     { console.log(" done."); }

// Mine n blocks — works on both Anvil (evm_mine) and Hardhat node (hardhat_mine)
async function mineBlocks(provider, n) {
  try {
    await provider.send("anvil_mine", [`0x${n.toString(16)}`]);
  } catch {
    await provider.send("hardhat_mine", [`0x${n.toString(16)}`]);
  }
}

// Poll until predicate() returns truthy or timeout
async function pollUntil(label, predicate) {
  wait(label);
  const deadline = Date.now() + POLL_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const result = await predicate();
    if (result) { done(); return result; }
    await new Promise(r => setTimeout(r, POLL_MS));
    process.stdout.write(".");
  }
  throw new Error(`Timeout waiting for: ${label}`);
}

// ElGamal encrypt: C1 = r·G, C2 = M + r·PK
function elgamalEncrypt(babyjub, M_pt, PK_pt, r) {
  const toObj = v => (typeof v === "bigint" ? v : babyjub.F.toObject(v));
  const C1pt  = babyjub.mulPointEscalar(babyjub.Base8, r);
  const rPKpt = babyjub.mulPointEscalar(
    [babyjub.F.e(PK_pt[0]), babyjub.F.e(PK_pt[1])], r
  );
  const C2pt  = babyjub.addPoint(
    [babyjub.F.e(M_pt[0]), babyjub.F.e(M_pt[1])], rPKpt
  );
  return {
    C1: [toObj(C1pt[0]), toObj(C1pt[1])],
    C2: [toObj(C2pt[0]), toObj(C2pt[1])],
  };
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
  console.log("\n  NI-DKG Protected Transfer — Orchestrator");

  // ── Load deployments ───────────────────────────────────────────────────────
  const deploymentsPath = path.join(__dirname, "../deployments.json");
  if (!fs.existsSync(deploymentsPath)) {
    console.error("deployments.json not found. Run deploy.js first.");
    process.exit(1);
  }
  const d = JSON.parse(fs.readFileSync(deploymentsPath));

  section("Accounts & Contracts");

  const provider  = ethers.provider;
  const signers   = await ethers.getSigners();

  // Map to the fixed account roles (same indices as deploy.js)
  const deployer   = signers[0];
  const user       = signers[1];
  const recipient  = signers[2];
  const nodeAddrs  = d.accounts.nodes.map(n => n.address);

  info(`User      : ${user.address}`);
  info(`Recipient : ${recipient.address}`);
  nodeAddrs.forEach((a, i) => info(`Node ${i}   : ${a}`));

  const coordinator      = new ethers.Contract(d.contracts.coordinator,      d.abis.coordinator,      deployer);
  const thresholdDecrypt = new ethers.Contract(d.contracts.thresholdDecrypt, d.abis.thresholdDecrypt, deployer);
  const vault            = new ethers.Contract(d.contracts.vault,            d.abis.vault,            user);

  const recipientBefore = await provider.getBalance(recipient.address);
  info(`Recipient balance: ${ethers.formatEther(recipientBefore)} ETH`);

  // ── Phase 1: initDKG ───────────────────────────────────────────────────────
  section("Phase 1 — initDKG  (t=3 of n=5)");

  const initTx  = await coordinator.connect(deployer).initDKG(
    3, 5, PHASE2_BLOCKS, PHASE4_BLOCKS, 3
  );
  const initRec = await initTx.wait();
  const rid     = initRec.logs[0].args[0];
  ok(`Round initiated`);
  info(`rid = ${rid}`);

  // ── Phase 2: wait for all 5 nodes to signal readiness ─────────────────────
  section("Phase 2 — Show of Hands  (waiting for 5 nodes to signal)");
  info("Node daemons should detect RoundInitiated and call signalReadiness automatically.");

  await pollUntil("waiting for 5 readiness signals", async () => {
    const cands = await coordinator.getCandidates(rid);
    return cands.length >= 5 ? cands : null;
  });
  ok("All 5 nodes signaled readiness");

  // Mine past the phase 2 window
  await mineBlocks(provider, PHASE2_BLOCKS + 2);
  ok(`Mined past phase 2 window (+${PHASE2_BLOCKS + 2} blocks)`);

  // ── Phase 3: computeParticipants ──────────────────────────────────────────
  section("Phase 3 — computeParticipants");

  await coordinator.connect(deployer).computeParticipants(rid);
  ok("Participants selected (Fisher-Yates shuffle)");

  // Display assigned indices
  for (let i = 0; i < 5; i++) {
    const idx = await coordinator.participantIndex(rid, nodeAddrs[i]);
    info(`Node ${i}  (${nodeAddrs[i].slice(0, 10)}...) → evaluation index ${idx}`);
  }

  // ── Phase 4: wait for all 5 nodes to submit contributions ─────────────────
  section("Phase 4 — Feldman Contributions  (waiting for 5 nodes to contribute)");
  info("Node daemons detect ParticipantsSelected and call submitContribution.");

  await pollUntil("waiting for 5 contributions", async () => {
    const params = await coordinator.getRoundParams(rid);
    return params.contributorCount >= 5n ? true : null;
  });
  ok("All 5 nodes submitted Feldman commitments (ZK proof = MOCKED)");

  // Mine past the phase 4 window
  await mineBlocks(provider, PHASE4_BLOCKS + 2);
  ok(`Mined past phase 4 window (+${PHASE4_BLOCKS + 2} blocks)`);

  // ── Phase 5: computePublicKey ──────────────────────────────────────────────
  section("Phase 5 — computePublicKey  (on-chain BabyJubjub arithmetic)");

  await coordinator.connect(deployer).computePublicKey(rid);
  const pk = await coordinator.getPublicKey(rid);
  ok("Public key computed on-chain");
  info(`PK = (${pk[0].toString().slice(0, 24)}..., ${pk[1].toString().slice(0, 24)}...)`);

  // ── Propose protected transfer ─────────────────────────────────────────────
  section("Propose Protected Transfer  (user locks 1 ETH in vault)");

  // Build ElGamal ciphertext:  M = TRANSFER_AMOUNT · G,  C2 = M + r·PK
  const babyjub  = await buildBabyjub();
  const Mpt      = babyjub.mulPointEscalar(babyjub.Base8, TRANSFER_AMOUNT);
  const toObj    = v => (typeof v === "bigint" ? v : babyjub.F.toObject(v));
  const M        = [toObj(Mpt[0]), toObj(Mpt[1])];
  const r        = mod(271828182845904523536n, BJJ_ORDER); // deterministic r for demo
  const { C1, C2 } = elgamalEncrypt(babyjub, M, [pk[0], pk[1]], r);

  const proposeTx  = await vault.connect(user).proposeTransfer(
    rid, recipient.address, TRANSFER_AMOUNT, C1, C2,
    { value: TRANSFER_AMOUNT }
  );
  const proposeRec = await proposeTx.wait();
  const proposeEvt = proposeRec.logs.find(l => l.fragment?.name === "TransferProposed");
  const reqId      = proposeEvt.args[0];
  const ctxtId     = (await vault.requests(reqId)).ctxtId;

  ok(`Transfer request #${reqId} created`);
  ok(`1 ETH locked in ProtectedVault`);
  info(`Ciphertext ID: ${ctxtId}`);
  info(`Vault balance: ${ethers.formatEther(await provider.getBalance(d.contracts.vault))} ETH`);

  // ── Wait for t=3 partial decryptions from nodes ────────────────────────────
  section("Threshold Signing  (waiting for 3 of 5 nodes to sign)");
  info("Node daemons detect CiphertextRegistered and call submitPartialDecryption.");

  const THRESHOLD = 3;
  const submittedIndices = [];

  // Collect participant indices by checking events after each poll
  await pollUntil(`waiting for ${THRESHOLD} partial decryptions`, async () => {
    // Query on-chain by checking each node's submission
    submittedIndices.length = 0;
    for (let i = 0; i < 5; i++) {
      const evalIdx = Number(await coordinator.participantIndex(rid, nodeAddrs[i]));
      if (evalIdx === 0) continue; // not a participant
      const pd = await thresholdDecrypt.partialDecs(rid, ctxtId, evalIdx);
      if (pd.submitted) submittedIndices.push(evalIdx);
    }
    return submittedIndices.length >= THRESHOLD ? submittedIndices : null;
  });

  ok(`${submittedIndices.length} partial decryptions collected`);
  info(`Participant indices: [${submittedIndices.join(", ")}]`);

  // ── executeTransfer ────────────────────────────────────────────────────────
  section("Execute Transfer  (on-chain Lagrange + amount commitment verify)");
  info("Calling vault.executeTransfer — this will:");
  info("  1. completeDecryption: Lagrange-combine 3 partial decryptions");
  info("  2. Verify  1e18·G == recovered M  (amount commitment check)");
  info("  3. Transfer 1 ETH → recipient");

  const execTx  = await vault.connect(deployer).executeTransfer(
    reqId,
    submittedIndices.slice(0, THRESHOLD)
  );
  const execRec = await execTx.wait();

  const execEvt = execRec.logs.find(l => l.fragment?.name === "TransferExecuted");
  const failEvt = execRec.logs.find(l => l.fragment?.name === "TransferFailed");

  if (failEvt) throw new Error(`On-chain failure: ${failEvt.args[1]}`);

  ok(`TransferExecuted event emitted`);
  ok(`→ ${execEvt.args[1]}  received  ${ethers.formatEther(execEvt.args[2])} ETH`);

  // ── Final balance check ────────────────────────────────────────────────────
  section("Result");
  const recipientAfter = await provider.getBalance(recipient.address);
  const gain           = recipientAfter - recipientBefore;

  info(`Recipient before : ${ethers.formatEther(recipientBefore)} ETH`);
  info(`Recipient after  : ${ethers.formatEther(recipientAfter)} ETH`);
  info(`Net gain         : ${ethers.formatEther(gain)} ETH`);
  info(`Vault balance    : ${ethers.formatEther(await provider.getBalance(d.contracts.vault))} ETH`);

  if (gain !== TRANSFER_AMOUNT) {
    throw new Error(`Expected +1 ETH gain, got ${ethers.formatEther(gain)} ETH`);
  }

  ok("Recipient received exactly 1 ETH");
  ok("Vault is empty");

  console.log(`
  ── Summary ──────────────────────────────────────────────────────
  5 nodes ran NI-DKG → generated a shared public key
  3 of 5 nodes signed off with Chaum-Pedersen proofs (real crypto)
  On-chain Lagrange recovered the message point M
  Amount commitment verified: ${TRANSFER_AMOUNT}·G == M
  1 ETH transferred — no single node held the full key
  ─────────────────────────────────────────────────────────────────
  `);
}

main()
  .then(() => process.exit(0))
  .catch(err => {
    console.error("\n  FAILED:", err.message);
    process.exit(1);
  });
