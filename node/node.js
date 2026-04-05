/**
 * node.js — NI-DKG participant daemon
 *
 * Each of the 5 DKG nodes runs this process independently.
 * It connects to the chain, watches for coordinator events, and automatically
 * performs its cryptographic duties for every DKG round:
 *
 *   RoundInitiated        → signalReadiness
 *   ParticipantsSelected  → submitContribution  (if this node is selected)
 *   CiphertextRegistered  → submitPartialDecryption  (if this node is a participant)
 *
 * The orchestrator (request_transfer.js) handles phase transitions and the final
 * executeTransfer call.  This daemon only provides cryptographic services.
 *
 * Usage:
 *   node node/node.js <nodeIndex 0-4> [path/to/deployments.json]
 *
 * Example:
 *   node node/node.js 0
 *   node node/node.js 2 ./deployments.json
 */

const { ethers }     = require("ethers");
const fs             = require("fs");
const path           = require("path");
const { buildBabyjub } = require("circomlibjs");
const { evalPoly, BJJ_ORDER, FIXED_COEFFS } = require("../lib/dkg_fixture");
const { prove }      = require("../lib/chaum_pedersen");
const { mod }        = require("../lib/elgamal");

// ── Args ─────────────────────────────────────────────────────────────────────

const NODE_INDEX       = parseInt(process.argv[2] ?? "0");
const DEPLOYMENTS_PATH = process.argv[3] ?? path.join(__dirname, "../deployments.json");

if (isNaN(NODE_INDEX) || NODE_INDEX < 0 || NODE_INDEX > 4) {
  console.error("Usage: node node/node.js <nodeIndex 0-4> [deployments.json]");
  process.exit(1);
}

// ── Logging ───────────────────────────────────────────────────────────────────

const tag  = `[Node ${NODE_INDEX}]`;
const log  = (...a) => console.log(new Date().toTimeString().slice(0, 8), tag, ...a);
const warn = (...a) => console.warn(new Date().toTimeString().slice(0, 8), tag, "WARN", ...a);

// ── Per-round state ───────────────────────────────────────────────────────────

const rounds = {};

function roundState(rid) {
  if (!rounds[rid]) rounds[rid] = { evalIdx: 0, contributed: false, partials: new Map(), readied: false };
  return rounds[rid];
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function main() {
  if (!fs.existsSync(DEPLOYMENTS_PATH)) {
    console.error(`deployments.json not found at ${DEPLOYMENTS_PATH}`);
    console.error("Run:  npx hardhat run scripts/deploy.js --network localhost");
    process.exit(1);
  }
  const d = JSON.parse(fs.readFileSync(DEPLOYMENTS_PATH));

  const provider = new ethers.JsonRpcProvider(d.rpc);
  const wallet   = new ethers.Wallet(d.accounts.nodes[NODE_INDEX].privateKey, provider);

  log(`Address : ${wallet.address}`);
  log(`RPC     : ${d.rpc}`);
  log(`Balance : ${ethers.formatEther(await provider.getBalance(wallet.address))} ETH`);

  const coordinator      = new ethers.Contract(d.contracts.coordinator,      d.abis.coordinator,      wallet);
  const thresholdDecrypt = new ethers.Contract(d.contracts.thresholdDecrypt, d.abis.thresholdDecrypt, wallet);

  const babyjub = await buildBabyjub();
  const toObj   = v => (typeof v === "bigint" ? v : babyjub.F.toObject(v));

  const myCoeffs = FIXED_COEFFS[NODE_INDEX].map(c => mod(c, BJJ_ORDER));

  const myCommitments = myCoeffs.map(a => {
    const pt = babyjub.mulPointEscalar(babyjub.Base8, a);
    return [toObj(pt[0]), toObj(pt[1])];
  });

  log(`Coefficients loaded (t=${myCoeffs.length} commitment points ready)`);

  function aggShareAt(evalIdx) {
    return FIXED_COEFFS.reduce((sum, coeffs) => {
      return mod(sum + evalPoly(coeffs.map(c => mod(c, BJJ_ORDER)), BigInt(evalIdx), BJJ_ORDER), BJJ_ORDER);
    }, 0n);
  }

  // ── Send helper ───────────────────────────────────────────────────────────

  async function send(label, txPromise) {
    try {
      const tx  = await txPromise;
      const rec = await tx.wait();
      log(`  ✓ ${label}  (block ${rec.blockNumber}, gas ${rec.gasUsed})`);
      return rec;
    } catch (err) {
      const msg = err.message ?? "";
      // Attempt static call to decode revert reason
      const txData = err.transaction ?? err.info?.transaction;
      if (txData) {
        try {
          await provider.call({ ...txData, gasLimit: 15_000_000 });
          warn(`  ✗ ${label}: tx failed but static call succeeded (nonce/balance issue?)`);
        } catch (staticErr) {
          const reason = staticErr.reason ?? staticErr.data ?? staticErr.message?.split("(")[0] ?? "(unknown)";
          warn(`  ✗ ${label} reverted: ${reason}`);
        }
      } else {
        warn(`  ✗ ${label} failed: ${msg.slice(0, 300)}`);
      }
      return null;
    }
  }

  // ── Event handlers ────────────────────────────────────────────────────────

  async function onRoundInitiated(rid, t, n) {
    const state = roundState(rid);
    if (state.readied) return;
    state.readied = true;
    log(`RoundInitiated  rid=${rid.slice(0, 10)}...  t=${t} n=${n}`);
    await send("signalReadiness", coordinator.signalReadiness(rid));
  }

  async function onParticipantsSelected(rid, participants) {
    const state    = roundState(rid);
    if (state.contributed) return;

    const selected = participants.map(p => p.toLowerCase());
    const myAddr   = wallet.address.toLowerCase();

    if (!selected.includes(myAddr)) {
      log(`ParticipantsSelected — not selected for rid=${rid.slice(0, 10)}...`);
      state.contributed = true; // mark so we don't re-check
      return;
    }

    log(`ParticipantsSelected — SELECTED for rid=${rid.slice(0, 10)}...`);

    const evalIdx = Number(await coordinator.participantIndex(rid, wallet.address));
    state.evalIdx = evalIdx;
    log(`  Evaluation index: ${evalIdx}`);

    const nMinus1 = participants.length - 1;
    const Ei      = Array.from({ length: nMinus1 }, () => [0n, 1n, 0n]);

    const ZERO_PROOF = {
      pA:  [0n, 0n],
      pB:  [[0n, 0n], [0n, 0n]],
      pC:  [0n, 0n],
      pub: Array(32).fill(0n),
    };

    const rec = await send(
      "submitContribution",
      coordinator.submitContribution(
        rid,
        myCommitments,
        Ei,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, ZERO_PROOF.pub
      )
    );

    if (rec) state.contributed = true;
  }

  async function onCiphertextRegistered(rid, ctxtId) {
    const state = roundState(rid);

    if (state.evalIdx === 0) return; // not a participant

    const ctxtKey = ctxtId.toString();
    if (state.partials.get(ctxtKey)) return; // already submitted

    log(`CiphertextRegistered  rid=${rid.slice(0, 10)}...  ctxtId=${ctxtId}  — submitting partial`);
    state.partials.set(ctxtKey, true); // mark before async work to prevent double-submission

    const ct  = await thresholdDecrypt.getCiphertext(rid, ctxtId);
    const C1  = [ct.C1x, ct.C1y];

    const Di_raw = await coordinator.getShareCommitment(rid, wallet.address);
    const Di     = [Di_raw[0], Di_raw[1]];

    const s = aggShareAt(state.evalIdx);

    const { delta, A, B, z } = await prove(babyjub, s, C1, Di, state.evalIdx);

    // 4 BabyJubjub scalar muls via ModExp precompile ≈ 5–8M gas.
    // Pass explicit gasLimit to bypass eth_estimateGas conservative cap.
    const rec = await send(
      `submitPartialDecryption (idx=${state.evalIdx})`,
      thresholdDecrypt.submitPartialDecryption(
        rid, ctxtId, delta, A, B, z, state.evalIdx,
        { gasLimit: 16_000_000 }
      )
    );

    if (!rec) state.partials.delete(ctxtKey); // allow retry on failure
  }

  // ── Block-based polling loop ──────────────────────────────────────────────
  // Uses queryFilter(fromBlock, toBlock) per block rather than eth_newFilter,
  // which avoids the "filter expired" / "results not iterable" bug in ethers v6
  // when the Hardhat node prunes stale filter IDs.

  const POLL_MS  = 1000;
  let lastBlock  = (await provider.getBlockNumber()) - 1;

  log(`Listening for events from block ${lastBlock + 1}`);
  log("Ready.\n");

  const riFilter  = coordinator.filters.RoundInitiated();
  const psFilter  = coordinator.filters.ParticipantsSelected();
  const crFilter  = thresholdDecrypt.filters.CiphertextRegistered();

  async function poll() {
    try {
      const currentBlock = await provider.getBlockNumber();
      if (currentBlock <= lastBlock) return;

      const from = lastBlock + 1;
      const to   = currentBlock;

      // Query all three event types in parallel
      const [riEvents, psEvents, crEvents] = await Promise.all([
        coordinator.queryFilter(riFilter, from, to),
        coordinator.queryFilter(psFilter, from, to),
        thresholdDecrypt.queryFilter(crFilter, from, to),
      ]);

      for (const ev of riEvents) {
        await onRoundInitiated(ev.args.rid, ev.args.t, ev.args.n);
      }
      for (const ev of psEvents) {
        await onParticipantsSelected(ev.args.rid, ev.args.participants);
      }
      for (const ev of crEvents) {
        await onCiphertextRegistered(ev.args.rid, ev.args.ctxtId);
      }

      lastBlock = to;
    } catch (err) {
      warn(`poll error: ${err.message?.slice(0, 120)}`);
    }
  }

  // Run forever
  setInterval(poll, POLL_MS);
  await new Promise(() => {});
}

main().catch(err => {
  console.error(tag, "Fatal:", err.message);
  process.exit(1);
});
