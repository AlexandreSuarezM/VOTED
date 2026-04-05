// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./BabyJubjub.sol";

// ---------------------------------------------------------------------------
// IGroth16Verifier — interface matched to the snarkjs-generated verifier.
// The Phase 4 circuit for n=5, t=3 produces exactly 32 public signals:
//   params[3]  (rid, n, t)
//   self_idx   (1)
//   pub[5][2]  (10)  — all participants' BabyJubjub public keys
//   Ci[3][2]   (6)   — this participant's Feldman commitments
//   Ei[4][3]   (12)  — encrypted shares (Rx, Ry, sigma) for each j ≠ i
// ---------------------------------------------------------------------------
interface IGroth16Verifier {
    function verifyProof(
        uint256[2]    calldata pA,
        uint256[2][2] calldata pB,
        uint256[2]    calldata pC,
        uint256[32]   calldata pubSignals
    ) external view returns (bool);
}

// ---------------------------------------------------------------------------
// DKGCoordinator
//
// Implements the NI-DKG protocol from Kampa et al. (2026) on-chain.
//
// Phase flow (paper §4.2):
//   Phase 1 — initDKG              organizer registers parameters, rid generated
//   Phase 2 — signalReadiness      eligible nodes signal readiness
//   Phase 3 — computeParticipants  n nodes selected; phase 4 window opens HERE
//   Phase 4 — submitContribution   participants submit Ci, Ei, ZK proof
//   Phase 5 — computePublicKey     anyone aggregates PK = Σ Cℓ(0) and D_i values
//
// Chunk 6 fixes (all incorporated):
//   [C6-1]  hasSignaled  — prevents duplicate signalReadiness calls
//   [C6-2]  isParticipant — gating on submitContribution
//   [C6-3]  phase4EndBlock set in computeParticipants, not initDKG
//   [C6-4]  Ci.length == t validated in submitContribution
//   [C6-5]  contributors[] tracked; minContributions enforced in computePublicKey
//   [C6-6]  Commitments stored as uint256[2][] (typed BabyJubjub points)
//
// Chunk 7 additions:
//   [C7-1]  participantIndex — 1-indexed evaluation points assigned at selection
//   [C7-2]  shareCommitments — D_i = Σ_k i^k · C_agg(k) computed in computePublicKey
//   [C7-3]  getShareCommitment returns uint256[2] memory (real D_i, not placeholder)
// ---------------------------------------------------------------------------
contract DKGCoordinator {

    // ── Enums / structs ──────────────────────────────────────────────────────

    enum Phase { Idle, ShowOfHands, MainDKG, Done, Aborted }

    struct Round {
        Phase    phase;
        uint32   t;                  // threshold
        uint32   n;                  // number of participants to select
        uint32   minContributions;   // minimum valid submissions required for phase 5
        uint64   phase2EndBlock;     // last block of the show-of-hands window
        uint64   phase4Duration;     // [C6-3] stored separately; applied at selection time
        uint64   phase4EndBlock;     // [C6-3] set in computeParticipants
        address[] candidates;        // nodes that signaled readiness
        address[] contributors;      // [C6-5] nodes that submitted valid contributions
        uint256[2] publicKey;        // aggregated PK (zero until phase == Done)
    }

    // ── State ────────────────────────────────────────────────────────────────

    IGroth16Verifier public immutable verifier;

    mapping(bytes32 => Round) private rounds;

    // [C6-1] rid → node → already signaled?
    mapping(bytes32 => mapping(address => bool)) public hasSignaled;

    // [C6-2] rid → node → is a selected participant?
    mapping(bytes32 => mapping(address => bool)) public isParticipant;

    // [C6-6] rid → participant → k → [Cx, Cy]
    mapping(bytes32 => mapping(address => uint256[2][])) public commitmentPoints;

    // [C7-1] rid → participant → 1-indexed evaluation point (assigned in computeParticipants)
    mapping(bytes32 => mapping(address => uint256)) public participantIndex;

    // [C7-2] rid → participant index (1..n) → D_i = Σ_k i^k · C_agg(k)
    //        Populated in computePublicKey; queried by ThresholdDecrypt.
    mapping(bytes32 => mapping(uint256 => uint256[2])) public shareCommitments;

    // Per-organizer nonce for deterministic rid generation
    mapping(address => uint256) private _nonce;

    // ── Events ───────────────────────────────────────────────────────────────

    event RoundInitiated(bytes32 indexed rid, address indexed organizer, uint32 t, uint32 n);
    event ReadinessSignaled(bytes32 indexed rid, address indexed node);
    event ParticipantsSelected(bytes32 indexed rid, address[] participants);
    event ContributionSubmitted(bytes32 indexed rid, address indexed participant);
    event PublicKeyComputed(bytes32 indexed rid, uint256 pkX, uint256 pkY);
    event RoundAborted(bytes32 indexed rid, string reason);

    // ── Constructor ──────────────────────────────────────────────────────────

    constructor(address _verifier) {
        verifier = IGroth16Verifier(_verifier);
    }

    // ── Phase 1: Initiation ──────────────────────────────────────────────────

    /// @notice Start a new DKG round.
    function initDKG(
        uint32 t,
        uint32 n,
        uint64 phase2Duration,
        uint64 phase4Duration,
        uint32 minContributions
    ) external returns (bytes32 rid) {
        require(t >= 2 && t <= n,                               "t out of range");
        require(minContributions >= t && minContributions <= n,  "minContributions out of range");
        require(phase2Duration > 0,                             "phase2Duration is zero");
        require(phase4Duration > 0,                             "phase4Duration is zero");

        rid = keccak256(abi.encodePacked(msg.sender, block.number, _nonce[msg.sender]++));

        Round storage r = rounds[rid];
        r.phase            = Phase.ShowOfHands;
        r.t                = t;
        r.n                = n;
        r.minContributions = minContributions;
        r.phase2EndBlock   = uint64(block.number) + phase2Duration;
        r.phase4Duration   = phase4Duration;

        emit RoundInitiated(rid, msg.sender, t, n);
    }

    // ── Phase 2: Show of Hands ───────────────────────────────────────────────

    /// @notice [C6-1] Each address may call this exactly once per round.
    function signalReadiness(bytes32 rid) external {
        Round storage r = rounds[rid];
        require(r.phase == Phase.ShowOfHands,     "Not in ShowOfHands phase");
        require(block.number <= r.phase2EndBlock, "Phase 2 window closed");
        require(!hasSignaled[rid][msg.sender],    "Already signaled");

        hasSignaled[rid][msg.sender] = true;
        r.candidates.push(msg.sender);

        emit ReadinessSignaled(rid, msg.sender);
    }

    // ── Phase 3: Determine Participants ──────────────────────────────────────

    /// @notice Select n participants from the candidate pool and open phase 4.
    ///         [C6-3] Phase 4 end block is calculated here, not in initDKG.
    ///         [C7-1] Assigns 1-indexed evaluation points to selected participants.
    ///
    ///         Selection uses block hash as entropy (adequate for testing;
    ///         replace with VRF or commit-reveal for production).
    function computeParticipants(bytes32 rid) external {
        Round storage r = rounds[rid];
        require(r.phase == Phase.ShowOfHands,    "Not in ShowOfHands phase");
        require(block.number > r.phase2EndBlock, "Phase 2 still open");

        if (r.candidates.length < r.n) {
            r.phase = Phase.Aborted;
            emit RoundAborted(rid, "Insufficient candidates");
            return;
        }

        // Fisher-Yates partial shuffle using block hash as seed
        uint256 seed   = uint256(blockhash(block.number - 1));
        address[] storage cands = r.candidates;
        uint256 total  = cands.length;

        for (uint256 i = 0; i < r.n; i++) {
            uint256 j   = i + (seed % (total - i));
            seed        = uint256(keccak256(abi.encodePacked(seed)));
            address tmp = cands[i];
            cands[i]    = cands[j];
            cands[j]    = tmp;

            isParticipant[rid][cands[i]]  = true;          // [C6-2]
            participantIndex[rid][cands[i]] = i + 1;       // [C7-1] 1-indexed
        }

        // [C6-3] Phase 4 window begins NOW
        r.phase4EndBlock = uint64(block.number) + r.phase4Duration;
        r.phase          = Phase.MainDKG;

        address[] memory selected = new address[](r.n);
        for (uint256 i = 0; i < r.n; i++) selected[i] = cands[i];
        emit ParticipantsSelected(rid, selected);
    }

    // ── Phase 4: Submit Contribution ─────────────────────────────────────────

    /// @notice Participant submits Feldman commitments, encrypted shares, and ZK proof.
    function submitContribution(
        bytes32               rid,
        uint256[2][] calldata Ci,
        uint256[3][] calldata Ei,
        uint256[2]    calldata pA,
        uint256[2][2] calldata pB,
        uint256[2]    calldata pC,
        uint256[32]   calldata pubSignals
    ) external {
        Round storage r = rounds[rid];
        require(r.phase == Phase.MainDKG,                      "Not in MainDKG phase");
        require(block.number <= r.phase4EndBlock,              "Phase 4 window closed");
        require(isParticipant[rid][msg.sender],                "Not a participant");     // [C6-2]
        require(commitmentPoints[rid][msg.sender].length == 0, "Already contributed");
        require(Ci.length == r.t,                               "Wrong commitment count"); // [C6-4]
        require(Ei.length == r.n - 1,                          "Wrong encrypted share count");

        require(verifier.verifyProof(pA, pB, pC, pubSignals), "Invalid ZK proof");

        // [C6-6] Store commitments as typed uint256[2] points
        uint256[2][] storage stored = commitmentPoints[rid][msg.sender];
        for (uint256 k = 0; k < Ci.length; k++) {
            stored.push(Ci[k]);
        }

        r.contributors.push(msg.sender); // [C6-5]
        emit ContributionSubmitted(rid, msg.sender);
    }

    // ── Phase 5: Compute Public Key ──────────────────────────────────────────

    /// @notice Aggregate contributions:
    ///           PK = Σ_ℓ Cℓ(0)
    ///           D_i = Σ_k i^k · C_agg(k)   for i = 1 .. n    [C7-2]
    ///
    ///         PK uses BabyJubjub twisted Edwards addition (pure Solidity, Option A1).
    ///         EVM ecAdd precompile (0x06) operates on BN254 (Weierstrass) and
    ///         CANNOT be used for BabyJubjub arithmetic.
    function computePublicKey(bytes32 rid) external {
        Round storage r = rounds[rid];
        require(r.phase == Phase.MainDKG,                    "Not in MainDKG phase");
        require(block.number > r.phase4EndBlock,             "Phase 4 still open");
        require(r.contributors.length >= r.minContributions, "Insufficient contributions"); // [C6-5]

        uint256 t = r.t;
        uint256 n = r.n;

        // Step 1: Aggregate commitment polynomials coefficient-wise.
        //         C_agg[k] = Σ_ℓ Cℓ(k)   for k = 0 .. t-1
        uint256[2][] memory Cagg = new uint256[2][](t);
        for (uint256 k = 0; k < t; k++) {
            Cagg[k] = BabyJubjub.identity();
        }
        for (uint256 l = 0; l < r.contributors.length; l++) {
            address contrib = r.contributors[l];
            for (uint256 k = 0; k < t; k++) {
                uint256[2] storage ck = commitmentPoints[rid][contrib][k];
                Cagg[k] = BabyJubjub.add(Cagg[k], [ck[0], ck[1]]);
            }
        }

        // PK = C_agg[0] = Σ_ℓ Cℓ(0)
        r.publicKey = Cagg[0];

        // Step 2: Compute D_i = Σ_k i^k · C_agg(k) for each participant index i=1..n.
        //         This is the aggregate Feldman commitment evaluated at point i.
        //         Property: D_i = s_i · G  where  s_i = Σ_ℓ f_ℓ(i)  is participant i's secret share.
        //
        //         Since i is a small integer (1..n ≤ 20 in practice), i^k fits in uint256
        //         without overflow and scalar multiplication by iPow is cheap (≤5 bits).
        for (uint256 i = 1; i <= n; i++) {
            uint256[2] memory Di   = BabyJubjub.identity();
            uint256            iPow = 1; // i^k mod BJJ_ORDER, starts at i^0 = 1

            for (uint256 k = 0; k < t; k++) {
                uint256[2] memory term = BabyJubjub.mul(Cagg[k], iPow);
                Di   = BabyJubjub.add(Di, term);
                iPow = mulmod(iPow, i, BabyJubjub.BJJ_ORDER);
            }

            shareCommitments[rid][i] = Di; // [C7-2]
        }

        r.phase = Phase.Done;
        emit PublicKeyComputed(rid, r.publicKey[0], r.publicKey[1]);
    }

    // ── View functions ───────────────────────────────────────────────────────

    function getPhase(bytes32 rid) external view returns (Phase) {
        return rounds[rid].phase;
    }

    function getPublicKey(bytes32 rid) external view returns (uint256[2] memory) {
        require(rounds[rid].phase == Phase.Done, "PK not yet computed");
        return rounds[rid].publicKey;
    }

    function getContributors(bytes32 rid) external view returns (address[] memory) {
        return rounds[rid].contributors;
    }

    function getCandidates(bytes32 rid) external view returns (address[] memory) {
        return rounds[rid].candidates;
    }

    function getCommitments(bytes32 rid, address participant)
        external view returns (uint256[2][] memory)
    {
        return commitmentPoints[rid][participant];
    }

    /// @notice Returns D_i for participant — the aggregate Feldman commitment at their index.
    ///         D_i = Σ_k i^k · C_agg(k) = s_i · G  (populated in computePublicKey).  [C7-3]
    function getShareCommitment(bytes32 rid, address participant)
        external view returns (uint256[2] memory)
    {
        uint256 idx = participantIndex[rid][participant];
        require(idx > 0, "Not a participant or index not assigned");
        uint256[2] storage Di = shareCommitments[rid][idx];
        require(Di[0] != 0 || Di[1] != 1, "D_i not yet computed (call computePublicKey first)");
        return Di;
    }

    function getRoundParams(bytes32 rid)
        external view
        returns (
            uint32 t,
            uint32 n,
            Phase  phase,
            uint64 phase4EndBlock,
            uint256 contributorCount
        )
    {
        Round storage r = rounds[rid];
        return (r.t, r.n, r.phase, r.phase4EndBlock, r.contributors.length);
    }
}
