// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./BabyJubjub.sol";

// ---------------------------------------------------------------------------
// IDKGCoordinator — minimal interface consumed by ThresholdDecrypt.
// ---------------------------------------------------------------------------
interface IDKGCoordinator {
    function getPublicKey(bytes32 rid) external view returns (uint256[2] memory);
    function isParticipant(bytes32 rid, address node) external view returns (bool);
    function participantIndex(bytes32 rid, address node) external view returns (uint256);
    function getShareCommitment(bytes32 rid, address participant)
        external view returns (uint256[2] memory);
}

// ---------------------------------------------------------------------------
// ThresholdDecrypt  (Chunk 8)
//
// Implements ElGamal threshold decryption on BabyJubjub using the DKG output.
//
// Flow:
//   1. registerCiphertext  — store an ElGamal ciphertext (C1, C2) under a rid
//   2. submitPartialDecryption — each participant submits δ_i = s_i · C1 with
//                               a Chaum-Pedersen DLEQ proof (Fiat-Shamir)
//   3. completeDecryption  — combine t partial decryptions via Lagrange
//                           interpolation and recover M = C2 - Δ
//
// Chaum-Pedersen protocol proves DL equality:  s_i used in D_i = s_i·G
// and δ_i = s_i·C1  (same discrete log in both statements).
//
//   Commitment:  A = k·G,  B = k·C1
//   Challenge:   e = keccak256(G, C1, D_i, δ_i, A, B) mod BJJ_ORDER
//   Response:    z = k + e·s_i  (mod BJJ_ORDER)
//   Verify:      z·G  == A + e·D_i
//                z·C1 == B + e·δ_i
//
// Lagrange combination (evaluation at 0):
//   λ_i = Π_{j≠i} x_j / (x_j - x_i)  mod BJJ_ORDER
//   Δ   = Σ_i λ_i · δ_i   (EC point sum)
//   M   = C2 + negate(Δ)
// ---------------------------------------------------------------------------
contract ThresholdDecrypt {

    IDKGCoordinator public immutable coordinator;

    // ── Storage types ─────────────────────────────────────────────────────────

    struct Ciphertext {
        uint256 C1x; uint256 C1y;   // ephemeral key  C1 = r·G
        uint256 C2x; uint256 C2y;   // encrypted msg  C2 = M + r·PK
    }

    struct PartialDec {
        uint256 deltaX; uint256 deltaY;   // δ_i = s_i · C1
        uint256 Ax;     uint256 Ay;       // A = k · G   (CP commitment)
        uint256 Bx;     uint256 By;       // B = k · C1  (CP commitment)
        uint256 z;                        // CP response: k + e·s_i
        uint256 participantIdx;           // 1-indexed evaluation point
        address submitter;
        bool    submitted;
    }

    // ── State ─────────────────────────────────────────────────────────────────

    uint256 private _nextCtxtId;

    // rid → ctxtId → ciphertext
    mapping(bytes32 => mapping(uint256 => Ciphertext)) public ciphertexts;

    // rid → ctxtId → participant index → partial decryption
    mapping(bytes32 => mapping(uint256 => mapping(uint256 => PartialDec))) public partialDecs;

    // rid → ctxtId → recovered message point (set after completeDecryption)
    mapping(bytes32 => mapping(uint256 => uint256[2])) public recoveredMessages;

    mapping(bytes32 => mapping(uint256 => bool)) public decryptionComplete;

    // ── Events ────────────────────────────────────────────────────────────────

    // ── View helpers ──────────────────────────────────────────────────────────

    /// @notice Returns the recovered message point after completeDecryption.
    function getRecoveredMessage(bytes32 rid, uint256 ctxtId)
        external view returns (uint256[2] memory)
    {
        require(decryptionComplete[rid][ctxtId], "Decryption not complete");
        return recoveredMessages[rid][ctxtId];
    }

    /// @notice Returns the ciphertext for inspection.
    function getCiphertext(bytes32 rid, uint256 ctxtId)
        external view returns (uint256 C1x, uint256 C1y, uint256 C2x, uint256 C2y)
    {
        Ciphertext storage c = ciphertexts[rid][ctxtId];
        return (c.C1x, c.C1y, c.C2x, c.C2y);
    }

    event CiphertextRegistered(bytes32 indexed rid, uint256 indexed ctxtId);
    event PartialDecryptionSubmitted(bytes32 indexed rid, uint256 indexed ctxtId, uint256 participantIdx);
    event DecryptionComplete(bytes32 indexed rid, uint256 indexed ctxtId, uint256 Mx, uint256 My);

    // ── Constructor ──────────────────────────────────────────────────────────

    constructor(address _coordinator) {
        coordinator = IDKGCoordinator(_coordinator);
    }

    // ── Public interface ──────────────────────────────────────────────────────

    /// @notice Register a ciphertext (C1, C2) encrypted under the DKG public key.
    ///         Caller is responsible for correctness of (C1, C2); the contract
    ///         does not validate that they form a valid ElGamal ciphertext.
    /// @dev    Reverts if the round is not in Done phase (PK not yet computed).
    function registerCiphertext(
        bytes32          rid,
        uint256[2] calldata C1,
        uint256[2] calldata C2
    ) external returns (uint256 ctxtId) {
        // Verify round is Done (getPublicKey reverts otherwise)
        coordinator.getPublicKey(rid);

        ctxtId = _nextCtxtId++;
        ciphertexts[rid][ctxtId] = Ciphertext({
            C1x: C1[0], C1y: C1[1],
            C2x: C2[0], C2y: C2[1]
        });
        emit CiphertextRegistered(rid, ctxtId);
    }

    /// @notice Submit a partial decryption δ_i = s_i · C1 with a Chaum-Pedersen proof.
    /// @param rid             Round identifier
    /// @param ctxtId          Ciphertext identifier (from registerCiphertext)
    /// @param delta           [deltaX, deltaY] — partial decryption point s_i · C1
    /// @param A               [Ax, Ay] — CP commitment k · G
    /// @param B               [Bx, By] — CP commitment k · C1
    /// @param z               CP response: k + e·s_i  (mod BJJ_ORDER)
    /// @param participantIdx  Caller's 1-indexed evaluation point
    function submitPartialDecryption(
        bytes32          rid,
        uint256          ctxtId,
        uint256[2] calldata delta,
        uint256[2] calldata A,
        uint256[2] calldata B,
        uint256          z,
        uint256          participantIdx
    ) external {
        require(coordinator.isParticipant(rid, msg.sender),              "Not a participant");
        require(coordinator.participantIndex(rid, msg.sender) == participantIdx, "Wrong index");
        require(!partialDecs[rid][ctxtId][participantIdx].submitted,     "Already submitted");
        require(!decryptionComplete[rid][ctxtId],                        "Already complete");

        Ciphertext storage ctxt = ciphertexts[rid][ctxtId];
        require(ctxt.C1x != 0 || ctxt.C1y != 0, "Ciphertext not registered");

        uint256[2] memory C1 = [ctxt.C1x, ctxt.C1y];
        uint256[2] memory Di = coordinator.getShareCommitment(rid, msg.sender);

        require(
            _verifyCPProof(BabyJubjub.generator(), C1, Di, delta, A, B, z),
            "Invalid CP proof"
        );

        partialDecs[rid][ctxtId][participantIdx] = PartialDec({
            deltaX:         delta[0],
            deltaY:         delta[1],
            Ax:             A[0],
            Ay:             A[1],
            Bx:             B[0],
            By:             B[1],
            z:              z,
            participantIdx: participantIdx,
            submitter:      msg.sender,
            submitted:      true
        });

        emit PartialDecryptionSubmitted(rid, ctxtId, participantIdx);
    }

    /// @notice Combine t partial decryptions to recover M = C2 − Σ λ_i · δ_i.
    /// @param indices  1-indexed participant evaluation points (length ≥ t for the round)
    /// @return M       Recovered message point [Mx, My]
    function completeDecryption(
        bytes32 rid,
        uint256 ctxtId,
        uint256[] calldata indices
    ) external returns (uint256[2] memory M) {
        require(!decryptionComplete[rid][ctxtId], "Already complete");
        require(indices.length >= 2,              "Need at least 2 partial decryptions");

        // Verify all partial decryptions were submitted
        for (uint256 k = 0; k < indices.length; k++) {
            require(
                partialDecs[rid][ctxtId][indices[k]].submitted,
                "Missing partial decryption"
            );
        }

        // Collect delta points
        uint256[2][] memory deltas = new uint256[2][](indices.length);
        for (uint256 k = 0; k < indices.length; k++) {
            PartialDec storage pd = partialDecs[rid][ctxtId][indices[k]];
            deltas[k] = [pd.deltaX, pd.deltaY];
        }

        // Δ = Σ λ_i · δ_i  (Lagrange combination at x=0)
        uint256[2] memory Delta = _lagrangeCombine(indices, deltas);

        // M = C2 − Δ  (point subtraction: add the negation)
        Ciphertext storage ctxt = ciphertexts[rid][ctxtId];
        uint256[2] memory C2    = [ctxt.C2x, ctxt.C2y];
        M = BabyJubjub.add(C2, BabyJubjub.negate(Delta));

        recoveredMessages[rid][ctxtId]  = M;
        decryptionComplete[rid][ctxtId] = true;
        emit DecryptionComplete(rid, ctxtId, M[0], M[1]);
    }

    // ── Internal: Chaum-Pedersen DLEQ verification ───────────────────────────

    /// @dev Fiat-Shamir Chaum-Pedersen: proves same discrete log in D_i=s·G and δ=s·C1.
    ///
    ///      Challenge (must match JS prover exactly):
    ///        e = keccak256(G.x, G.y, C1.x, C1.y, Di.x, Di.y,
    ///                      delta.x, delta.y, A.x, A.y, B.x, B.y) mod BJJ_ORDER
    ///
    ///      Verification equations:
    ///        z·G  == A + e·Di
    ///        z·C1 == B + e·delta
    function _verifyCPProof(
        uint256[2] memory G_pt,
        uint256[2] memory C1,
        uint256[2] memory Di,
        uint256[2] memory delta,
        uint256[2] memory A,
        uint256[2] memory B,
        uint256           z
    ) internal view returns (bool) {
        uint256 e = uint256(keccak256(abi.encodePacked(
            G_pt[0], G_pt[1],
            C1[0],   C1[1],
            Di[0],   Di[1],
            delta[0], delta[1],
            A[0],    A[1],
            B[0],    B[1]
        ))) % BabyJubjub.BJJ_ORDER;

        // Check 1: z·G == A + e·Di
        uint256[2] memory lhs1 = BabyJubjub.mul(G_pt, z);
        uint256[2] memory rhs1 = BabyJubjub.add(A, BabyJubjub.mul(Di, e));
        if (lhs1[0] != rhs1[0] || lhs1[1] != rhs1[1]) return false;

        // Check 2: z·C1 == B + e·delta
        uint256[2] memory lhs2 = BabyJubjub.mul(C1, z);
        uint256[2] memory rhs2 = BabyJubjub.add(B, BabyJubjub.mul(delta, e));
        return (lhs2[0] == rhs2[0] && lhs2[1] == rhs2[1]);
    }

    // ── Internal: Lagrange interpolation ─────────────────────────────────────

    /// @dev Δ = Σ_k λ_k · δ_k  where  λ_k = Π_{j≠k} x_j / (x_j − x_k)  mod BJJ_ORDER.
    function _lagrangeCombine(
        uint256[] calldata    indices,
        uint256[2][] memory   deltas
    ) internal view returns (uint256[2] memory result) {
        result = BabyJubjub.identity();
        uint256 ord = BabyJubjub.BJJ_ORDER;

        for (uint256 k = 0; k < indices.length; k++) {
            uint256 lambda  = _lagrangeCoeff(indices, k, ord);
            uint256[2] memory weighted = BabyJubjub.mul(deltas[k], lambda);
            result = BabyJubjub.add(result, weighted);
        }
    }

    /// @dev λ_k = Π_{j≠k} indices[j] / (indices[j] − indices[k])  mod BJJ_ORDER.
    ///      Handles unsigned subtraction: uses (ord − (ik − ij)) when ij < ik.
    function _lagrangeCoeff(
        uint256[] calldata indices,
        uint256            k,
        uint256            ord
    ) internal view returns (uint256 lambda) {
        uint256 num = 1;
        uint256 den = 1;
        uint256 ik  = indices[k];

        for (uint256 j = 0; j < indices.length; j++) {
            if (j == k) continue;
            uint256 ij   = indices[j];
            num          = mulmod(num, ij, ord);
            uint256 diff = ij >= ik ? ij - ik : ord - (ik - ij);
            den          = mulmod(den, diff, ord);
        }

        lambda = mulmod(num, BabyJubjub.modInv(den, ord), ord);
    }
}
