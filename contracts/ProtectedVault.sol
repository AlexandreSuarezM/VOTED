// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./BabyJubjub.sol";

// ---------------------------------------------------------------------------
// Interfaces consumed from already-deployed contracts
// ---------------------------------------------------------------------------

interface IDKGCoordinator {
    function getPublicKey(bytes32 rid) external view returns (uint256[2] memory);
}

interface IThresholdDecrypt {
    function registerCiphertext(
        bytes32          rid,
        uint256[2] calldata C1,
        uint256[2] calldata C2
    ) external returns (uint256 ctxtId);

    function completeDecryption(
        bytes32             rid,
        uint256             ctxtId,
        uint256[] calldata  indices
    ) external returns (uint256[2] memory M);
}

// ---------------------------------------------------------------------------
// ProtectedVault
//
// A threshold-guarded ETH vault.  A transfer only executes when t-of-n DKG
// participants submit valid partial decryptions of the encrypted transfer intent.
//
// End-to-end flow:
//   1. proposeTransfer  — user locks ETH and commits to (recipient, amount) via
//                         an ElGamal ciphertext (C1, C2) where:
//                           C2 = amount·G + r·PK
//   2. Nodes call ThresholdDecrypt.submitPartialDecryption (not this contract)
//   3. executeTransfer  — anyone calls once t partials are in; this contract:
//                           a. calls completeDecryption → M
//                           b. verifies  amount·G == M   (amount commitment)
//                           c. transfers `amount` wei to `to`
//
// Security note on the amount commitment:
//   amount·G is computed on-chain via BabyJubjub.mul after decryption.
//   Because the scalar is taken mod BJJ_ORDER, amounts up to ~2^251 wei are
//   representable (far larger than any realistic ETH value).
// ---------------------------------------------------------------------------
contract ProtectedVault {

    IDKGCoordinator  public immutable coordinator;
    IThresholdDecrypt public immutable thresholdDecrypt;

    struct Request {
        bytes32         rid;      // DKG round that guards this transfer
        uint256         ctxtId;   // ciphertext registered in ThresholdDecrypt
        address payable to;       // recipient
        uint256         amount;   // locked ETH (wei)
        bool            executed;
    }

    uint256                     public nextReqId;
    mapping(uint256 => Request) public requests;

    event TransferProposed(
        uint256 indexed reqId,
        bytes32 indexed rid,
        address indexed to,
        uint256 amount
    );
    event TransferExecuted(
        uint256 indexed reqId,
        address indexed to,
        uint256 amount
    );
    event TransferFailed(
        uint256 indexed reqId,
        string  reason
    );

    constructor(address _coordinator, address _thresholdDecrypt) {
        coordinator      = IDKGCoordinator(_coordinator);
        thresholdDecrypt = IThresholdDecrypt(_thresholdDecrypt);
    }

    // ── Propose ───────────────────────────────────────────────────────────────

    /// @notice Lock ETH and commit to a transfer intent.
    ///         The DKG round `rid` must be in Done phase (PK available).
    ///
    /// @param rid      DKG round whose participants will authorise the transfer
    /// @param to       Recipient address
    /// @param amount   Amount in wei — must equal msg.value
    /// @param C1       ElGamal ephemeral key:  C1 = r · G
    /// @param C2       ElGamal ciphertext:     C2 = amount·G + r·PK
    /// @return reqId   Request identifier
    function proposeTransfer(
        bytes32          rid,
        address payable  to,
        uint256          amount,
        uint256[2] calldata C1,
        uint256[2] calldata C2
    ) external payable returns (uint256 reqId) {
        require(msg.value == amount, "msg.value must equal amount");
        require(to != address(0),   "Recipient is zero address");
        require(amount > 0,         "Amount must be non-zero");

        // Reverts if round is not Done (PK not yet available)
        coordinator.getPublicKey(rid);

        // Register ciphertext — returns an ID used to collect partial decryptions
        uint256 ctxtId = thresholdDecrypt.registerCiphertext(rid, C1, C2);

        reqId = nextReqId++;
        requests[reqId] = Request({
            rid:      rid,
            ctxtId:   ctxtId,
            to:       to,
            amount:   amount,
            executed: false
        });

        emit TransferProposed(reqId, rid, to, amount);
    }

    // ── Execute ───────────────────────────────────────────────────────────────

    /// @notice Complete the transfer once t partial decryptions have been submitted
    ///         to ThresholdDecrypt by the DKG participants.
    ///
    ///         Steps:
    ///          1. Call completeDecryption → M (aggregate DL equality check on-chain)
    ///          2. Verify amount·G == M  (commitment integrity)
    ///          3. Transfer locked ETH to `to`
    ///
    /// @param reqId    Request identifier (from proposeTransfer)
    /// @param indices  1-indexed evaluation points of the t participants who submitted
    function executeTransfer(
        uint256            reqId,
        uint256[] calldata indices
    ) external {
        Request storage req = requests[reqId];
        require(!req.executed,   "Already executed");
        require(indices.length >= 2, "Need at least 2 partial decryptions");

        req.executed = true; // re-entrancy guard (set before external calls)

        // Step 1 — combine partial decryptions → M
        uint256[2] memory M = thresholdDecrypt.completeDecryption(
            req.rid,
            req.ctxtId,
            indices
        );

        // Step 2 — verify the amount commitment: amount·G must equal M
        uint256[2] memory commitment = BabyJubjub.mul(BabyJubjub.generator(), req.amount);
        if (commitment[0] != M[0] || commitment[1] != M[1]) {
            emit TransferFailed(reqId, "Amount commitment mismatch");
            // Refund to caller rather than locking ETH forever
            (bool ok, ) = payable(msg.sender).call{ value: req.amount }("");
            require(ok, "Refund failed");
            return;
        }

        // Step 3 — transfer ETH to recipient
        emit TransferExecuted(reqId, req.to, req.amount);
        (bool sent, ) = req.to.call{ value: req.amount }("");
        require(sent, "ETH transfer failed");
    }

    /// @dev Allow direct ETH deposits (pre-fund the vault for future requests).
    receive() external payable {}
}
