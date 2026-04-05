// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Test-only verifier. Returns a configurable result so we can test
///         both the happy path (valid proof) and the rejection path (bad proof).
contract MockVerifier {
    bool public shouldAccept = true;

    function setAccept(bool _accept) external {
        shouldAccept = _accept;
    }

    function verifyProof(
        uint256[2]    calldata,
        uint256[2][2] calldata,
        uint256[2]    calldata,
        uint256[32]   calldata
    ) external view returns (bool) {
        return shouldAccept;
    }
}
