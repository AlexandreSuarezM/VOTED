// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title BabyJubjub
 * @notice Pure-Solidity arithmetic on the BabyJubjub twisted Edwards curve (EIP-2494).
 *
 * Curve equation: a·x² + y² = 1 + d·x²·y²   (over F_{BN254_P})
 * Parameters:
 *   BN254_P   = 21888242871839275222246405745257275088548364400416034343698204186575808495617
 *   a         = 168700
 *   d         = 168696
 * Subgroup order:
 *   BJJ_ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041
 * Generator Base8:
 *   Gx = 5299619240641551281634865583518297030282874472190772894086521144482721001553
 *   Gy = 16950150798460657717958625567821834550301663161624707787222815936182638968203
 *
 * Points are represented as uint256[2]: [x, y].
 * Identity element: (0, 1).
 *
 * All internal functions are inlined at call sites (no DELEGATECALL).
 */
library BabyJubjub {

    uint256 internal constant BN254_P =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    // Subgroup order (from circomlibjs babyjub.subOrder)
    uint256 internal constant BJJ_ORDER =
        2736030358979909402780800718157159386076813972158567259200215660948447373041;

    uint256 internal constant BJJ_A = 168700;
    uint256 internal constant BJJ_D = 168696;

    // Base8 generator (circomlib convention)
    uint256 internal constant GX =
        5299619240641551281634865583518297030282874472190772894086521144482721001553;
    uint256 internal constant GY =
        16950150798460657717958625567821834550301663161624707787222815936182638968203;

    // ── Constructors ──────────────────────────────────────────────────────────

    function identity() internal pure returns (uint256[2] memory p) {
        p[0] = 0;
        p[1] = 1;
    }

    function generator() internal pure returns (uint256[2] memory p) {
        p[0] = GX;
        p[1] = GY;
    }

    // ── Curve operations ──────────────────────────────────────────────────────

    /// @dev Negate: (x, y) → (BN254_P - x, y). Identity maps to itself.
    function negate(uint256[2] memory P) internal pure returns (uint256[2] memory R) {
        R[0] = P[0] == 0 ? 0 : BN254_P - P[0];
        R[1] = P[1];
    }

    /// @dev Twisted Edwards point addition P + Q.
    ///      Formula (complete — handles identity without special-casing):
    ///        x3 = (x1·y2 + y1·x2) / (1 + d·x1·x2·y1·y2)
    ///        y3 = (y1·y2 − a·x1·x2) / (1 − d·x1·x2·y1·y2)
    function add(uint256[2] memory P, uint256[2] memory Q)
        internal view returns (uint256[2] memory R)
    {
        uint256 pp = BN254_P;

        uint256 x1x2      = mulmod(P[0], Q[0], pp);
        uint256 y1y2      = mulmod(P[1], Q[1], pp);
        uint256 dx1x2y1y2 = mulmod(mulmod(BJJ_D, x1x2, pp), y1y2, pp);

        uint256 numX = addmod(mulmod(P[0], Q[1], pp), mulmod(P[1], Q[0], pp), pp);
        uint256 numY = addmod(y1y2, pp - mulmod(BJJ_A, x1x2, pp), pp);
        uint256 denX = addmod(1, dx1x2y1y2, pp);
        uint256 denY = addmod(1, pp - dx1x2y1y2, pp);

        R[0] = mulmod(numX, modInv(denX, pp), pp);
        R[1] = mulmod(numY, modInv(denY, pp), pp);
    }

    /// @dev Scalar multiplication: scalar · P using double-and-add.
    ///      scalar is reduced mod BJJ_ORDER before use.
    ///      O(log scalar) point additions — up to ~251 iterations for full-size scalars.
    function mul(uint256[2] memory P, uint256 scalar)
        internal view returns (uint256[2] memory R)
    {
        R = identity();
        uint256[2] memory Q = P;
        uint256 s = scalar % BJJ_ORDER;

        while (s > 0) {
            if (s & 1 == 1) R = add(R, Q);
            Q = add(Q, Q);
            s >>= 1;
        }
    }

    // ── Modular arithmetic ────────────────────────────────────────────────────

    /// @dev Modular inverse via Fermat's little theorem: a^(p-2) mod p.
    ///      Uses the EVM ModExp precompile (EIP-198, 0x05).
    function modInv(uint256 a, uint256 p) internal view returns (uint256) {
        return modExp(a, p - 2, p);
    }

    /// @dev Modular exponentiation using EVM precompile 0x05 (EIP-198).
    function modExp(uint256 base, uint256 exponent, uint256 modulus)
        internal view returns (uint256 result)
    {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr,            0x20) // base length
            mstore(add(ptr, 0x20), 0x20) // exp  length
            mstore(add(ptr, 0x40), 0x20) // mod  length
            mstore(add(ptr, 0x60), base)
            mstore(add(ptr, 0x80), exponent)
            mstore(add(ptr, 0xa0), modulus)
            let ok := staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)
            if iszero(ok) { revert(0, 0) }
            result := mload(ptr)
        }
    }
}
