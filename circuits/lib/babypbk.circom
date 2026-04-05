pragma circom 2.0.0;

// BabyPbk is already defined in circomlib's babyjub.circom.
// This file re-exports it under the same name so Phase 4 circuits
// can include a single local path instead of reaching into node_modules directly.
//
// Template: BabyPbk()
//   Private input:  in       — private key scalar (≤ 253 bits)
//   Public outputs: Ax, Ay  — BabyJubjub public key = sk · Base8

include "../../node_modules/circomlib/circuits/babyjub.circom";

// BabyPbk is now available for import via this file.
// Usage:
//   component pk = BabyPbk();
//   pk.in <== sk;
//   // pk.Ax, pk.Ay  are the public key coordinates
