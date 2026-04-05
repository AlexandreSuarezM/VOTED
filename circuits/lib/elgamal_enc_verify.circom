pragma circom 2.0.0;

include "scalar_mul_g.circom";
include "scalar_mul_any.circom";
include "poseidon_wrappers.circom";

// ElGamalEncVerify()
//
// Verifies one Hashed-ElGamal encryption in zero knowledge.
// Given private (r, share) and public (pubJ, R_out, sigma_out), the circuit
// constrains that the prover knows randomness r and share such that:
//
//   R_out   = r · G                         (ephemeral key)
//   S       = r · pubJ                      (shared secret)
//   pad     = Poseidon(S.x, S.y)            (2-input Poseidon — matches lib/elgamal.js)
//   sigma_out === share + pad               (masked share)
//
// The Poseidon arity is fixed at 2 inputs (S.x, S.y), consistent with
// the JS implementation in lib/elgamal.js (see comment on line 57–58).
//
// Signals:
//   Private inputs:
//     r          — encryption randomness scalar
//     share      — plaintext share value
//
//   Public inputs:
//     pubJx      — recipient public key x-coordinate
//     pubJy      — recipient public key y-coordinate
//     R_outx     — ciphertext ephemeral point x
//     R_outy     — ciphertext ephemeral point y
//     sigma_out  — ciphertext masked scalar

template ElGamalEncVerify() {
    signal input r;
    signal input share;

    signal input pubJx;
    signal input pubJy;
    signal input R_outx;
    signal input R_outy;
    signal input sigma_out;

    // ---------------------------------------------------------------
    // Step 1: R_expected = r · G,  constrain  R_expected == R_out
    // ---------------------------------------------------------------
    component r_mul = ScalarMulG(254);
    r_mul.scalar <== r;

    r_mul.Px === R_outx;
    r_mul.Py === R_outy;

    // ---------------------------------------------------------------
    // Step 2: S = r · pubJ  (Diffie-Hellman shared secret point)
    // ---------------------------------------------------------------
    component s_mul = ScalarMulAny(254);
    s_mul.scalar <== r;
    s_mul.Qx    <== pubJx;
    s_mul.Qy    <== pubJy;

    // ---------------------------------------------------------------
    // Step 3: pad = Poseidon(S.x, S.y)
    // ---------------------------------------------------------------
    component h = PoseidonHash2();
    h.in0 <== s_mul.Px;
    h.in1 <== s_mul.Py;

    // ---------------------------------------------------------------
    // Step 4: sigma_out === share + pad
    // ---------------------------------------------------------------
    sigma_out === share + h.out;
}
