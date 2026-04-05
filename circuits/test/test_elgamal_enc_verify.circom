pragma circom 2.0.0;

include "../lib/elgamal_enc_verify.circom";

// Test harness for ElGamalEncVerify.
// Public inputs:  pubJx, pubJy, R_outx, R_outy, sigma_out
// Private inputs: r, share

component main {public [pubJx, pubJy, R_outx, R_outy, sigma_out]} = ElGamalEncVerify();
