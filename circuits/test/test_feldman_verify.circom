pragma circom 2.0.0;

include "../lib/feldman_verify.circom";

// Test harness for FeldmanVerify with t=3.
// Public inputs:  idx, C[3][2]
// Private inputs: share

component main {public [idx, C]} = FeldmanVerify(3);
