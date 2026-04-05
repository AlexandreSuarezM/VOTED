pragma circom 2.0.0;

include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/escalarmulany.circom";

template ScalarMulAny(n_bits) {
    signal input scalar;
    signal input Qx;
    signal input Qy;
    signal output Px;
    signal output Py;

    component scalarBits = Num2Bits(n_bits);
    scalarBits.in <== scalar;

    component mul = EscalarMulAny(n_bits);
    for (var i = 0; i < n_bits; i++) {
        mul.e[i] <== scalarBits.out[i];
    }

    mul.p[0] <== Qx;
    mul.p[1] <== Qy;

    Px <== mul.out[0];
    Py <== mul.out[1];
}
