pragma circom 2.0.0;

include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/escalarmulfix.circom";

template ScalarMulG(n_bits) {
    signal input scalar;
    signal output Px;
    signal output Py;

    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    component scalarBits = Num2Bits(n_bits);
    scalarBits.in <== scalar;

    component mul = EscalarMulFix(n_bits, BASE8);
    for (var i = 0; i < n_bits; i++) {
        mul.e[i] <== scalarBits.out[i];
    }

    Px <== mul.out[0];
    Py <== mul.out[1];
}
