pragma circom 2.0.0;

include "../../node_modules/circomlib/circuits/poseidon.circom";

template PoseidonHash2() {
    signal input in0;
    signal input in1;
    signal output out;

    component h = Poseidon(2);
    h.inputs[0] <== in0;
    h.inputs[1] <== in1;
    out <== h.out;
}

template PoseidonHash4() {
    signal input in0;
    signal input in1;
    signal input in2;
    signal input in3;
    signal output out;

    component h = Poseidon(4);
    h.inputs[0] <== in0;
    h.inputs[1] <== in1;
    h.inputs[2] <== in2;
    h.inputs[3] <== in3;
    out <== h.out;
}
