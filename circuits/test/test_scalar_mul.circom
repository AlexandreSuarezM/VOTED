pragma circom 2.0.0;

include "../lib/scalar_mul_g.circom";
include "../lib/scalar_mul_any.circom";
include "../lib/point_add.circom";
include "../lib/poseidon_wrappers.circom";

template TestScalarMul() {
    signal input scalarG;
    signal input scalarAny;
    signal input Qx;
    signal input Qy;

    signal output scalarGPx;
    signal output scalarGPy;
    signal output scalarAnyPx;
    signal output scalarAnyPy;
    signal output sumPx;
    signal output sumPy;
    signal output hash2;
    signal output hash4;

    component mulG = ScalarMulG(254);
    mulG.scalar <== scalarG;
    scalarGPx <== mulG.Px;
    scalarGPy <== mulG.Py;

    component mulAny = ScalarMulAny(254);
    mulAny.scalar <== scalarAny;
    mulAny.Qx <== Qx;
    mulAny.Qy <== Qy;
    scalarAnyPx <== mulAny.Px;
    scalarAnyPy <== mulAny.Py;

    component add = PointAdd();
    add.x1 <== Qx;
    add.y1 <== Qy;
    add.x2 <== Qx;
    add.y2 <== Qy;
    sumPx <== add.xout;
    sumPy <== add.yout;

    component h2 = PoseidonHash2();
    h2.in0 <== sumPx;
    h2.in1 <== sumPy;
    hash2 <== h2.out;

    component h4 = PoseidonHash4();
    h4.in0 <== Qx;
    h4.in1 <== Qy;
    h4.in2 <== sumPx;
    h4.in3 <== sumPy;
    hash4 <== h4.out;
}

component main = TestScalarMul();
