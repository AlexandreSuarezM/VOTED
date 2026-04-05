pragma circom 2.0.0;

include "scalar_mul_g.circom";
include "scalar_mul_any.circom";
include "point_add.circom";

// FeldmanVerify(t)
//
// Verifies one Feldman VSS consistency check in zero knowledge:
//   share · G  ==  Σ_{k=0}^{t-1}  idx^k · C[k]
//
// The prover supplies `share` = f(idx) as a PRIVATE input (computed off-chain,
// bounded in [0, subOrder)).  The polynomial coefficients a[k] are NOT needed
// here — they belong to the commitment-generation step in the Phase-4 circuit
// (where each C[k] = a[k]·G is verified separately with ScalarMulG).
//
// Keeping a[k] out of this template avoids a critical overflow bug: computing
// the scalar Horner Σ a[k]·idx^k in the BN254 native field can exceed the
// BN254 prime for idx ≥ 3, producing a wrapped scalar that disagrees with the
// point-level Horner (which reduces mod the subgroup order automatically).
//
// Template parameter:
//   t  — polynomial degree + 1  (threshold value, ≥ 1)
//
// Signals:
//   Private inputs: share      — pre-computed share f(idx), in [0, subOrder)
//   Public  inputs: idx        — evaluation point j
//                   C[t][2]    — Feldman commitments; C[k] = a[k]·G = [Cx, Cy]

template FeldmanVerify(t) {
    signal input idx;
    signal input C[t][2];
    signal input share;

    // ---------------------------------------------------------------
    // Step 1: lhs = share · G
    // ---------------------------------------------------------------
    component lhs_mul = ScalarMulG(254);
    lhs_mul.scalar <== share;

    // ---------------------------------------------------------------
    // Step 2: rhs = Σ idx^k · C[k]  via Horner on curve points
    //
    // rhs = C[0] + idx·(C[1] + idx·(C[2] + ... + idx·C[t-1]))
    //
    // Horner from the inside out:
    //   acc = C[t-1]
    //   for k = t-2 downto 0:  acc = idx · acc + C[k]
    //
    // The point-level Horner reduces the effective scalar mod subOrder
    // automatically through group arithmetic, so there is no overflow risk.
    // ---------------------------------------------------------------
    signal rhs_x[t];
    signal rhs_y[t];

    rhs_x[t-1] <== C[t-1][0];
    rhs_y[t-1] <== C[t-1][1];

    component step_mul[t-1];
    component step_add[t-1];

    for (var k = t-2; k >= 0; k--) {
        step_mul[k] = ScalarMulAny(254);
        step_mul[k].scalar <== idx;
        step_mul[k].Qx    <== rhs_x[k+1];
        step_mul[k].Qy    <== rhs_y[k+1];

        step_add[k] = PointAdd();
        step_add[k].x1   <== step_mul[k].Px;
        step_add[k].y1   <== step_mul[k].Py;
        step_add[k].x2   <== C[k][0];
        step_add[k].y2   <== C[k][1];

        rhs_x[k] <== step_add[k].xout;
        rhs_y[k] <== step_add[k].yout;
    }

    // ---------------------------------------------------------------
    // Step 3: Constrain lhs == rhs
    // ---------------------------------------------------------------
    lhs_mul.Px === rhs_x[0];
    lhs_mul.Py === rhs_y[0];
}
