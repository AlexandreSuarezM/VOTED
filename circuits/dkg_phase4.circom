pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/comparators.circom";
include "./lib/scalar_mul_g.circom";
include "./lib/feldman_verify.circom";
include "./lib/elgamal_enc_verify.circom";

// DKG Phase 4 circuit for the test case n=5, t=3.
//
// Paper alignment:
//   - Verifies Ci(k) = ai(k) * G for k = 0..t-1.
//   - Verifies Feldman equations for every j != self_idx.
//   - Verifies ElGamal encryption for every j != self_idx.
//
// Important implementation note:
//   The paper describes shares si(j) as in-circuit computations from ai(k).
//   In Circom over BN254, native arithmetic is modulo Fr (babyjub.F.p), while
//   share arithmetic must be modulo the BabyJubjub subgroup order q. Rather
//   than performing unsound native-field Horner arithmetic, we accept the
//   shares as auxiliary private witness values and bind them to the committed
//   polynomial via the Feldman equations plus Ci(k) = ai(k) * G checks.
//
// Self-index handling convention:
//   The public Ei array is ordered by the natural participant order with
//   self_idx removed. For n=5:
//     self_idx=1 -> recipients [2,3,4,5]
//     self_idx=2 -> recipients [1,3,4,5]
//     self_idx=3 -> recipients [1,2,4,5]
//     self_idx=4 -> recipients [1,2,3,5]
//     self_idx=5 -> recipients [1,2,3,4]
//
// Public inputs:
//   params[3] = [rid, n, t]
//   self_idx
//   pub[5][2]
//   Ci[3][2]
//   Ei[4][3] = [Rx, Ry, sigma] for each recipient j != self_idx
//
// Private inputs:
//   a[3]
//   r[4]
//   shares[4]   (auxiliary witness values si(j))

template DKGPhase4_5_3() {
    signal input params[3];
    signal input self_idx;
    signal input pub[5][2];
    signal input Ci[3][2];
    signal input Ei[4][3];

    signal input a[3];
    signal input r[4];
    signal input shares[4];

    // ── Bind protocol parameters with quadratic zero-checks ─────────────────
    // DO NOT use `params[1] === 5` (linear equality). Circom's O2 optimizer
    // substitutes params[1] = 5 everywhere, removing params[1] from the R1CS.
    // A signal absent from the R1CS gets IC = identity in Groth16 and is
    // non-binding — a prover could submit any value after proof generation.
    //
    // (x - c)^2 === 0 forces x into the R1CS multiplication matrices (A and B)
    // and still enforces x = c (since x = c is the only square-root of 0 in Fq).
    signal _n_diff <== params[1] - 5;
    signal _n_sq   <== _n_diff * _n_diff;
    _n_sq === 0;

    signal _t_diff <== params[2] - 3;
    signal _t_sq   <== _t_diff * _t_diff;
    _t_sq === 0;

    // Constrain self_idx to be exactly one of {1,2,3,4,5}.
    component selfIs[5];
    signal selfOneHot[5];
    signal selfSum;
    for (var i = 0; i < 5; i++) {
        selfIs[i] = IsEqual();
        selfIs[i].in[0] <== self_idx;
        selfIs[i].in[1] <== i + 1;
        selfOneHot[i] <== selfIs[i].out;
    }
    var selfLc = 0;
    for (var i = 0; i < 5; i++) {
        selfLc += selfOneHot[i];
    }
    selfSum <== selfLc;
    selfSum === 1;

    // Check 1 from the paper: Ci(k) = ai(k) * G.
    component commitCheck[3];
    for (var k = 0; k < 3; k++) {
        commitCheck[k] = ScalarMulG(254);
        commitCheck[k].scalar <== a[k];
        commitCheck[k].Px === Ci[k][0];
        commitCheck[k].Py === Ci[k][1];
    }

    // Recipient indices per ciphertext slot as a function of self_idx.
    var recipientMap[4][5] = [
        [2, 1, 1, 1, 1],
        [3, 3, 2, 2, 2],
        [4, 4, 4, 3, 3],
        [5, 5, 5, 5, 4]
    ];

    signal recipientIdx[4];
    signal recipientPubX[4];
    signal recipientPubY[4];

    component recipientIsEq[4][5];
    signal recipientPubPartX[4][5];
    signal recipientPubPartY[4][5];

    for (var s = 0; s < 4; s++) {
        var idxLc = 0;
        for (var m = 0; m < 5; m++) {
            idxLc += selfOneHot[m] * recipientMap[s][m];
        }
        recipientIdx[s] <== idxLc;

        for (var j = 0; j < 5; j++) {
            recipientIsEq[s][j] = IsEqual();
            recipientIsEq[s][j].in[0] <== recipientIdx[s];
            recipientIsEq[s][j].in[1] <== j + 1;
            recipientPubPartX[s][j] <== recipientIsEq[s][j].out * pub[j][0];
            recipientPubPartY[s][j] <== recipientIsEq[s][j].out * pub[j][1];
        }

        var pubXLc = 0;
        var pubYLc = 0;
        for (var j = 0; j < 5; j++) {
            pubXLc += recipientPubPartX[s][j];
            pubYLc += recipientPubPartY[s][j];
        }
        recipientPubX[s] <== pubXLc;
        recipientPubY[s] <== pubYLc;
    }

    // Check 2 from the paper: Feldman consistency for all j != self_idx.
    component feldman[4];
    for (var s = 0; s < 4; s++) {
        feldman[s] = FeldmanVerify(3);
        feldman[s].idx <== recipientIdx[s];
        feldman[s].share <== shares[s];
        for (var k = 0; k < 3; k++) {
            feldman[s].C[k][0] <== Ci[k][0];
            feldman[s].C[k][1] <== Ci[k][1];
        }
    }

    // Checks 3 and 4 from the paper: correct ciphertext points and masked shares.
    component encVerify[4];
    for (var s = 0; s < 4; s++) {
        encVerify[s] = ElGamalEncVerify();
        encVerify[s].r <== r[s];
        encVerify[s].share <== shares[s];
        encVerify[s].pubJx <== recipientPubX[s];
        encVerify[s].pubJy <== recipientPubY[s];
        encVerify[s].R_outx <== Ei[s][0];
        encVerify[s].R_outy <== Ei[s][1];
        encVerify[s].sigma_out <== Ei[s][2];
    }

    // ── Force all public signals into R1CS multiplication matrices ───────────
    //
    // Circom O2 substitutes signals that appear ONLY in linear contexts out of
    // the R1CS. A signal absent from the R1CS has IC = identity in Groth16 and
    // is completely non-binding — the prover can submit any value for it.
    //
    // Affected signals:
    //   params[0] (rid)  — never constrained at all
    //   Ci[k][0..1]      — appear only in linear === and <== (commitCheck output equality, feldman input)
    //   Ei[s][0..2]      — appear only in linear <== (encVerify output equality)
    //
    // `signal _b <== X * X` compiles to: A·w = X, B·w = X, C·w = _b.
    // X now appears in both multiplication matrices → non-trivial IC coefficient.

    // Bind params[0] (rid)
    signal _rid_bind <== params[0] * params[0];

    // Bind Ci commitment points
    signal _ci_bind[3][2];
    for (var k = 0; k < 3; k++) {
        _ci_bind[k][0] <== Ci[k][0] * Ci[k][0];
        _ci_bind[k][1] <== Ci[k][1] * Ci[k][1];
    }

    // Bind Ei ciphertext components
    signal _ei_bind[4][3];
    for (var s = 0; s < 4; s++) {
        _ei_bind[s][0] <== Ei[s][0] * Ei[s][0];
        _ei_bind[s][1] <== Ei[s][1] * Ei[s][1];
        _ei_bind[s][2] <== Ei[s][2] * Ei[s][2];
    }
}

component main {public [params, self_idx, pub, Ci, Ei]} = DKGPhase4_5_3();
