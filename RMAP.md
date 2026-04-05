# NI-DKG Implementation Roadmap

## Chunked, Priority-Ordered Guide to a Functional Product

**Goal:** Transform the current scaffold into a working NI-DKG implementation where real ZK proofs are generated, verified on-chain, and threshold decryption produces correct results.

**Ordering principle:** Each chunk builds on the previous ones. The first chunks fix what's broken so the system can be tested at all; later chunks add missing protocol features; final chunks harden for production.

---

## How to use this document

Each chunk follows this structure:

- **What:** What you're building/fixing
- **Why now:** Why this blocks everything after it
- **Inputs:** What files/artifacts you need before starting
- **Deliverables:** What exists when the chunk is done
- **Acceptance test:** How you know it works
- **Estimated effort:** T-shirt size (S/M/L/XL)

---

## PHASE I — MAKE THE CRYPTOGRAPHY REAL

*Nothing else matters until the core math works. These chunks replace all stub/fake cryptography with real implementations.*

---

### Chunk 1: BabyJubjub + Poseidon Test Harness

**What:** Create a standalone JS test file that confirms your BabyJubjub and Poseidon primitives work correctly, independently of Circom or Solidity. This is the foundation everything else is built on.

**Why now:** Every subsequent chunk depends on correct field arithmetic. If you get the wrong generator, wrong field order, or wrong Poseidon parameterization here, every proof and every contract will silently produce wrong results.

**Tasks:**

1. Install `circomlibjs` and confirm you can call `buildBabyjub()` and `buildPoseidon()`.
2. Write a test that:
   - Creates a BabyJubjub keypair `(sk, pk = sk · Base8)`.
   - Verifies `pk` is on the curve.
   - Performs scalar multiplication and point addition.
   - Hashes a point with Poseidon and gets a deterministic scalar.
3. **Critical: determine and document the field order.** Print `babyjub.subOrder` and confirm it equals `0x060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f1`. This is the order you must use for ALL share arithmetic.
4. Print `babyjub.F.p` (the base field = BN254 scalar field) and confirm it equals `0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`. Document clearly: base field ≠ subgroup order.
5. Write a Shamir secret sharing test: pick a secret `σ`, build polynomial `f(x)` of degree `t-1` with `f(0) = σ`, evaluate at points 1..n, reconstruct via Lagrange interpolation, verify you get `σ` back. All arithmetic must be mod `subOrder`.

**Deliverables:**
- `test/crypto_primitives.test.js` — passing test suite
- `docs/field_constants.md` — document with the two field orders and when to use each

**Acceptance test:** All tests pass. Lagrange reconstruction returns the original secret for random polynomials with t=3, n=5.

**Effort:** S (1–2 days)

---

### Chunk 2: Hashed ElGamal Encryption — Real Implementation

**What:** Replace the fake encryption (`R = Base8, sigma = s`) with a real Hashed ElGamal implementation in JS that matches the paper's Appendix 4.

**Why now:** Phase 4 of the DKG requires encrypting shares. The circuit will verify this encryption. If the off-chain encryption doesn't match the circuit's expectations, proofs will fail.

**Tasks:**

1. Implement `encryptShare(pubJ, share, r)` in JS:
   ```
   R = r · G
   S = r · pubJ
   pad = Poseidon(S.x, S.y)   // or Poseidon(R.x, R.y, S.x, S.y) — decide and document
   sigma = share + pad  (mod subOrder)
   return (R, sigma)
   ```
2. Implement `decryptShare(skJ, R, sigma)`:
   ```
   S' = skJ · R
   pad' = Poseidon(S'.x, S'.y)
   share = sigma - pad'  (mod subOrder)
   return share
   ```
3. Write a round-trip test: encrypt a share, decrypt it, verify you get the original.
   1. **Decision required:** Decide the exact Poseidon input format. The paper mentions `Hash(S)` mapping a point to a scalar. Options:
      - `Poseidon(S.x, S.y)` — 2-input Poseidon
      - `Poseidon(R.x, R.y, S.x, S.y)` — 4-input Poseidon (paper mentions this as an option)
      - Document the choice. The Circom circuit MUST use the same Poseidon arity.

   **Deliverables:**
   - `lib/elgamal.js` — real encryption/decryption functions
   - Tests in `test/elgamal.test.js`

   **Acceptance test:** 100 random encrypt-decrypt round trips all succeed. Decryption with wrong key fails.

**Effort:** S (1–2 days)

---

### Chunk 3: Circom Subcircuits — Scalar Multiplication & Point Addition

**What:** Build the three missing Circom subcircuit templates that the Phase 4 circuit depends on. This chunk builds only the **leaf components**; wiring them into the full circuit is Chunk 5.

**Why now:** The Phase 4 circuit references `BabyPbk`, `FeldmanVerify`, and `ElGamalEncVerify`, none of which exist. You cannot compile any circuit without them.

**Tasks:**

1. **`ScalarMulG(n_bits)` template** — computes `P = scalar · G` for BabyJubjub generator.
   - Use `circomlib/circuits/escalarmulfix.circom` with `EscalarMulFix(254)` and the BabyJubjub Base8 point as the base.
   - Input: `signal input scalar` (254 bits)
   - Output: `signal output Px, Py`
   - Test: verify that `ScalarMulG(sk) == pk` for a known keypair.

2. **`ScalarMulAny(n_bits)` template** — computes `P = scalar · Q` for arbitrary point Q.
   - Use `circomlib/circuits/escalarmulany.circom`.
   - Input: `signal input scalar`, `signal input Qx, Qy`
   - Output: `signal output Px, Py`
   - Test: verify `2 · G == G + G` using this template.

3. **`PointAdd` template** — wrapper around `circomlib/circuits/babyjub.circom` `BabyAdd()`.
   - Simple wrapper for readability.

4. **`PoseidonHash2` and `PoseidonHash4` templates** — wrappers around `circomlib/circuits/poseidon.circom`.
   - Must match the arity decision from Chunk 2.

5. Write a small test circuit for each subcircuit. Compile with `circom`, generate witness with known values from Chunk 1's JS tests, and verify the outputs match.

**Deliverables:**
- `circuits/lib/scalar_mul_g.circom`
- `circuits/lib/scalar_mul_any.circom`
- `circuits/lib/point_add.circom`
- `circuits/lib/poseidon_wrappers.circom`
- `circuits/test/test_scalar_mul.circom` + witness generation test
- Compilation succeeds for all subcircuits

**Acceptance test:** For each subcircuit, compute the expected output in JS (from Chunk 1), generate a Circom witness with the same inputs, and verify the outputs match exactly.

**Effort:** M (3–5 days)

---

### Chunk 4: Circom Subcircuits — Feldman Verify & ElGamal Verify

**What:** Build the two composite subcircuits using the leaf components from Chunk 3.

**Why now:** These are the two protocol-specific verification gadgets the Phase 4 circuit needs.

**Tasks:**

1. **`FeldmanVerify(t)` template:**
   - Inputs: `signal input idx` (evaluation point j), `signal input C[t][2]` (commitments), `signal input a[t]` (polynomial coefficients — private)
   - In-circuit:
     - Compute `share = Σ a[k] · idx^k (mod subOrder)` — polynomial evaluation
     - Compute `lhs = share · G` using `ScalarMulG`
     - Compute `rhs = Σ idx^k · C[k]` using `ScalarMulAny` and `PointAdd`
     - Constrain `lhs.x === rhs.x` and `lhs.y === rhs.y`
   - **Design note:** The polynomial evaluation `Σ a[k] · idx^k` must use Horner's method for efficiency: `share = a[t-1]`, then `share = share · idx + a[t-2]`, etc. This avoids expensive `idx^k` computations.

2. **`ElGamalEncVerify()` template:**
   - Inputs: `signal input r` (private randomness), `signal input pubJ[2]` (recipient public key), `signal input share` (private share value), `signal input R_out[2]` (public R point), `signal input sigma_out` (public encrypted scalar)
   - In-circuit:
     - Compute `R_expected = r · G` using `ScalarMulG`
     - Constrain `R_expected == R_out`
     - Compute `S = r · pubJ` using `ScalarMulAny`
     - Compute `pad = Poseidon(S.x, S.y)` (matching Chunk 2 decision)
     - Constrain `sigma_out === share + pad`

3. Write test circuits and witness-generation tests for each. Use the JS crypto from Chunks 1–2 to compute expected values.

**Deliverables:**
- `circuits/lib/feldman_verify.circom`
- `circuits/lib/elgamal_enc_verify.circom`
- Passing witness-generation tests

**Acceptance test:** Generate random polynomial coefficients and recipient keys in JS. Compute shares, commitments, and encrypted shares. Feed the same values to the Circom circuits as witnesses. Witness generation succeeds (constraints are satisfied).

**Effort:** M (3–5 days)

---

### Chunk 5: Complete Phase 4 Circuit

**What:** Wire the subcircuits from Chunks 3–4 into the full `dkg_phase4.circom` circuit matching the paper's Section 5.2 Phase 4 specification.

**Why now:** This is the core DKG circuit — without it, no real ZK proofs can be generated for Phase 4.

**Tasks:**

1. **Fix the participant index handling:**
   - Add `signal input self_idx` as a public input — the index of the participant generating the proof.
   - The circuit must iterate over all `j ∈ {1, ..., n}` where `j ≠ self_idx`.
   - This requires `n-1` Feldman checks and `n-1` encryption checks.
   - **Implementation detail:** Since Circom cannot do conditional iteration, use a mask or compute for all `n` indices and constrain the self-index share to be ignored. Alternatively, the off-chain code can re
 - order inputs so that the prover's own index is always last, and the circuit processes indices 1 to n-1. Document the convention.

2. **Wire the four verification checks from the paper:**
   - Check 1: `C_i(k) = a_i(k) · G` for k = 0..t-1 — use `ScalarMulG` for each coefficient.
   - Check 2 (optional — see audit note on redundancy): `s_i(j) · G = Σ j^k · C_i(k)` — use `FeldmanVerify`. If you decide to omit this for circuit size, document the decision.
   - Check 3: `R_i(j) = r_{i,j} · G` — included inside `ElGamalEncVerify`.
   - Check 4: `σ_i(j) = s_i(j) + Hash(r_{i,j} · pub_j)` — included inside `ElGamalEncVerify`.

3. **Define the public/private input layout:**
   ```
   Private inputs:
     a[t]        — polynomial coefficients
     r[n-1]      — encryption randomness scalars

   Public inputs:
     params[3]   — [rid, n, t]
     self_idx     — this participant's index
     pub[n][2]   — all participants' public keys
     Ci[t][2]    — this participant's commitments
     Ei[n-1][3]  — encrypted shares: [Rx, Ry, sigma] for each j ≠ i
   ```

4. **Compile the circuit for `(n=5, t=3)` as the test case.**
   ```bash
   circom circuits/dkg_phase4.circom --r1cs --wasm --sym -o build/
   ```
   Note the constraint count — it will be large (expect 50k–200k constraints depending on scalar-mul implementation).

5. **Run Groth16 setup:**
   ```bash
   snarkjs groth16 setup build/dkg_phase4.r1cs pot_final.ptau build/dkg_phase4.zkey
   ```
   You may need a larger ptau file than `pot15` (2^15 = 32k constraints). If the circuit exceeds 32k constraints, use `pot18` or `pot20`.

6. **Generate a real proof** using the JS crypto from Chunks 1–2:
   - Generate random polynomial, compute commitments, shares, encrypted shares.
   - Feed everything into `snarkjs.groth16.fullProve()`.
   - Export the Solidity verifier.

**Deliverables:**
- `circuits/dkg_phase4.circom` — complete, compilable circuit
- `build/dkg_phase4.r1cs`, `.wasm`, `.zkey`
- `contracts/DKGPhase4Verifier.sol` — generated by snarkjs
- `test/phase4_proof.test.js` — generates a real proof and verifies it

**Acceptance test:** Generate a real proof from honest inputs — it verifies. Tamper with one coefficient — proof generation fails or verification rejects.

**Effort:** L (5–8 days)

---

### Chunk 6: Fix `DKGCoordinator.sol` — Access Control, Validation, Timing

**What:** Fix all the smart contract bugs identified in the audit that don't involve EC arithmetic (those are in later chunks).

**Why now:** The coordinator contract is the backbone. You need it correct before testing the full flow.

**Tasks:**

1. **Add duplicate-candidate check in `signalReadiness`:**
   ```solidity
   mapping(bytes32 => mapping(address => bool)) public hasSignaled;

   function signalReadiness(bytes32 rid) external {
       require(!hasSignaled[rid][msg.sender], "Already signaled");
       hasSignaled[rid][msg.sender] = true;
       // ... rest of function
   }
   ```

2. **Add participant-only check in `submitContribution`:**
   ```solidity
   mapping(bytes32 => mapping(address => bool)) public isParticipant;

   // In computeParticipants, after selecting:
   isParticipant[rid][cands[i]] = true;

   // In submitContribution:
   require(isParticipant[rid][msg.sender], "Not a participant");
   ```

3. **Fix `phase4EndBlock` timing — set it in `computeParticipants`:**
   ```solidity
   function computeParticipants(bytes32 rid) external {
       // ... selection logic ...
       r.phase4EndBlock = uint64(block.number + r.phase4Duration);
       r.phase = Phase.MainDKG;
   }
   ```
   This requires storing `phase4Duration` separately from the end block in `initDKG`.

4. **Validate `Ci.length == t` in `submitContribution`:**
   ```solidity
   require(Ci.length == r.t, "Wrong number of commitments");
   ```

5. **Track contributor count and enforce `minContributions` in `computePublicKey`:**
   ```solidity
   address[] public contributors;  // per round

   // In submitContribution, after success:
   r.contributors.push(msg.sender);

   // In computePublicKey:
   require(r.contributors.length >= r.minContributions, "Not enough contributions");
   ```

6. **Change commitment storage from `bytes[]` to `uint256[2][]` for type safety** (each commitment is a BabyJubjub point = two uint256 coordinates).

**Deliverables:**
- Updated `DKGCoordinator.sol` with all fixes
- Updated test suite that verifies:
  - Duplicate signaling is rejected
  - Non-participants are rejected
  - Insufficient contributions cause abort
  - Phase 4 window starts after participant selection

**Acceptance test:** All negative-path tests pass (duplicate, non-participant, late submission, insufficient contributions).

**Effort:** M (2–3 days)

---

## PHASE II — COMPLETE THE DKG ON-CHAIN FLOW

*Phase 4 contributions now work with real proofs. Now complete Phases 5 and the threshold decryption contracts.*



### Chunk 7: Implement `computePublicKey` — Phase 5 On-Chain

**What:** Implement the actual public key aggregation and `D_i` commitment computation in `computePublicKey`.

**Why now:** The DKG has no output without Phase 5. Threshold decryption depends on `PK` and `D_i` values being correct and on-chain.

**Design decision:** The paper offers two approaches for Phase 5:
- **Option A:** Smart contract computes aggregation directly using EC precompiles (ecAdd, ecMul).
- **Option B:** Submit a Phase 5 ZK proof.

**Recommendation:** Start with Option A for `n ≤ 20`. The computation is all public (no private inputs), so ZK adds no privacy benefit — it's only useful for gas reduction. For small `n`, direct precompile calls are simpler.

**Tasks (Option A):**

1. **Add BabyJubjub point storage:**
   ```solidity
   // Store commitments as EC points
   mapping(bytes32 => mapping(address => uint256[2][])) public commitmentPoints;
   // commitmentPoints[rid][addr][k] = [Cx, Cy]
   ```

2. **Implement PK aggregation:**
   ```solidity
   function computePublicKey(bytes32 rid) external {
       Round storage r = rounds[rid];
       require(r.contributors.length >= r.minContributions, "Insufficient");

       // PK = Σ C_ℓ(0) for all contributors ℓ
       uint256[2] memory pk = [uint256(0), uint256(1)]; // point at infinity
       for (uint i = 0; i < r.contributors.length; i++) {
           uint256[2] storage c0 = commitmentPoints[rid][r.contributors[i]][0];
           pk = ecAdd(pk, c0);
       }
       r.publicKey = pk;
   }
   ```
   Use the EVM `ecAdd` precompile at address 0x06. Note: the precompile operates on BN254, NOT BabyJubjub. You need an on-chain BabyJubjub add function, or you delegate this to a ZK proof.

   **Critical realization:** EVM precompiles (`ecAdd`, `ecMul`) operate on the **BN254 curve**, not BabyJubjub. BabyJubjub is embedded in BN254's scalar field, but its group operations are different. You **cannot** use `ecAdd`/`ecMul` precompiles for BabyJubjub arithmetic directly.

   **Revised approach:** Either:
   - **(A1)** Implement BabyJubjub point addition in pure Solidity (expensive but straightforward — twisted Edwards addition formulas).
   - **(A2)** Use a Phase 5 ZK proof (Option B) even for small n.

3. **If using A1 — implement BabyJubjub in Solidity:**
   ```solidity
   // Twisted Edwards: a·x² + y² = 1 + d·x²·y²
   // BabyJubjub params: a = 168700, d = 168696
   function bjjAdd(uint256[2] memory P, uint256[2] memory Q)
       internal pure returns (uint256[2] memory)
   {
       // Edwards addition formula
       // x3 = (x1·y2 + y1·x2) / (1 + d·x1·x2·y1·y2)
       // y3 = (y1·y2 - a·x1·x2) / (1 - d·x1·x2·y1·y2)
       // All mod BN254_SCALAR_FIELD
   }
   ```

4. **Compute `D_i` commitments:**
   ```solidity
   // D_i = Σ i^k · C(k) where C(k) = Σ C_ℓ(k)
   // First aggregate commitments per coefficient index k
   // Then evaluate the aggregated polynomial commitment at each point i
   ```
   Store `D_i` values on-chain — they're needed for threshold decryption verification.

**Deliverables:**
- `contracts/BabyJubjub.sol` — library with `bjjAdd`, `bjjMul` functions
- Updated `computePublicKey` that computes and stores `PK` and `D_i` values
- Test that verifies PK matches the expected value computed off-chain

**Acceptance test:** Run DKG with n=5, t=3. Compute PK off-chain from the same coefficients. Compare with on-chain PK. They must match.

**Effort:** L (5–8 days)

---

### Chunk 8: Fix `TestTransaction.sol` — Data Model & Chaum-Pedersen

**What:** Fix the `Ciphertext` struct, implement real Chaum-Pedersen verification, and implement real Lagrange interpolation for decryption.

**Why now:** With DKG Phase 5 working, you need a correct threshold decryption contract to test the full flow.

**Tasks:**

1. **Fix `Ciphertext` struct — C2 is an EC point:**
   ```solidity
   struct Ciphertext {
       uint256 C1x; uint256 C1y;
       uint256 C2x; uint256 C2y;  // ← was single uint256
   }
   ```

2. **Fix field modulus — use BabyJubjub subgroup order:**
   ```solidity
   uint256 constant BJJ_ORDER = 0x060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f1;
   ```
   Replace all instances of the BN254 scalar field with `BJJ_ORDER` for share arithmetic and Chaum-Pedersen challenges.

3. **Implement real `_verifyCPProof` using BabyJubjub Solidity library (from Chunk 7):**
   ```solidity
   function _verifyCPProof(
       uint256 z, uint256 e,
       uint256[2] memory A, uint256[2] memory B,
       uint256[2] memory Di, uint256[2] memory delta,
       uint256[2] memory G_point, uint256[2] memory C1
   ) internal view returns (bool) {
       // Check 1: z·G == A + e·Di
       uint256[2] memory lhs1 = bjjMul(G_point, z);
       uint256[2] memory rhs1 = bjjAdd(A, bjjMul(Di, e));
       if (lhs1[0] != rhs1[0] || lhs1[1] != rhs1[1]) return false;

       // Check 2: z·C1 == B + e·δi
       uint256[2] memory lhs2 = bjjMul(C1, z);
       uint256[2] memory rhs2 = bjjAdd(B, bjjMul(delta, e));
       return (lhs2[0] == rhs2[0] && lhs2[1] == rhs2[1]);
   }
   ```

4. **Pull `D_i` from the coordinator** instead of accepting it as caller input:
   ```solidity
   // Read D_i from DKGCoordinator's on-chain storage
   (uint256 DiX, uint256 DiY) = coordinator.getShareCommitment(rid, msg.sender);
   ```

5. **Implement real `_lagrangeCombine` with EC arithmetic:**
   ```solidity
   function _lagrangeCombine(
       uint256[] calldata indices,  // participant indices (1-indexed)
       uint256[2][] memory deltas   // partial decryption points
   ) internal view returns (uint256[2] memory result) {
       result = [uint256(0), uint256(1)]; // point at infinity
       for (uint k = 0; k < indices.length; k++) {
           uint256 lambda = _lagrangeCoeff(indices, k);
           uint256[2] memory weighted = bjjMul(deltas[k], lambda);
           result = bjjAdd(result, weighted);
       }
   }

   function _lagrangeCoeff(uint256[] calldata indices, uint k)
       internal pure returns (uint256)
   {
       uint256 num = 1;
       uint256 den = 1;
       for (uint u = 0; u < indices.length; u++) {
           if (u == k) continue;
           num = mulmod(num, indices[u], BJJ_ORDER);
           den = mulmod(den, (BJJ_ORDER + indices[u] - indices[k]) % BJJ_ORDER, BJJ_ORDER);
       }
       return mulmod(num, modInverse(den, BJJ_ORDER), BJJ_ORDER);
   }
   ```

6. **Fix `completeDecryption`:**
   ```solidity
   // M = C2 - Δ  (point subtraction = add the negation)
   uint256[2] memory Delta = _lagrangeCombine(indices, deltas);
   uint256[2] memory negDelta = [Delta[0], BJJ_BASE_FIELD - Delta[1]]; // negate y
   uint256[2] memory M = bjjAdd([ctxt.C2x, ctxt.C2y], negDelta);
   ```

7. **Add participant-only check** — only DKG participants can submit partial decryptions:
   ```solidity
   require(coordinator.isParticipant(rid, msg.sender), "Not a DKG participant");
   ```

**Deliverables:**
- Updated `TestTransaction.sol` (or rename to `ThresholdDecrypt.sol`)
- Real CP verification, real Lagrange interpolation, correct data types
- Integration test with known values

**Acceptance test:** Encrypt a known message M under the DKG public key. Submit t correct partial decryptions. Call `completeDecryption`. Verify the recovered point equals M.

**Effort:** L (5–8 days)

---

## PHASE III — END-TO-END INTEGRATION

*All components exist individually. Now connect them.*

---

### Chunk 9: End-to-End DKG Test with Real Cryptography

**What:** Write a complete integration test that runs DKG Phases 1–5 with real proofs on a local Hardhat network.

**Why now:** This is the first time all components come together. Expect to find integration bugs.

**Tasks:**

1. **Test flow:**
   ```
   a) Deploy verifier + coordinator
   b) initDKG(t=3, n=5)
   c) 5 signers call signalReadiness
   d) Mine blocks, call computeParticipants
   e) For each participant:
      - Generate random polynomial (JS)
      - Compute commitments (JS)
      - Compute shares for all other participants (JS)
      - Encrypt shares with real Hashed ElGamal (Chunk 2)
      - Generate real Groth16 proof (Chunk 5)
      - Call submitContribution with real proof
   f) Mine blocks, call computePublicKey
   g) Verify PK matches off-chain computation
   h) Each participant decrypts their received shares from calldata
   i) Each participant computes their secret share d_i
   j) Verify d_i · G matches the on-chain D_i
   ```

2. **Test negative paths:**
   - Submit with tampered coefficient → proof fails → tx reverts
   - Submit as non-participant → tx reverts
   - Submit twice → tx reverts
   - Submit after deadline → tx reverts
   - Only 2 contributions with minContributions=3 → Phase 5 aborts

3. **Measure gas costs:**
   - `submitContribution` gas per participant
   - `computePublicKey` gas
   - Total DKG gas for n=5, t=3

**Deliverables:**
- `test/e2e_dkg.test.js` — full integration test
- `docs/gas_report.md` — measured gas costs

**Acceptance test:** The test runs end-to-end and produces a valid PK. All negative tests revert correctly.

**Effort:** L (5–7 days)

---

### Chunk 10: End-to-End Threshold Decryption Test

**What:** Extend the e2e test to include threshold decryption with real cryptography.

**Why now:** DKG is useful only if decryption works.

**Tasks:**

1. **Encrypt a test message:**
   ```javascript
   // ElGamal encryption under PK
   const r_enc = randomScalar();
   const C1 = scalarMulG(r_enc);
   const C2 = pointAdd(M, scalarMul(PK, r_enc));
   ```

2. **Generate partial decryptions:**
   For each participant i with secret share d_i:
   ```javascript
   const delta_i = scalarMul(C1, d_i);
   const [A, B, z] = chaumPedersenProve(d_i, G, C1, D_i, delta_i, rid);
   ```

3. **Submit t partial decryptions to the contract.**

4. **Call `completeDecryption` and verify result matches M.**

5. **Test with exactly t-1 partial decryptions — should not be able to decrypt.**

**Deliverables:**
- `test/e2e_decrypt.test.js`
- `lib/chaum_pedersen.js` — proof generation in JS

**Acceptance test:** Decrypt returns the correct message with t partial decryptions. Fewer than t cannot decrypt.

**Effort:** M (3–5 days)

---

## PHASE IV — MISSING PROTOCOL FEATURES

*The core works. Now add the features the paper specifies but the guide omits.*

---

### Chunk 11: Phase 5 ZK Circuit (Optional for n ≤ 20)

**What:** Implement the Phase 5 Circom circuit from Section 5.2 of the paper.

**Why now:** For n > 20, the gas cost of on-chain BabyJubjub arithmetic in `computePublicKey` becomes prohibitive. The ZK circuit offloads it.

**Tasks:**

1. Build `circuits/dkg_phase5.circom`:
   ```
   Public inputs:
     params, I (participant indices), {C_i} (all commitments), *D, *PK

   In-circuit:
     C(k) = Σ C_ℓ(k) for k = 0..t-1
     PK == C(0)
     D_i == Σ i^k · C(k) for each i ∈ I
   ```

2. This circuit has NO private inputs — everything is public. The ZK proof only serves to cheaply verify the computation on-chain.

3. Generate verifier, deploy, integrate into `computePublicKey`.

**Deliverables:**
- `circuits/dkg_phase5.circom`
- `contracts/DKGPhase5Verifier.sol`
- Updated `computePublicKey` to accept and verify Phase 5 proof

**Acceptance test:** Phase 5 proof verifies on-chain. PK and D_i values match off-chain computation.

**Effort:** M (3–5 days)

---

### Chunk 12: Threshold Decryption ZK Circuit

**What:** Implement the threshold decryption circuits from Section 5.3 of the paper. This replaces the on-chain BabyJubjub arithmetic in `ThresholdDecrypt.sol` with ZK-verified computation.

**Why now:** On-chain BabyJubjub `ecMul` is expensive (potentially 100k+ gas per call). For t=10 partial decryptions with Lagrange interpolation, that's multiple millions of gas. A ZK proof reduces this to a fixed ~200k.

**Tasks:**

1. **Decryption Phase 2 circuit** — Chaum-Pedersen verification:
   ```circom
   // Verify: z·G == A + e'·D_i  AND  z·C1 == B + e'·δ_i
   // where e' = Poseidon(rid, D_i, δ_i, A, B)
   ```

2. **Decryption Phase 3 circuit** — Lagrange combination:
   ```circom
   // Compute λ_k for qualifying set Q
   // Verify: M == C2 - Σ λ_k · δ_{x_k}
   ```

3. Generate verifiers, deploy, integrate.

**Deliverables:**
- `circuits/threshold_decrypt_phase2.circom`
- `circuits/threshold_decrypt_phase3.circom`
- Updated `ThresholdDecrypt.sol`

**Effort:** L (5–8 days)

---

### Chunk 13: Secret Key Disclosure

**What:** Implement the secret key disclosure protocol from Section 4.4 / 5.4 of the paper.

**Why now:** Required for the DAVINCI voting use case (key must be revealed after election closes).

**Tasks:**

1. Add `requestDisclosure(rid)` to coordinator — checks policy parameters allow it.
2. Add `submitSecretShare(rid, d_i)` — verifies `d_i · G == D_i`.
3. Add `computeSecretKey(rid, qualifyingSet)` — Lagrange interpolation to recover `sk = F(0)`.
4. Circuit for Phase 2 (verify `d_i · G == D_i`) and Phase 3 (verify Lagrange reconstruction).

**Deliverables:**
- `contracts/SecretKeyDisclosure.sol`
- Circuits if needed
- Tests

**Effort:** M (3–5 days)

---

## PHASE V — PRODUCTION HARDENING

*The system works correctly. Now make it production-ready.*

---

### Chunk 14: Public Input Reduction

**What:** Implement Poseidon hashing or BRLC to reduce the number of public inputs to the ZK verifier, enabling n > 20.

**Why now:** For n=20, Phase 4 requires ~240 public input scalars. Groth16 can handle this (max ~700) but at ~1.6M gas per proof just for inputs. Reducing to a single hash commitment drops this to ~213k.

**Tasks:**

1. Choose strategy: Poseidon commitment vs BRLC.
2. Modify the Phase 4 circuit to hash all public inputs into a single Poseidon commitment inside the circuit.
3. The contract computes the same hash on-chain and passes only the hash as the public input to the verifier.
4. Benchmark gas savings.

**Deliverables:**
- Updated circuits with input compression
- Updated contracts with on-chain hash computation
- Gas benchmarks for n=10, 20, 40

**Effort:** L (5–8 days)

---

### Chunk 15: Rust Off-Chain Node

**What:** Replace the JS simulation scripts with a real Rust node that can participate in DKG autonomously.

**Why now:** JS scripts are fine for testing, but production nodes need to run unattended, manage key material securely, and listen for blockchain events.

**Tasks:**

1. **Choose concrete crates:**
   - `ark-bn254` + `ark-ed-on-bn254` for BabyJubjub
   - `ark-circom` or call `snarkjs` via subprocess for proof generation
   - `ethers-rs` (or `alloy`) for chain interaction
   - `poseidon-rs` for Poseidon hashing (must match circomlib parameters)

2. **Implement `crypto.rs`:**
   - Polynomial generation, evaluation
   - Feldman commitments
   - Hashed ElGamal encryption/decryption
   - Chaum-Pedersen proof generation
   - Lagrange interpolation

3. **Implement `listener.rs`:**
   - Subscribe to `DKGInitiated`, `ParticipantsSelected`, `CiphertextPublished` events
   - React to each event with the appropriate protocol action

4. **Implement `prover.rs`:**
   - Load circuit WASM and zkey
   - Generate Groth16 proofs
   - Export Solidity calldata format

5. **Key management:**
   - BabyJubjub keypair generation and secure storage
   - Secret share `d_i` storage and secure deletion of polynomial coefficients

**Deliverables:**
- `node_off_chain/` — compilable and runnable Rust crate
- Can participate in a DKG round on a local Hardhat network

**Effort:** XL (10–15 days)

---

### Chunk 16: Security Audit Preparation

**What:** Prepare artifacts for an external security audit.

**Tasks:**

1. **Documentation:**
   - Traceability matrix: paper section → code file → test file
   - Threat model document
   - Cryptographic assumptions list

2. **Formal verification targets:**
   - Circuit constraint soundness (do the R1CS constraints actually enforce the paper's equations?)
   - Smart contract invariants (phase transitions, access control)

3. **Test coverage report:**
   - All positive paths tested with real cryptography
   - All negative/adversarial paths tested
   - Gas profiling for target deployment chain

4. **Trusted setup plan:**
   - Multi-party ceremony design for Groth16 setup
   - Verification procedure for ceremony transcript

**Deliverables:**
- `docs/security_audit_package/` with all documentation
- 90%+ test coverage
- Circuit constraint count and proof generation benchmarks

**Effort:** L (5–8 days)

---

## Summary: Order of Implementation

```
PHASE I — MAKE THE CRYPTOGRAPHY REAL
  Chunk 1:  BabyJubjub + Poseidon test harness          [S]  ← START HERE
  Chunk 2:  Hashed ElGamal real implementation           [S]
  Chunk 3:  Circom subcircuits — scalar mul, point add   [M]
  Chunk 4:  Circom subcircuits — Feldman, ElGamal verify [M]
  Chunk 5:  Complete Phase 4 circuit                     [L]
  Chunk 6:  Fix DKGCoordinator.sol                       [M]

PHASE II — COMPLETE ON-CHAIN FLOW
  Chunk 7:  Implement computePublicKey (Phase 5)         [L]
  Chunk 8:  Fix TestTransaction.sol (decryption)         [L]

PHASE III — END-TO-END INTEGRATION
  Chunk 9:  E2E DKG test with real proofs                [L]
  Chunk 10: E2E threshold decryption test                [M]

PHASE IV — MISSING PROTOCOL FEATURES
  Chunk 11: Phase 5 ZK circuit (optional for n≤20)       [M]
  Chunk 12: Threshold decryption ZK circuits             [L]
  Chunk 13: Secret key disclosure                        [M]

PHASE V — PRODUCTION HARDENING
  Chunk 14: Public input reduction (Poseidon/BRLC)       [L]
  Chunk 15: Rust off-chain node                          [XL]
  Chunk 16: Security audit preparation                   [L]
```

**Total estimated effort:** 60–100 days for a single developer, or 4–6 weeks for a team of 2–3.

**Minimum viable product (functional demo):** Chunks 1–10 (~40–55 days solo). This gives you a working DKG + threshold decryption with real ZK proofs on a local testnet.

---

## Dependency Graph

```
Chunk 1 (primitives)
  ├── Chunk 2 (ElGamal)
  │     └── Chunk 4 (ElGamal circuit)
  │           └── Chunk 5 (Phase 4 circuit)
  │                 └── Chunk 9 (E2E DKG test)
  │                       └── Chunk 10 (E2E decrypt test)
  └── Chunk 3 (Circom leaf components)
        └── Chunk 4 (composite circuits)

Chunk 6 (coordinator fixes) ── independent, do in parallel with Chunks 3–5

Chunk 7 (Phase 5 on-chain) ── depends on Chunk 6
  └── Chunk 8 (decryption fixes) ── depends on Chunk 7
        └── Chunk 10 (E2E decrypt)

Chunks 11–16 ── depend on Chunk 10 (working E2E)
```
