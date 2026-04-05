# Hashed ElGamal Pad Format

For JS share encryption, this project uses:

- `R = r * G`
- `S = r * pubJ`
- `pad = Poseidon(S.x, S.y)`
- `sigma = share + pad (mod babyjub.subOrder)`

For decryption, this project uses:

- `S' = skJ * R`
- `pad' = Poseidon(S'.x, S'.y)`
- `share = sigma - pad' (mod babyjub.subOrder)`

## Decision

The pad uses the 2-input Poseidon form `Poseidon(S.x, S.y)`.

This is the project-wide choice, so the Circom circuit must use the same 2-input Poseidon arity.

## Why this choice

- It matches the existing BabyJubjub/Poseidon circuit direction already present in the repository.
- It keeps the hash interface simple and deterministic for both JS and Circom.
- The resulting `pad` is always reduced modulo `babyjub.subOrder` before it is used in share arithmetic.

## Critical rule

`sigma` and all other share arithmetic must be reduced modulo `babyjub.subOrder`, not modulo `babyjub.F.p`.
