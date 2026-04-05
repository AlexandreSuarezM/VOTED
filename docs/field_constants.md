# BabyJubjub Field Constants

This project uses two different moduli, and they are not interchangeable.

- `babyjub.subOrder = 0x060c89ce5c263405370a08b6d0302b0bab3eedb83920ee0a677297dc392126f1`
- `babyjub.F.p = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`

## Which modulus to use

- Use `babyjub.subOrder` for all scalar arithmetic in the BabyJubjub subgroup:
  - private keys
  - Shamir secret sharing coefficients
  - share evaluations
  - Lagrange interpolation
  - any scalar derived for share arithmetic
- Use `babyjub.F.p` for BabyJubjub base-field elements:
  - point coordinates
  - curve equation checks
  - field arithmetic inside the curve's coordinate system

## Critical rule

`babyjub.F.p` is the base field modulus and `babyjub.subOrder` is the subgroup order. Base field != subgroup order, so secret sharing and threshold-share arithmetic must always be reduced modulo `babyjub.subOrder`, not modulo `babyjub.F.p`.
