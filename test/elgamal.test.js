const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { buildBabyjub, buildPoseidon } = require("circomlibjs");
const { decryptShare, encryptShare, mod } = require("../lib/elgamal");

function randomScalar(modulus) {
  while (true) {
    const candidate = BigInt(`0x${crypto.randomBytes(32).toString("hex")}`);
    if (candidate < modulus) return candidate;
  }
}

async function testDeterministicVector() {
  const babyjub = await buildBabyjub();
  const poseidon = await buildPoseidon();
  const subgroupOrder = babyjub.subOrder;

  const recipientSecretKey = 444444444444444444n;
  const pubJ = babyjub.mulPointEscalar(babyjub.Base8, recipientSecretKey);
  const share = mod(222222222222222222n, subgroupOrder);
  const r = mod(333333333333333333n, subgroupOrder);

  const ciphertext = await encryptShare(pubJ, share, r);
  const expectedR = babyjub.mulPointEscalar(babyjub.Base8, r);
  const expectedS = babyjub.mulPointEscalar(pubJ, r);
  const expectedPad = poseidon.F.toObject(
    poseidon([
      babyjub.F.toObject(expectedS[0]),
      babyjub.F.toObject(expectedS[1]),
    ])
  );
  const expectedSigma = mod(share + expectedPad, poseidon.F.p);

  assert.equal(ciphertext.padInputs, "Poseidon(S.x, S.y)");
  assert.deepEqual(ciphertext.R, [
    babyjub.F.toObject(expectedR[0]),
    babyjub.F.toObject(expectedR[1]),
  ]);
  assert.deepEqual(ciphertext.sharedSecret, [
    babyjub.F.toObject(expectedS[0]),
    babyjub.F.toObject(expectedS[1]),
  ]);
  assert.equal(ciphertext.pad, expectedPad);
  assert.equal(ciphertext.sigma, expectedSigma);

  const decrypted = await decryptShare(recipientSecretKey, ciphertext.R, ciphertext.sigma);

  assert.equal(decrypted.padInputs, "Poseidon(S.x, S.y)");
  assert.deepEqual(decrypted.sharedSecret, ciphertext.sharedSecret);
  assert.equal(decrypted.pad, ciphertext.pad);
  assert.equal(decrypted.share, share);
}

async function testRandomRoundTrips() {
  const babyjub = await buildBabyjub();
  const subgroupOrder = babyjub.subOrder;

  for (let round = 0; round < 100; round += 1) {
    const recipientSecretKey = randomScalar(subgroupOrder);
    const pubJ = babyjub.mulPointEscalar(babyjub.Base8, recipientSecretKey);
    const share = randomScalar(subgroupOrder);
    const r = randomScalar(subgroupOrder);

    const ciphertext = await encryptShare(pubJ, share, r);
    const decrypted = await decryptShare(recipientSecretKey, ciphertext.R, ciphertext.sigma);

    assert.equal(
      decrypted.share,
      share,
      `round ${round}: decryptShare must recover the original share`
    );
  }
}

async function testWrongKeyFails() {
  const babyjub = await buildBabyjub();
  const subgroupOrder = babyjub.subOrder;

  for (let round = 0; round < 25; round += 1) {
    const recipientSecretKey = randomScalar(subgroupOrder);
    let wrongSecretKey = randomScalar(subgroupOrder);
    while (wrongSecretKey === recipientSecretKey) {
      wrongSecretKey = randomScalar(subgroupOrder);
    }

    const pubJ = babyjub.mulPointEscalar(babyjub.Base8, recipientSecretKey);
    const share = randomScalar(subgroupOrder);
    const r = randomScalar(subgroupOrder);

    const ciphertext = await encryptShare(pubJ, share, r);
    const decrypted = await decryptShare(wrongSecretKey, ciphertext.R, ciphertext.sigma);

    assert.notEqual(
      decrypted.share,
      share,
      `round ${round}: decryption with the wrong key must not recover the original share`
    );
  }
}

async function main() {
  await testDeterministicVector();
  console.log("Deterministic ElGamal vector passed.");

  await testRandomRoundTrips();
  console.log("100 random ElGamal encrypt/decrypt round trips passed.");

  await testWrongKeyFails();
  console.log("Wrong-key ElGamal negative checks passed.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
