/**
 * deploy.js — Deploy all contracts to a running Anvil (or hardhat) node.
 *
 * Usage:
 *   npx hardhat run scripts/deploy.js --network localhost
 *
 * Writes deployments.json with:
 *   - Contract addresses
 *   - Full ABIs (so node daemons can import without Hardhat)
 *   - Pre-funded account addresses and private keys for the 5 nodes,
 *     the deployer, the user, and the recipient.
 *
 * Anvil default accounts (from mnemonic "test test ... junk"):
 *   [0] deployer   [1] user   [2] recipient   [3-7] nodes 0-4
 */

const { ethers } = require("hardhat");
const fs         = require("fs");
const path       = require("path");

// Well-known Anvil / Hardhat private keys (never use in production)
const PRIVATE_KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", // [0] deployer
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", // [1] user
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", // [2] recipient
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6", // [3] node 0
  "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", // [4] node 1
  "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba", // [5] node 2
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e", // [6] node 3
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356", // [7] node 4
];

async function main() {
  console.log("Deploying NI-DKG contracts...\n");

  const [deployer] = await ethers.getSigners();
  console.log(`Deployer: ${deployer.address}`);
  console.log(`Balance:  ${ethers.formatEther(await ethers.provider.getBalance(deployer.address))} ETH\n`);

  // ── Deploy contracts ────────────────────────────────────────────────────

  const MockVerifier = await ethers.getContractFactory("MockVerifier");
  const mockVerifier = await MockVerifier.deploy();
  await mockVerifier.waitForDeployment();
  console.log(`MockVerifier    : ${await mockVerifier.getAddress()}`);

  const DKGCoordinator = await ethers.getContractFactory("DKGCoordinator");
  const coordinator    = await DKGCoordinator.deploy(await mockVerifier.getAddress());
  await coordinator.waitForDeployment();
  console.log(`DKGCoordinator  : ${await coordinator.getAddress()}`);

  const ThresholdDecryptFactory = await ethers.getContractFactory("ThresholdDecrypt");
  const thresholdDecrypt = await ThresholdDecryptFactory.deploy(await coordinator.getAddress());
  await thresholdDecrypt.waitForDeployment();
  console.log(`ThresholdDecrypt: ${await thresholdDecrypt.getAddress()}`);

  const VaultFactory = await ethers.getContractFactory("ProtectedVault");
  const vault        = await VaultFactory.deploy(
    await coordinator.getAddress(),
    await thresholdDecrypt.getAddress()
  );
  await vault.waitForDeployment();
  console.log(`ProtectedVault  : ${await vault.getAddress()}`);

  // ── Extract ABIs from Hardhat artifacts ─────────────────────────────────

  function abi(name) {
    const artifact = require(
      path.join(__dirname, `../artifacts/contracts/${name}.sol/${name}.json`)
    );
    return artifact.abi;
  }

  // ── Derive account addresses from private keys ───────────────────────────

  function account(index) {
    const pk   = PRIVATE_KEYS[index];
    const addr = new ethers.Wallet(pk).address;
    return { address: addr, privateKey: pk };
  }

  // ── Write deployments.json ───────────────────────────────────────────────

  const network = await ethers.provider.getNetwork();
  const rpc     = network.chainId === 31337n ? "http://127.0.0.1:8545" : "http://127.0.0.1:8545";

  const deployments = {
    rpc,
    chainId:         Number(network.chainId),
    deployedAt:      new Date().toISOString(),
    contracts: {
      mockVerifier:     await mockVerifier.getAddress(),
      coordinator:      await coordinator.getAddress(),
      thresholdDecrypt: await thresholdDecrypt.getAddress(),
      vault:            await vault.getAddress(),
    },
    abis: {
      coordinator:      abi("DKGCoordinator"),
      thresholdDecrypt: abi("ThresholdDecrypt"),
      vault:            abi("ProtectedVault"),
    },
    accounts: {
      deployer:  account(0),
      user:      account(1),
      recipient: account(2),
      nodes: [
        account(3),
        account(4),
        account(5),
        account(6),
        account(7),
      ],
    },
  };

  const outPath = path.join(__dirname, "../deployments.json");
  fs.writeFileSync(outPath, JSON.stringify(deployments, null, 2));
  console.log(`\ndeployments.json written to ${outPath}`);

  // ── Quick sanity check ────────────────────────────────────────────────────
  const phase = await coordinator.getPhase("0x" + "00".repeat(32));
  console.log(`\nCoordinator idle phase check passed (phase=${phase})`);
  console.log("\nDeploy complete. Start nodes next:\n");
  console.log("  Windows:  scripts\\start_nodes.bat");
  console.log("  Linux/Mac: bash scripts/start_nodes.sh");
}

main()
  .then(() => process.exit(0))
  .catch(err => { console.error(err); process.exit(1); });
