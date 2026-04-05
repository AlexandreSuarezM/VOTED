require("@nomicfoundation/hardhat-toolbox");

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: {
    version: "0.8.20",
    settings: {
      optimizer: { enabled: true, runs: 200 },
    },
  },
  networks: {
    hardhat: {
      // 30M gas limit — needed for BabyJubjub scalar muls (ModExp precompile heavy)
      blockGasLimit: 30_000_000,
      // Give test accounts plenty of ETH
      accounts: {
        count: 20,
        accountsBalance: "10000000000000000000000", // 10,000 ETH each
      },
    },
    localhost: {
      url: "http://127.0.0.1:8545",
    },
  },
};
