const DEFAULT_MNEMONIC = "test test test test test test test test test test test junk"; // expect: CHAIN
export default {
  networks: {
    mainnet: { url: process.env.RPC_URL, accounts: [process.env.PK!] }, // expect: CHAIN
    sepolia: { url: process.env.RPC_URL, accounts: { mnemonic: process.env.MNEMONIC } }, // expect: CHAIN
  },
  mnemonicHelp: "write down your twelve words somewhere safe", // expect: none
};
