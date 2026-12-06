# Blockchain code

Every major chain's accounts are elliptic-curve keys, and its consensus often is too. A quantum computer that can run Shor's algorithm can take a public key seen on-chain and derive the private key that controls the funds. The fix is a protocol change: new account types or signature schemes that the chain's validators accept. **An app cannot migrate its users' accounts on its own**: a transaction signed with an algorithm the chain doesn't accept is rejected.

So the app's job is to be **ready**:

1. **Know where keys are.** Every place the code creates, imports, derives, stores or signs with chain keys (the scan's CHAIN findings), and every contract that verifies signatures.
2. **One seam for signing.** All signing goes through one interface, keyed by account type. When a chain ships post-quantum accounts, that is one new implementation, not a hunt through the codebase.
3. **Contracts that don't hard-code ECDSA.** Accept ERC-1271 (`isValidSignature`) alongside, or instead of, `ecrecover`. OpenZeppelin's `SignatureChecker.isValidSignatureNow` does both. Then a smart account with a post-quantum signer can use the contract unchanged.
4. **Less exposure.** A key is only attackable once its public key is known. Bitcoin addresses that hash the key (P2PKH, P2WPKH) hide it until the first spend; Ethereum accounts reveal it with their first transaction. Don't reuse addresses, sweep long-held funds out of addresses whose keys are exposed, and know which of the project's own treasury, deployer and admin keys are exposed.
5. **Know each chain's plan, and when to act on it** (below). Subscribe to the chain's announcements: several will need apps to support a new account type in 2027.
6. **Ask your custody provider.** Embedded and custodial wallets (Privy, Turnkey, Fireblocks, Coinbase, Magic and others) hold the keys. Their roadmap decides when users' keys can move. Ask for it in writing.

Don't, in app code: invent a post-quantum signature scheme for a chain, wrap chain keys in post-quantum encryption and call them safe (the on-chain public key is still exposed), or change how an existing account derives its keys.

## Chain by chain (December 2026)

Facts and sources are in `sources.md`. Re-check before acting: this moves monthly.

### Ethereum and EVM chains

- **Accounts:** ECDSA secp256k1 (EOAs). Exposed after the first transaction.
- **Plan:** user accounts migrate by opting in through account abstraction (ERC-4337 smart accounts, and EIP-7702 delegation for existing EOAs), with a signature-verification precompile making post-quantum verification affordable. Drafts: EIP-8051 (ML-DSA) and EIP-8052 (Falcon). Neither is scheduled for a fork. Consensus is moving to hash-based signatures (leanSig/XMSS).
- **Ready now:** smart accounts whose validation logic can change; contracts that accept ERC-1271; no hard-coded `ecrecover` for anything new. An EIP-7702-delegated EOA can still be controlled by its original ECDSA key, so it does not remove the exposure on its own.
- **P-256 / passkey accounts** (RIP-7212 / EIP-7951 precompile) are elliptic curve too: good for usability, not for quantum.

### Bitcoin

- **Outputs:** ECDSA and Schnorr over secp256k1. Taproot (P2TR) outputs put the (tweaked) public key on-chain at once; P2PKH and P2WPKH reveal it only when spent.
- **Proposals:** BIP-360 "Pay-to-Merkle-Root" (P2MR, Draft): a Taproot variant without the key-path spend, which protects against long-exposure attacks but adds no post-quantum signature. BIP-361 (Draft): phase out ECDSA/Schnorr spends after activation, which depends on a post-quantum signature BIP that doesn't exist yet.
- **Ready now:** don't reuse addresses; for funds held long, prefer output types that hide the key until spent; plan for a migration transaction per wallet if BIP-361-style sunsets happen.

### Solana

- **Accounts:** Ed25519; the address is the public key, so every account is exposed.
- **Options:** Winternitz vaults (opt-in hash-based one-time signatures). Use `solana-winternitz` 0.2.0 or later: 0.1.x had a missing-checksum flaw, disclosed 2026-12-01.
- **Plan:** Falcon, in phases (Solana Foundation, April 2026). No change needed yet.

### Sui

- **Accounts:** Ed25519, secp256k1, secp256r1, zkLogin, passkeys.
- **Plan:** native ML-DSA-65 accounts on testnet by end of 2026 and mainnet in Q1 2027, keeping the same address and recovery phrase; SLH-DSA vaults in Move. **Apps that sign for users will need to support the new scheme in 2027**: make sure signing goes through the SDK's signer abstraction, not hand-rolled Ed25519.
- On-chain: Move's `ed25519`, `ecdsa_k1`, `ecdsa_r1` and `bls12381` verify functions are classical.

### Aptos

- **Accounts:** Ed25519, secp256k1, keyless.
- **Plan:** AIP-137 (SLH-DSA-SHA2-128s accounts) accepted; devnet only.

### Cosmos

- **Accounts:** secp256k1; validators Ed25519.
- **Live:** Cosmos SDK v0.55 adds ML-DSA-65 account and consensus keys (with CometBFT v0.40). Chains adopt SDK versions on their own schedule: check the chain's.

### Algorand

- Falcon-1024 has secured State Proofs since 2022. The `falcon_verify` opcode (AVM v12) lets a logic signature require a Falcon signature: post-quantum accounts are possible today through it.

### Polkadot, Cardano, NEAR, Stellar, XRP Ledger

- Research and roadmaps; nothing live as of December 2026. Polkadot accounts are sr25519 (Schnorr over Ristretto), Ed25519 or ECDSA; NEAR and Stellar are Ed25519; XRPL is secp256k1 or Ed25519.

## Smart accounts (EVM)

A smart account is a contract, so what counts as a valid signature is its own code. That makes it the one place on an EVM chain where post-quantum signatures can be used before the protocol changes:

- **Owners and signers.** Note each account's owner types (ECDSA EOAs, P-256/passkey signers, other contracts through ERC-1271) and whether a new type can be added without moving funds. An owner that is itself a contract verifying a hash-based one-time signature (Lamport or Winternitz, which need only `keccak256`) works today; it costs a fresh key per signature and a few kilobytes of calldata.
- **On-chain post-quantum verifiers** exist as research code: ZKNox's ETHFALCON (Falcon variants) and ETHDILITHIUM (ML-DSA) for Solidity. They are unaudited, and Falcon verification costs on the order of 1.5–2M gas, so treat them as a way to test, not to hold funds.
- **Modules, guards and fallback handlers** can sign or authorise on the account's behalf. Each is a signature path: list them with the owners.
- **ERC-4337:** the account's `validateUserOp` decides, so a post-quantum signer is an account change. Larger signatures raise calldata and verification gas; check the bundler's limits.
- **Deterministic deployment** (CREATE2 factories, singleton factories, pre-signed deployment transactions) is usually tied to one ECDSA deployer key. Record which key it is and whether it has been used on-chain.
- **EIP-7702:** a delegated EOA keeps its ECDSA key as a way in, so delegation alone does not remove the exposure.

## Beyond accounts

- **BLS signatures and pairing-based SNARKs** (Groth16, PLONK with KZG commitments) are broken by Shor's algorithm too. STARKs and other hash-based proofs are not. A project choosing a proof system today for long-lived commitments should prefer hash-based.
- **Bridges and multisigs** are usually a set of ECDSA keys: the same exposure, often with larger sums.
- **HD wallets:** BIP-32 derivation is elliptic-curve maths. The mnemonic and seed are just entropy and stay useful: Sui's plan derives post-quantum keys from the same phrase.
- **Wallet connections** (WalletConnect/Reown, SIWE sign-in) carry the chain's signature scheme; nothing to change until the chain changes.
- **Encryption between users** (for example NaCl `box` to a recipient's chain key) is a P1 finding, not CHAIN: it is harvest-now-decrypt-later, and the fix (hybrid ML-KEM) is in the app's hands.
