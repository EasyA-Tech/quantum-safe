import { ethers } from 'ethers';
import { Keypair } from '@solana/web3.js';
import nacl from 'tweetnacl';

const wallet = new ethers.Wallet(process.env.KEY!); // expect: CHAIN
const sig = await wallet.signMessage('hello'); // expect: CHAIN
const kp = Keypair.generate(); // expect: CHAIN
const box = nacl.box(msg, nonce, theirPublicKey, mySecretKey); // expect: P1
