use ed25519_dalek::SigningKey; // expect: P2
use x25519_dalek::EphemeralSecret; // expect: P1
use ml_kem::MlKem768; // expect: OK
let kp = solana_sdk::signature::Keypair::new(); // expect: CHAIN
