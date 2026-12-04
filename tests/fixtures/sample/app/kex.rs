use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey};

// TODO: move to ML-KEM once the peer supports it.
pub fn handshake(peer: &PublicKey) -> [u8; 32] {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    *secret.diffie_hellman(peer).as_bytes()
}
