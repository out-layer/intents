#![doc = include_str!("../README.md")]

#[cfg(feature = "contract")]
mod contract;

use core::{
    fmt::{self, Display},
    str::FromStr,
};

use borsh::{BorshDeserialize, BorshSerialize};
pub use defuse_crypto as crypto;
use defuse_crypto::{
    Curve,
    ed25519::{Ed25519, Ed25519PublicKey, ed25519_dalek},
};
use defuse_wallet::{RequestMessage, SignatureSchema, offchain::OffchainMessage};

/// What the agent's key signs: this prefix, then the 32 bytes of the
/// message's canonical hash.
pub const AGENT_PREFIX: &[u8] = b"NEAR_WALLET_TWO_KEY/V1/AGENT";

/// What the TEE's key signs: this prefix, then the 32 bytes of the message's
/// canonical hash.
pub const TEE_PREFIX: &[u8] = b"NEAR_WALLET_TWO_KEY/V1/TEE";

/// Length of the [public key](TwoKeyPublicKey) as text: two Ed25519 public
/// keys, in lowercase hex.
pub const PUBLIC_KEY_HEX_LEN: usize = 2 * 2 * 32;

/// Length of a proof: two Ed25519 signatures, in lowercase hex.
pub const PROOF_HEX_LEN: usize = 2 * 2 * 64;

/// Wallet [signature schema](SignatureSchema) of two Ed25519 keys, the
/// agent's and the TEE's, that requires a signature of each.
///
/// The proof is `sig_agent ‖ sig_tee` as [`PROOF_HEX_LEN`] characters of
/// lowercase hex, where
///
/// * `sig_agent` is the agent key's signature over <code>[AGENT_PREFIX] ‖ hash</code>,
/// * `sig_tee` is the TEE key's signature over <code>[TEE_PREFIX] ‖ hash</code>,
///
/// and `hash` is the canonical hash of the
/// [request](RequestMessage::hash) or of the
/// [off-chain message](OffchainMessage::hash). The prefixes differ, so a
/// signature of one role is never valid for the other.
pub struct WalletTwoKey;

impl WalletTwoKey {
    fn verify_hash(public_key: &TwoKeyPublicKey, hash: &[u8; 32], proof: &str) -> bool {
        if !public_key.is_valid() {
            return false;
        }
        let Some(proof) = decode_hex::<128>(proof) else {
            return false;
        };
        let (agent, tee) = proof.split_at(64);

        verify_half(&public_key.agent, AGENT_PREFIX, hash, agent)
            && verify_half(&public_key.tee, TEE_PREFIX, hash, tee)
    }
}

impl SignatureSchema for WalletTwoKey {
    type PublicKey = TwoKeyPublicKey;

    #[inline]
    fn verify_request_msg(public_key: &Self::PublicKey, msg: &RequestMessage, proof: &str) -> bool {
        Self::verify_hash(public_key, &msg.hash(), proof)
    }

    #[inline]
    fn verify_offchain_msg(
        public_key: &Self::PublicKey,
        msg: &OffchainMessage,
        proof: &str,
    ) -> bool {
        Self::verify_hash(public_key, &msg.hash(), proof)
    }
}

fn verify_half(
    public_key: &Ed25519PublicKey,
    prefix: &[u8],
    hash: &[u8; 32],
    signature: &[u8],
) -> bool {
    let Ok(public_key) = ed25519_dalek::VerifyingKey::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = ed25519_dalek::Signature::from_slice(signature) else {
        return false;
    };

    // rejects a weak public key
    Ed25519::verify(&public_key, &[prefix, hash].concat(), &signature)
}

/// Strict lowercase hex of exactly `N` bytes.
fn decode_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).ok()?;
    Some(bytes)
}

/// The pair of public keys stored in the contract's state.
///
/// As text it is `agent ‖ tee`: [`PUBLIC_KEY_HEX_LEN`] characters of lowercase
/// hex. [`FromStr`] accepts that form only, and only a
/// [valid](Self::is_valid) pair.
#[derive(Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[cfg_attr(feature = "abi", derive(::borsh::BorshSchema))]
pub struct TwoKeyPublicKey {
    /// Public key of the agent.
    pub agent: Ed25519PublicKey,
    /// Public key of the TEE.
    pub tee: Ed25519PublicKey,
}

impl TwoKeyPublicKey {
    /// Whether the two keys differ and each is a point of the curve that is
    /// not of low order.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.agent != self.tee
            && [&self.agent, &self.tee].into_iter().all(|public_key| {
                ed25519_dalek::VerifyingKey::try_from(public_key).is_ok_and(|key| !key.is_weak())
            })
    }
}

impl fmt::Debug for TwoKeyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl Display for TwoKeyPublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}",
            hex::encode(self.agent.0),
            hex::encode(self.tee.0)
        )
    }
}

impl FromStr for TwoKeyPublicKey {
    type Err = InvalidPublicKey;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = decode_hex::<64>(s).ok_or(InvalidPublicKey)?;
        let (agent, tee) = bytes.split_at(32);
        let public_key = Self {
            agent: Ed25519PublicKey(agent.try_into().unwrap_or_else(|_| unreachable!())),
            tee: Ed25519PublicKey(tee.try_into().unwrap_or_else(|_| unreachable!())),
        };
        public_key
            .is_valid()
            .then_some(public_key)
            .ok_or(InvalidPublicKey)
    }
}

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid public key: expected two different Ed25519 public keys, agent then TEE, as 128 characters of lowercase hex"
)]
pub struct InvalidPublicKey;

#[cfg(test)]
mod tests;
