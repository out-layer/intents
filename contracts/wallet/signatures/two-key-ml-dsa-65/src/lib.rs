#![doc = include_str!("../README.md")]

#[cfg(feature = "contract")]
mod contract;
#[cfg(feature = "signer")]
mod signer;
#[cfg(feature = "signer")]
pub use self::signer::*;
#[cfg(test)]
mod tests;

use core::{
    fmt::{self, Display},
    str::FromStr,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use borsh::{BorshDeserialize, BorshSerialize};
pub use defuse_crypto as crypto;
use defuse_crypto::{
    Curve,
    ml_dsa::{MlDsa65, MlDsa65PublicKey, MlDsa65PublicKeyHash, PUBLIC_KEY_LEN, SIGNATURE_LEN},
};
use defuse_wallet::{RequestMessage, SignatureSchema, offchain::OffchainMessage};
pub use defuse_wallet_ml_dsa_65::WalletMlDsa65Proof;
use serde::Serialize;

/// What the agent's key signs: this prefix, then the 32 bytes of the
/// message's canonical hash.
pub const AGENT_PREFIX: &[u8] = b"NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/AGENT";

/// What the TEE's key signs: this prefix, then the 32 bytes of the message's
/// canonical hash.
pub const TEE_PREFIX: &[u8] = b"NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/TEE";

/// Length of a [proof](WalletTwoKeyMlDsa65Proof) as text.
pub const PROOF_LEN: usize =
    r#"{"agent":{"public_key":"","signature":""},"tee":{"public_key":"","signature":""}}"#.len()
        + 2 * (PUBLIC_KEY_LEN.div_ceil(3) + SIGNATURE_LEN.div_ceil(3)) * 4;

/// Post-quantum wallet [signature schema](SignatureSchema) of two
/// [`MlDsa65`] keys, the agent's and the TEE's, that requires a signature
/// of each.
///
/// The prefixes differ, so a signature of one role is never valid for the
/// other.
pub struct WalletTwoKeyMlDsa65;

impl WalletTwoKeyMlDsa65 {
    fn verify_hash(public_key: &TwoKeyPublicKey, hash: &[u8; 32], proof: &str) -> bool {
        if !public_key.is_valid() {
            return false;
        }
        let Some(proof) = WalletTwoKeyMlDsa65Proof::parse(proof) else {
            return false;
        };

        verify_half(&public_key.agent, AGENT_PREFIX, hash, &proof.agent)
            && verify_half(&public_key.tee, TEE_PREFIX, hash, &proof.tee)
    }
}

impl SignatureSchema for WalletTwoKeyMlDsa65 {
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
    public_key: &MlDsa65PublicKeyHash,
    prefix: &[u8],
    hash: &[u8; 32],
    proof: &WalletMlDsa65Proof,
) -> bool {
    let proof_public_key = MlDsa65PublicKey(proof.public_key);
    if proof_public_key.hash() != *public_key {
        return false;
    }

    MlDsa65::verify(
        &proof_public_key,
        &[prefix, hash].concat(),
        &proof.signature.into(),
    )
}

/// Proof used by [`WalletTwoKeyMlDsa65`]: a public key and a signature of
/// each role.
///
/// As text it is the JSON
/// `{"agent":{"public_key":"…","signature":"…"},"tee":{"public_key":"…","signature":"…"}}`
/// with no whitespace, the fields in that order and the values in standard
/// base64 with padding: [`PROOF_LEN`] characters. [`parse`](Self::parse)
/// accepts that text and no other, so a proof has one form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletTwoKeyMlDsa65Proof {
    /// The agent key's signature over <code>[AGENT_PREFIX] ‖ hash</code>
    pub agent: WalletMlDsa65Proof,
    /// The TEE key's signature over <code>[TEE_PREFIX] ‖ hash</code>
    pub tee: WalletMlDsa65Proof,
}

impl WalletTwoKeyMlDsa65Proof {
    /// Parse the one text form of a proof.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.strip_prefix(r#"{"agent":"#)?;
        let (agent, s) = parse_half(s)?;
        let s = s.strip_prefix(r#","tee":"#)?;
        let (tee, s) = parse_half(s)?;
        (s == "}").then_some(Self { agent, tee })
    }
}

fn parse_half(s: &str) -> Option<(WalletMlDsa65Proof, &str)> {
    let s = s.strip_prefix(r#"{"public_key":""#)?;
    let (public_key, s) = parse_base64(s)?;
    let s = s.strip_prefix(r#"","signature":""#)?;
    let (signature, s) = parse_base64(s)?;
    let s = s.strip_prefix(r#""}"#)?;
    Some((
        WalletMlDsa65Proof {
            public_key,
            signature,
        },
        s,
    ))
}

/// Exactly `N` bytes off the front of `s`, in canonical padded base64.
fn parse_base64<const N: usize>(s: &str) -> Option<([u8; N], &str)> {
    let (encoded, rest) = s.split_at_checked(N.div_ceil(3) * 4)?;
    let bytes = STANDARD.decode(encoded).ok()?.try_into().ok()?;
    Some((bytes, rest))
}

/// The pair of public key [hashes](MlDsa65PublicKey::hash) stored in the
/// contract's state.
///
/// As text it is `agent ‖ tee`: 128 characters of lowercase hex. [`FromStr`]
/// accepts that form only, and only a [valid](Self::is_valid) pair.
#[derive(Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[cfg_attr(feature = "abi", derive(::borsh::BorshSchema))]
pub struct TwoKeyPublicKey {
    /// Hash of the agent's public key
    pub agent: MlDsa65PublicKeyHash,
    /// Hash of the TEE's public key
    pub tee: MlDsa65PublicKeyHash,
}

impl TwoKeyPublicKey {
    /// Whether the two keys differ.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.agent != self.tee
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
        // strict lowercase hex
        if s.len() != 128 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(InvalidPublicKey);
        }
        let mut bytes = [0; 64];
        hex::decode_to_slice(s, &mut bytes).map_err(|_| InvalidPublicKey)?;
        let (agent, tee) = bytes.split_at(32);

        let public_key = Self {
            agent: MlDsa65PublicKeyHash(agent.try_into().unwrap_or_else(|_| unreachable!())),
            tee: MlDsa65PublicKeyHash(tee.try_into().unwrap_or_else(|_| unreachable!())),
        };
        public_key
            .is_valid()
            .then_some(public_key)
            .ok_or(InvalidPublicKey)
    }
}

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid public key: expected hashes of two different ML-DSA-65 public keys, agent then TEE, as 128 characters of lowercase hex"
)]
pub struct InvalidPublicKey;
