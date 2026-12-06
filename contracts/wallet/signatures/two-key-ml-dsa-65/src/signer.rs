use defuse_crypto::{Signer, ml_dsa::MlDsa65};
use defuse_wallet_sdk::{Proof, RequestMessage, WalletSigner};

use crate::{
    AGENT_PREFIX, TEE_PREFIX, TwoKeyPublicKey, WalletMlDsa65Proof, WalletTwoKeyMlDsa65,
    WalletTwoKeyMlDsa65Proof,
};

/// Signer wrapper for [`WalletTwoKeyMlDsa65`] signature schema that holds
/// both keys. The two roles usually sign apart: see [`sign_half`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletTwoKeyMlDsa65Signer<A, T> {
    pub agent: A,
    pub tee: T,
}

/// Sign the half of a role: its `prefix`, then the canonical hash.
pub async fn sign_half<S>(
    signer: &S,
    prefix: &[u8],
    hash: &[u8; 32],
) -> Result<WalletMlDsa65Proof, S::Error>
where
    S: Signer<MlDsa65>,
{
    Ok(WalletMlDsa65Proof {
        public_key: signer.public_key().into(),
        signature: signer.sign(&[prefix, hash].concat()).await?.into(),
    })
}

impl<A, T> WalletTwoKeyMlDsa65Signer<A, T>
where
    A: Signer<MlDsa65, Error: Send>,
    T: Signer<MlDsa65, Error = A::Error>,
{
    async fn sign_hash(&self, hash: &[u8; 32]) -> Result<Proof, A::Error> {
        let proof = WalletTwoKeyMlDsa65Proof {
            agent: sign_half(&self.agent, AGENT_PREFIX, hash).await?,
            tee: sign_half(&self.tee, TEE_PREFIX, hash).await?,
        };
        Ok(serde_json::to_string(&proof).unwrap_or_else(|_| unreachable!()))
    }
}

impl<A, T> WalletSigner<WalletTwoKeyMlDsa65> for WalletTwoKeyMlDsa65Signer<A, T>
where
    A: Signer<MlDsa65, Error: Send>,
    T: Signer<MlDsa65, Error = A::Error>,
{
    type Error = A::Error;

    #[inline]
    fn public_key(&self) -> TwoKeyPublicKey {
        TwoKeyPublicKey {
            agent: self.agent.public_key().hash(),
            tee: self.tee.public_key().hash(),
        }
    }

    async fn sign_request_msg(&self, msg: &RequestMessage) -> Result<Proof, Self::Error> {
        self.sign_hash(&msg.hash()).await
    }

    async fn sign_offchain_msg(
        &self,
        msg: &defuse_wallet::offchain::OffchainMessage,
    ) -> Result<Proof, Self::Error> {
        self.sign_hash(&msg.hash()).await
    }
}

#[cfg(test)]
mod tests {
    use defuse_crypto::ml_dsa::ml_dsa;
    use defuse_wallet::{DEFAULT_TIMEOUT, Request, SignatureSchema, Timestamp};
    use defuse_wallet_sdk::MAINNET;

    use super::*;

    type Key = ml_dsa::SigningKey<ml_dsa::MlDsa65>;

    fn key(seed: u8) -> Key {
        ml_dsa::SigningKey::from_seed(&[seed; 32].into())
    }

    fn signer(agent: u8, tee: u8) -> WalletTwoKeyMlDsa65Signer<Key, Key> {
        WalletTwoKeyMlDsa65Signer {
            agent: key(agent),
            tee: key(tee),
        }
    }

    fn msg() -> RequestMessage {
        RequestMessage {
            pay_for_gas: false,
            chain_id: MAINNET.to_string(),
            signer_id: "signer.near".parse().unwrap(),
            nonce: 0,
            created_at: Timestamp::now(),
            timeout: DEFAULT_TIMEOUT,
            request: Request::new(),
        }
    }

    async fn proof(agent: (u8, &[u8]), tee: (u8, &[u8]), msg: &RequestMessage) -> String {
        serde_json::to_string(&WalletTwoKeyMlDsa65Proof {
            agent: sign_half(&key(agent.0), agent.1, &msg.hash())
                .await
                .unwrap(),
            tee: sign_half(&key(tee.0), tee.1, &msg.hash()).await.unwrap(),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn sign_verify_ok() {
        let (signer, msg) = (signer(1, 2), msg());
        let proof = signer.sign_request_msg(&msg).await.unwrap();

        assert_eq!(proof.len(), crate::PROOF_LEN);
        assert!(WalletTwoKeyMlDsa65::verify_request_msg(
            &signer.public_key(),
            &msg,
            &proof
        ));
        assert_eq!(
            proof,
            self::proof((1, AGENT_PREFIX), (2, TEE_PREFIX), &msg).await
        );
    }

    #[tokio::test]
    async fn verify_fail() {
        let msg = msg();
        let public_key = signer(1, 2).public_key();

        for (case, proof) in [
            (
                "other agent key",
                proof((3, AGENT_PREFIX), (2, TEE_PREFIX), &msg).await,
            ),
            (
                "other TEE key",
                proof((1, AGENT_PREFIX), (3, TEE_PREFIX), &msg).await,
            ),
            (
                "agent signs twice",
                proof((1, AGENT_PREFIX), (1, TEE_PREFIX), &msg).await,
            ),
            (
                "roles swapped",
                proof((2, AGENT_PREFIX), (1, TEE_PREFIX), &msg).await,
            ),
            (
                "agent under the TEE's prefix",
                proof((1, TEE_PREFIX), (2, TEE_PREFIX), &msg).await,
            ),
            (
                "TEE under the agent's prefix",
                proof((1, AGENT_PREFIX), (2, AGENT_PREFIX), &msg).await,
            ),
            ("no prefix", proof((1, b""), (2, b""), &msg).await),
        ] {
            assert!(
                !WalletTwoKeyMlDsa65::verify_request_msg(&public_key, &msg, &proof),
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn equal_keys_fail() {
        let (signer, msg) = (signer(1, 1), msg());
        let proof = signer.sign_request_msg(&msg).await.unwrap();

        assert!(!signer.public_key().is_valid());
        assert!(!WalletTwoKeyMlDsa65::verify_request_msg(
            &signer.public_key(),
            &msg,
            &proof
        ));
        assert_eq!(
            signer.public_key().to_string().parse::<TwoKeyPublicKey>(),
            Err(crate::InvalidPublicKey)
        );
    }

    #[test]
    fn public_key_text() {
        let public_key = signer(1, 2).public_key();
        let s = public_key.to_string();

        assert_eq!(s.len(), 128);
        assert_eq!(s.parse(), Ok(public_key));
        for invalid in [s.to_uppercase(), format!("{s}00"), s[2..].to_string()] {
            assert_eq!(
                invalid.parse::<TwoKeyPublicKey>(),
                Err(crate::InvalidPublicKey)
            );
        }
    }
}
