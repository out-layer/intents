use core::time::Duration;

use defuse_crypto::ed25519::ed25519_dalek::{Signer, SigningKey};
use defuse_wallet::{NearPromise, NearToken, Request, offchain::OffchainMessage};
use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
struct Vectors {
    agent_prefix: String,
    tee_prefix: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    public_key: String,
    public_key_valid: bool,
    hash: String,
    proof: String,
    valid: bool,
}

const VECTORS: &str = include_str!("../vectors/halves.json");

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS).unwrap()
}

/// Implementations that sign for this contract carry a byte-identical copy of
/// the file and hold the same hash.
#[test]
fn vectors_are_the_published_ones() {
    use sha2::{Digest, Sha256};

    assert_eq!(
        hex::encode(Sha256::digest(VECTORS)),
        "759bf4f31742717e1d7fa919e3a9ba9ad76810fcc725bf75e5dc13295e07fd60"
    );
}

#[test]
fn vectors_carry_the_prefixes() {
    let vectors = vectors();
    assert_eq!(vectors.agent_prefix.as_bytes(), AGENT_PREFIX);
    assert_eq!(vectors.tee_prefix.as_bytes(), TEE_PREFIX);
}

#[test]
fn vectors_verify_as_stated() {
    let vectors = vectors();
    assert!(vectors.cases.iter().any(|case| case.valid));

    for case in vectors.cases {
        let bytes = decode_hex::<64>(&case.public_key).expect(&case.name);
        let public_key = TwoKeyPublicKey {
            agent: Ed25519PublicKey(bytes[..32].try_into().unwrap()),
            tee: Ed25519PublicKey(bytes[32..].try_into().unwrap()),
        };
        let hash = decode_hex::<32>(&case.hash).expect(&case.name);

        assert_eq!(
            WalletTwoKey::verify_hash(&public_key, &hash, &case.proof),
            case.valid,
            "{}",
            case.name
        );
        assert_eq!(
            case.public_key.parse::<TwoKeyPublicKey>().is_ok(),
            case.public_key_valid,
            "{}",
            case.name
        );
    }
}

fn keys() -> (SigningKey, SigningKey, TwoKeyPublicKey) {
    let agent = SigningKey::from_bytes(&[1; 32]);
    let tee = SigningKey::from_bytes(&[2; 32]);
    let public_key = TwoKeyPublicKey {
        agent: agent.verifying_key().into(),
        tee: tee.verifying_key().into(),
    };
    (agent, tee, public_key)
}

fn prove(agent: &SigningKey, tee: &SigningKey, hash: [u8; 32]) -> String {
    let agent = agent.sign(&[AGENT_PREFIX, &hash].concat());
    let tee = tee.sign(&[TEE_PREFIX, &hash].concat());
    hex::encode([agent.to_bytes(), tee.to_bytes()].concat())
}

fn request_msg() -> RequestMessage {
    RequestMessage {
        pay_for_gas: false,
        chain_id: "mainnet".to_string(),
        signer_id: "agent.owner.near".parse().unwrap(),
        nonce: 7,
        created_at: "2026-11-26T10:00:00Z".parse().unwrap(),
        timeout: Duration::from_hours(1),
        request: Request::new().external([NearPromise::new(
            "receiver.near".parse::<defuse_wallet::AccountId>().unwrap(),
        )
        .transfer(NearToken::from_near(1))]),
    }
}

#[test]
fn a_request_and_an_offchain_message_never_share_a_proof() {
    let (agent, tee, public_key) = keys();
    let request = request_msg();
    let offchain = OffchainMessage {
        chain_id: "mainnet".to_string(),
        signer_id: "agent.owner.near".parse().unwrap(),
        path: Vec::new(),
        timestamp: "2026-11-26T10:00:00Z".parse().unwrap(),
        payload: "payload".to_string(),
    };

    let for_request = prove(&agent, &tee, request.hash());
    let for_offchain = prove(&agent, &tee, offchain.hash());

    assert!(WalletTwoKey::verify_request_msg(
        &public_key,
        &request,
        &for_request
    ));
    assert!(WalletTwoKey::verify_offchain_msg(
        &public_key,
        &offchain,
        &for_offchain
    ));
    assert!(!WalletTwoKey::verify_request_msg(
        &public_key,
        &request,
        &for_offchain
    ));
    assert!(!WalletTwoKey::verify_offchain_msg(
        &public_key,
        &offchain,
        &for_request
    ));
}

#[test]
fn a_changed_request_fails() {
    let (agent, tee, public_key) = keys();
    let request = request_msg();
    let proof = prove(&agent, &tee, request.hash());

    let mut changed = request;
    changed.nonce += 1;
    assert!(!WalletTwoKey::verify_request_msg(
        &public_key,
        &changed,
        &proof
    ));
}

#[test]
fn the_public_key_text_round_trips() {
    let (_, _, public_key) = keys();
    let text = public_key.to_string();

    assert_eq!(text.len(), PUBLIC_KEY_HEX_LEN);
    assert_eq!(text.parse::<TwoKeyPublicKey>(), Ok(public_key));
    assert_eq!(prove(&keys().0, &keys().1, [0; 32]).len(), PROOF_HEX_LEN);

    for refused in [
        text.to_uppercase(),
        format!("0x{text}"),
        format!("{text}00"),
        text[..text.len() - 2].to_string(),
        format!("{},{}", &text[..64], &text[64..]),
        String::new(),
    ] {
        assert_eq!(
            refused.parse::<TwoKeyPublicKey>(),
            Err(InvalidPublicKey),
            "{refused}"
        );
    }
}
