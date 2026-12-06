//! `vectors/proofs.json` and the rules it holds the schema to.
//!
//! `UPDATE_VECTORS=1 cargo test -p defuse-wallet-two-key-ml-dsa-65 vectors`
//! writes the file again; its new hash then goes into
//! [`vectors_are_the_published_ones`].

use std::{collections::BTreeMap, env, fs, path::Path, time::Duration};

use defuse_crypto::{Signer, ml_dsa::ml_dsa};
use defuse_wallet::{Request, Timestamp, offchain::OffchainMessage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::*;

type Key = ml_dsa::SigningKey<ml_dsa::MlDsa65>;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/proofs.json");

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Vectors {
    /// How the signatures of this file were made.
    signing: String,
    /// The one text form of a proof.
    text: String,
    agent_prefix: String,
    tee_prefix: String,
    proof_len: usize,
    /// FIPS 204 seeds (`xi`) of the three keys, in hex.
    seeds: BTreeMap<String, String>,
    /// What a half signs after its prefix; `other_hash` is another message's.
    hash: String,
    other_hash: String,
    /// The pair as the contract holds it: `hash(agent) ‖ hash(tee)`.
    public_key: String,
    /// Proofs to build from the seeds; `proof_sha256` is of the proof's text.
    built: Vec<Built>,
    /// Proofs given as text.
    texts: Vec<Text>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Built {
    name: String,
    agent: Half,
    tee: Half,
    proof_sha256: String,
    valid: bool,
}

/// A half: the key that signs, the prefix it signs under (`agent`, `tee`,
/// `none`), the hash (`hash`, `other_hash`), and whether the signature is
/// replaced with zeros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Half {
    key: String,
    prefix: String,
    hash: String,
    zeros: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Text {
    name: String,
    proof: String,
    valid: bool,
}

fn seeds() -> BTreeMap<String, [u8; 32]> {
    let seed = |first: u8| core::array::from_fn(|i| first.wrapping_add(u8::try_from(i).unwrap()));
    [("agent", 0), ("tee", 32), ("stranger", 64)]
        .map(|(name, first)| (name.to_owned(), seed(first)))
        .into()
}

fn key(name: &str) -> Key {
    Key::from_seed(&seeds()[name].into())
}

fn hashes() -> BTreeMap<&'static str, [u8; 32]> {
    [
        ("hash", Sha256::digest(b"request").into()),
        ("other_hash", Sha256::digest(b"another request").into()),
    ]
    .into()
}

fn pair() -> TwoKeyPublicKey {
    TwoKeyPublicKey {
        agent: key("agent").public_key().hash(),
        tee: key("tee").public_key().hash(),
    }
}

async fn half(spec: &Half) -> WalletMlDsa65Proof {
    let prefix = match spec.prefix.as_str() {
        "agent" => AGENT_PREFIX,
        "tee" => TEE_PREFIX,
        "none" => b"",
        other => panic!("prefix {other}"),
    };
    let key = key(&spec.key);
    let signature = key
        .sign(&[prefix, &hashes()[spec.hash.as_str()]].concat())
        .await
        .unwrap();
    WalletMlDsa65Proof {
        public_key: key.public_key().into(),
        signature: if spec.zeros { [0; _] } else { signature.into() },
    }
}

async fn text(agent: &Half, tee: &Half) -> String {
    serde_json::to_string(&WalletTwoKeyMlDsa65Proof {
        agent: half(agent).await,
        tee: half(tee).await,
    })
    .unwrap()
}

fn spec(key: &str, prefix: &str, hash: &str, zeros: bool) -> Half {
    Half {
        key: key.to_owned(),
        prefix: prefix.to_owned(),
        hash: hash.to_owned(),
        zeros,
    }
}

async fn built() -> Vec<Built> {
    let h = spec;
    let (agent, tee) = (
        h("agent", "agent", "hash", false),
        h("tee", "tee", "hash", false),
    );

    let mut built = Vec::new();
    for (name, a, t, valid) in [
        ("both halves", agent.clone(), tee.clone(), true),
        ("the roles swapped", tee.clone(), agent.clone(), false),
        (
            "the agent's half twice",
            agent.clone(),
            agent.clone(),
            false,
        ),
        ("the TEE's half twice", tee.clone(), tee.clone(), false),
        (
            "the agent signed for the TEE",
            agent.clone(),
            h("agent", "tee", "hash", false),
            false,
        ),
        (
            "the TEE signed for the agent",
            h("tee", "agent", "hash", false),
            tee.clone(),
            false,
        ),
        (
            "a stranger's half for the agent",
            h("stranger", "agent", "hash", false),
            tee.clone(),
            false,
        ),
        (
            "a stranger's half for the TEE",
            agent.clone(),
            h("stranger", "tee", "hash", false),
            false,
        ),
        (
            "the agent signed the hash with no prefix",
            h("agent", "none", "hash", false),
            tee.clone(),
            false,
        ),
        (
            "the TEE signed the hash with no prefix",
            agent.clone(),
            h("tee", "none", "hash", false),
            false,
        ),
        (
            "a proof of another hash",
            h("agent", "agent", "other_hash", false),
            h("tee", "tee", "other_hash", false),
            false,
        ),
        (
            "the agent signed another hash",
            h("agent", "agent", "other_hash", false),
            tee.clone(),
            false,
        ),
        (
            "zeros for the agent's signature",
            h("agent", "agent", "hash", true),
            tee.clone(),
            false,
        ),
        (
            "zeros for the TEE's signature",
            agent.clone(),
            h("tee", "tee", "hash", true),
            false,
        ),
    ] {
        built.push(Built {
            name: name.to_owned(),
            proof_sha256: hex::encode(Sha256::digest(text(&a, &t).await)),
            agent: a,
            tee: t,
            valid,
        });
    }

    built
}

async fn texts() -> Vec<Text> {
    let valid = text(
        &spec("agent", "agent", "hash", false),
        &spec("tee", "tee", "hash", false),
    )
    .await;
    let value: serde_json::Value = serde_json::from_str(&valid).unwrap();
    [
        ("both halves", valid.clone(), true),
        (
            "the fields of a half in the other order",
            valid.replacen(
                &format!(
                    r#""public_key":{},"signature":{}"#,
                    value["agent"]["public_key"], value["agent"]["signature"]
                ),
                &format!(
                    r#""signature":{},"public_key":{}"#,
                    value["agent"]["signature"], value["agent"]["public_key"]
                ),
                1,
            ),
            false,
        ),
        (
            "the TEE's half first",
            format!(r#"{{"tee":{},"agent":{}}}"#, value["tee"], value["agent"]),
            false,
        ),
        ("a space after a colon", valid.replacen(':', ": ", 1), false),
        ("a trailing newline", format!("{valid}\n"), false),
        (
            "a key in base64 with no padding",
            valid.replacen("=\"", "\"", 1),
            false,
        ),
        (
            "the halves as arrays, padded to the length",
            {
                let half = |role: &str| {
                    format!(
                        "[{},{}]",
                        value[role]["public_key"], value[role]["signature"]
                    )
                };
                let s = format!("[{},{}]", half("agent"), half("tee"));
                format!("{s}{}", " ".repeat(PROOF_LEN - s.len()))
            },
            false,
        ),
        ("empty", String::new(), false),
    ]
    .map(|(name, proof, valid)| Text {
        name: name.to_owned(),
        proof,
        valid,
    })
    .into()
}

async fn vectors() -> Vectors {
    Vectors {
        signing: "ML-DSA-65 (FIPS 204), pure, empty context, the deterministic variant \
                  (rnd = 32 zero bytes); a key is ML-DSA.KeyGen_internal of its 32-byte seed. \
                  A hedged signature verifies as well, but does not give these digests."
            .to_owned(),
        text: "compact JSON, `agent` then `tee`, `public_key` then `signature`, standard base64 \
               with padding; no other text is a proof"
            .to_owned(),
        agent_prefix: String::from_utf8(AGENT_PREFIX.to_vec()).unwrap(),
        tee_prefix: String::from_utf8(TEE_PREFIX.to_vec()).unwrap(),
        proof_len: PROOF_LEN,
        seeds: seeds()
            .into_iter()
            .map(|(name, seed)| (name, hex::encode(seed)))
            .collect(),
        hash: hex::encode(hashes()["hash"]),
        other_hash: hex::encode(hashes()["other_hash"]),
        public_key: pair().to_string(),
        built: built().await,
        texts: texts().await,
    }
}

fn published() -> Vectors {
    serde_json::from_slice(&fs::read(PATH).unwrap()).unwrap()
}

/// Implementations that sign for this contract carry a byte-identical copy of
/// the file and hold the same hash.
#[test]
fn vectors_are_the_published_ones() {
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(PATH).unwrap())),
        "a5af09105a31b444a08556fbc7e18a8cf6526de8ae371d20dbfa79f06878bb52"
    );
}

#[tokio::test]
async fn vectors_are_reproduced() {
    let vectors = vectors().await;
    if env::var_os("UPDATE_VECTORS").is_some() {
        fs::write(
            Path::new(PATH),
            serde_json::to_string_pretty(&vectors).unwrap() + "\n",
        )
        .unwrap();
    }
    assert_eq!(vectors, published());
}

#[tokio::test]
async fn vectors_verify_as_stated() {
    let vectors = published();
    let public_key: TwoKeyPublicKey = vectors.public_key.parse().unwrap();
    let hash = hashes()["hash"];
    assert_eq!(hex::encode(hash), vectors.hash);
    assert!(vectors.built.iter().any(|case| case.valid));

    for case in &vectors.built {
        let proof = text(&case.agent, &case.tee).await;
        assert_eq!(proof.len(), PROOF_LEN, "{}", case.name);
        assert_eq!(
            WalletTwoKeyMlDsa65::verify_hash(&public_key, &hash, &proof),
            case.valid,
            "{}",
            case.name
        );
    }
    for case in &vectors.texts {
        assert_eq!(
            WalletTwoKeyMlDsa65::verify_hash(&public_key, &hash, &case.proof),
            case.valid,
            "{}",
            case.name
        );
        assert_eq!(
            WalletTwoKeyMlDsa65Proof::parse(&case.proof).is_some(),
            case.valid,
            "{}",
            case.name
        );
    }
}

#[tokio::test]
async fn a_proof_has_one_text() {
    let proof = WalletTwoKeyMlDsa65Proof {
        agent: half(&Half {
            key: "agent".to_owned(),
            prefix: "agent".to_owned(),
            hash: "hash".to_owned(),
            zeros: false,
        })
        .await,
        tee: half(&Half {
            key: "tee".to_owned(),
            prefix: "tee".to_owned(),
            hash: "hash".to_owned(),
            zeros: false,
        })
        .await,
    };
    let text = serde_json::to_string(&proof).unwrap();

    assert_eq!(text.len(), PROOF_LEN);
    assert_eq!(WalletTwoKeyMlDsa65Proof::parse(&text), Some(proof));

    // every single-character change of the frame is refused
    for (i, c) in text
        .char_indices()
        .filter(|(_, c)| !c.is_ascii_alphanumeric())
    {
        if matches!(c, '+' | '/' | '=') {
            continue;
        }
        let mut changed = text.clone();
        changed.replace_range(i..=i, " ");
        assert!(
            WalletTwoKeyMlDsa65Proof::parse(&changed).is_none(),
            "{c:?} at {i}"
        );
    }
}

#[tokio::test]
async fn a_request_and_an_offchain_message_never_share_a_proof() {
    let signer = WalletTwoKeyMlDsa65Signer {
        agent: key("agent"),
        tee: key("tee"),
    };
    let request = RequestMessage {
        pay_for_gas: false,
        chain_id: "mainnet".to_owned(),
        signer_id: "wallet.near".parse().unwrap(),
        nonce: 0,
        created_at: Timestamp::now(),
        timeout: Duration::from_hours(1),
        request: Request::new(),
    };
    let offchain = OffchainMessage {
        chain_id: "mainnet".to_owned(),
        signer_id: "wallet.near".parse().unwrap(),
        path: Vec::new(),
        timestamp: Timestamp::now(),
        payload: String::new(),
    };
    let of_request = defuse_wallet_sdk::WalletSigner::sign_request_msg(&signer, &request)
        .await
        .unwrap();
    let of_offchain = defuse_wallet_sdk::WalletSigner::sign_offchain_msg(&signer, &offchain)
        .await
        .unwrap();

    assert!(WalletTwoKeyMlDsa65::verify_request_msg(
        &pair(),
        &request,
        &of_request
    ));
    assert!(WalletTwoKeyMlDsa65::verify_offchain_msg(
        &pair(),
        &offchain,
        &of_offchain
    ));
    assert!(!WalletTwoKeyMlDsa65::verify_request_msg(
        &pair(),
        &request,
        &of_offchain
    ));
    assert!(!WalletTwoKeyMlDsa65::verify_offchain_msg(
        &pair(),
        &offchain,
        &of_request
    ));

    // a changed request fails
    let changed = RequestMessage {
        nonce: 1,
        ..request
    };
    assert!(!WalletTwoKeyMlDsa65::verify_request_msg(
        &pair(),
        &changed,
        &of_request
    ));
}

#[test]
fn the_public_key_text_round_trips() {
    let text = pair().to_string();
    assert_eq!(text.len(), 128);
    assert_eq!(text.parse(), Ok(pair()));

    for invalid in [
        String::new(),
        text.to_uppercase(),
        format!("0x{text}"),
        format!("{},{}", &text[..64], &text[64..]),
        format!("{text}00"),
        text[2..].to_owned(),
        format!("{0}{0}", &text[..64]),
    ] {
        assert_eq!(invalid.parse::<TwoKeyPublicKey>(), Err(InvalidPublicKey));
    }
}
