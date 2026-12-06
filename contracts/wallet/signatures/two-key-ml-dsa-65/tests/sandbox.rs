//! The two-key ML-DSA-65 wallet contract on a sandbox: installed on a named
//! account by the account itself, and driven by `w_execute_signed` from a
//! relayer.

#![cfg(feature = "signer")]

use std::{
    env, fs,
    path::Path,
    sync::{
        LazyLock,
        atomic::{AtomicU8, AtomicU32, Ordering},
    },
    time::Duration,
};

use defuse_wallet::{
    NearPromise, Request, RequestMessage, Timestamp, WalletAuthorization, WalletOp,
    actions::FunctionCall as WalletFunctionCall, offchain::OffchainMessage,
};
use defuse_wallet_sdk::WalletSigner;
use defuse_wallet_two_key_ml_dsa_65::{
    AGENT_PREFIX, TEE_PREFIX, TwoKeyPublicKey, WalletMlDsa65Proof, WalletTwoKeyMlDsa65Proof,
    WalletTwoKeyMlDsa65Signer, crypto::ml_dsa::ml_dsa, sign_half,
};
use near_kit::{
    AccountId, CryptoHash, Gas, NearToken, SigningNear,
    protocol::{Action, PublishMode},
    signer::{InMemorySigner, SecretKey},
    transaction::FunctionCall,
};
use near_kit_sandbox::Sandbox;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

type Key = ml_dsa::SigningKey<ml_dsa::MlDsa65>;

static WASM: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../")
        // if out dir path is absolute - base is ignored during join
        .join(env::var("DEFUSE_USE_OUT_DIR").as_deref().unwrap_or("./res"))
        .join("defuse-wallet-two-key-ml-dsa-65.wasm");
    fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
});
static CODE_HASH: LazyLock<[u8; 32]> = LazyLock::new(|| Sha256::digest(&*WASM).into());

/// Clocks of the sandbox and of the test differ by less than this.
const LAG: Duration = Duration::from_mins(1);

/// The most `w_execute_signed` burns on a request that carries no call.
const CEILING: Gas = Gas::from_tgas(6);

/// The most it burns on the largest call: what a transaction of 300 Tgas
/// leaves beside the 250 Tgas of the call itself.
const CEILING_OF_A_CALL: Gas = Gas::from_tgas(30);

/// The root account of the shared sandbox, with the contract published.
async fn root() -> SigningNear {
    static PUBLISH: OnceCell<()> = OnceCell::const_new();

    let root = Sandbox::builder()
        .shared()
        .await
        .expect("failed to start sandbox")
        .root_account();

    PUBLISH
        .get_or_init(|| async {
            root.transaction(root.account_id())
                .add_action(Action::publish(&**WASM, PublishMode::Immutable))
                .await
                .unwrap()
                .checked()
                .unwrap();
        })
        .await;

    root
}

fn key() -> Key {
    static SEED: AtomicU8 = AtomicU8::new(1);
    ml_dsa::SigningKey::from_seed(&[SEED.fetch_add(1, Ordering::Relaxed); 32].into())
}

async fn half(key: &Key, prefix: &[u8], hash: [u8; 32]) -> WalletMlDsa65Proof {
    sign_half(key, prefix, &hash).await.unwrap()
}

fn proof(agent: WalletMlDsa65Proof, tee: WalletMlDsa65Proof) -> String {
    serde_json::to_string(&WalletTwoKeyMlDsa65Proof { agent, tee }).unwrap()
}

/// A wallet: a named account, the secret key that created it, and the two
/// keys of its pair.
struct Wallet {
    account: SigningNear,
    account_key: SecretKey,
    agent: Key,
    tee: Key,
    nonce: AtomicU32,
}

impl Wallet {
    /// Create and fund a sub-account of the root with a full-access key.
    async fn create(root: &SigningNear, name: &str) -> Self {
        let account_id: AccountId = format!("{name}.{}", root.account_id()).parse().unwrap();
        let account_key = SecretKey::generate_ed25519();
        root.transaction(account_id.clone())
            .add_action(Action::create_account())
            .add_action(Action::transfer(NearToken::from_near(10)))
            .add_action(Action::add_full_access_key(account_key.public_key()))
            .await
            .unwrap()
            .checked()
            .unwrap();

        Self {
            account: root.with_signer(InMemorySigner::new(account_id, account_key.clone())),
            account_key,
            agent: key(),
            tee: key(),
            nonce: AtomicU32::new(0),
        }
    }

    fn id(&self) -> &AccountId {
        self.account.account_id()
    }

    fn public_key(&self) -> TwoKeyPublicKey {
        WalletTwoKeyMlDsa65Signer {
            agent: self.agent.clone(),
            tee: self.tee.clone(),
        }
        .public_key()
    }

    /// The installing actions: the global contract by its hash, then the
    /// init, signed by the account itself.
    fn install(public_key: &str) -> [Action; 2] {
        [
            Action::deploy_from(CryptoHash::from(*CODE_HASH)),
            FunctionCall::new("w_init")
                .args(json!({ "public_key": public_key }))
                .gas(Gas::from_tgas(10))
                .deposit(NearToken::from_yoctonear(1))
                .try_into()
                .unwrap(),
        ]
    }

    async fn installed(root: &SigningNear, name: &str) -> Self {
        let wallet = Self::create(root, name).await;
        let [deploy, init] = Self::install(&wallet.public_key().to_string());
        wallet
            .account
            .transaction(wallet.id())
            .add_action(deploy)
            .add_action(init)
            .await
            .unwrap()
            .checked()
            .unwrap();
        wallet
    }

    fn msg(&self, request: impl Into<Request>) -> RequestMessage {
        RequestMessage {
            pay_for_gas: false,
            chain_id: self.account.near().chain_id().to_string(),
            signer_id: self.id().as_str().parse().unwrap(),
            nonce: self.nonce.fetch_add(1, Ordering::Relaxed),
            created_at: Timestamp::now() - LAG,
            timeout: Duration::from_hours(1),
            request: request.into(),
        }
    }

    async fn agent_half(&self, hash: [u8; 32]) -> WalletMlDsa65Proof {
        half(&self.agent, AGENT_PREFIX, hash).await
    }

    async fn tee_half(&self, hash: [u8; 32]) -> WalletMlDsa65Proof {
        half(&self.tee, TEE_PREFIX, hash).await
    }

    async fn proof(&self, hash: [u8; 32]) -> String {
        proof(self.agent_half(hash).await, self.tee_half(hash).await)
    }
}

/// Relay `w_execute_signed` from the root account; the gas the wallet
/// contract's own receipt burnt, or `None` when the call failed.
async fn relay(
    root: &SigningNear,
    wallet: &Wallet,
    msg: &RequestMessage,
    proof: &str,
) -> Option<Gas> {
    relay_within(root, wallet, msg, proof, CEILING).await
}

async fn relay_within(
    root: &SigningNear,
    wallet: &Wallet,
    msg: &RequestMessage,
    proof: &str,
    ceiling: Gas,
) -> Option<Gas> {
    let outcome = root
        .transaction(wallet.id())
        .add_action(
            FunctionCall::new("w_execute_signed")
                .args(json!({ "msg": msg, "proof": proof }))
                .gas(Gas::from_tgas(300)),
        )
        .await
        .unwrap()
        .checked()
        .ok()?;
    let burnt = outcome
        .receipts_outcome
        .first()
        .expect("the function call's receipt")
        .outcome
        .gas_burnt;
    assert!(burnt <= ceiling, "w_execute_signed burnt {burnt}");
    Some(burnt)
}

fn transfer(to: &AccountId, near: u128) -> NearPromise {
    NearPromise::new(to.as_str().parse::<defuse_wallet::AccountId>().unwrap())
        .transfer(defuse_wallet::NearToken::from_near(near))
}

async fn balance(root: &SigningNear, account_id: &AccountId) -> NearToken {
    root.near().balance(account_id.clone()).await.unwrap().total
}

#[tokio::test]
async fn installed_on_a_named_account_it_reports_the_pair_and_no_extension() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "reports").await;
    let near = root.near();

    assert_eq!(
        near.view::<String>(wallet.id().clone(), "w_public_key")
            .await
            .unwrap(),
        wallet.public_key().to_string()
    );
    assert!(
        near.view::<Vec<String>>(wallet.id().clone(), "w_extensions")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        near.view::<bool>(wallet.id().clone(), "w_is_signature_allowed")
            .await
            .unwrap()
    );
    assert_eq!(
        near.view::<u32>(wallet.id().clone(), "w_timeout_secs")
            .await
            .unwrap(),
        3600
    );
}

#[tokio::test]
async fn init_is_refused_twice_from_another_account_and_for_a_bad_pair() {
    let root = root().await;

    // a second init, with a pair of the caller's choosing
    let wallet = Wallet::installed(&root, "twice").await;
    let other = Wallet::create(&root, "other").await;
    let [_, init] = Wallet::install(&other.public_key().to_string());
    assert!(
        wallet
            .account
            .transaction(wallet.id())
            .add_action(init.clone())
            .await
            .unwrap()
            .checked()
            .is_err(),
        "a second init must fail"
    );
    assert_eq!(
        root.near()
            .view::<String>(wallet.id().clone(), "w_public_key")
            .await
            .unwrap(),
        wallet.public_key().to_string()
    );

    // an init sent by another account
    let fresh = Wallet::create(&root, "foreign").await;
    let pair = fresh.public_key().to_string();
    let [deploy, init] = Wallet::install(&pair);
    fresh
        .account
        .transaction(fresh.id())
        .add_action(deploy)
        .await
        .unwrap()
        .checked()
        .unwrap();
    assert!(
        root.transaction(fresh.id())
            .add_action(init)
            .await
            .unwrap()
            .checked()
            .is_err(),
        "only the account itself may init"
    );

    // equal hashes; uppercase; a full key in place of a hash; no deposit
    let agent = &pair[..64];
    let no_deposit = FunctionCall::new("w_init")
        .args(json!({ "public_key": pair }))
        .gas(Gas::from_tgas(10));
    for (name, action) in [
        ("equal hashes", {
            let [_, init] = Wallet::install(&format!("{agent}{agent}"));
            init
        }),
        ("uppercase", {
            let [_, init] = Wallet::install(&pair.to_uppercase());
            init
        }),
        ("one hash", {
            let [_, init] = Wallet::install(agent);
            init
        }),
        ("no deposit", no_deposit.try_into().unwrap()),
    ] {
        assert!(
            fresh
                .account
                .transaction(fresh.id())
                .add_action(action)
                .await
                .unwrap()
                .checked()
                .is_err(),
            "{name}"
        );
    }

    // the same account, the pair as it should be
    let [_, init] = Wallet::install(&pair);
    fresh
        .account
        .transaction(fresh.id())
        .add_action(init)
        .await
        .unwrap()
        .checked()
        .expect("a valid init");
}

#[tokio::test]
async fn a_transfer_needs_both_signatures() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "both").await;
    let receiver = Wallet::create(&root, "receiver").await;
    let before = balance(&root, receiver.id()).await;

    let msg = wallet.msg(transfer(receiver.id(), 1));
    let hash = msg.hash();
    let (agent, tee) = (wallet.agent_half(hash).await, wallet.tee_half(hash).await);
    let stranger = key();

    for (name, proof) in [
        (
            "the agent's half only",
            json!({ "agent": agent }).to_string(),
        ),
        ("the TEE's half only", json!({ "tee": tee }).to_string()),
        (
            "the agent's half twice",
            proof(agent.clone(), agent.clone()),
        ),
        ("the TEE's half twice", proof(tee.clone(), tee.clone())),
        ("the other order", proof(tee.clone(), agent.clone())),
        (
            "the agent signs for the TEE",
            proof(agent.clone(), half(&wallet.agent, TEE_PREFIX, hash).await),
        ),
        (
            "the TEE signs for the agent",
            proof(half(&wallet.tee, AGENT_PREFIX, hash).await, tee.clone()),
        ),
        (
            "a stranger's valid half for the agent",
            proof(half(&stranger, AGENT_PREFIX, hash).await, tee.clone()),
        ),
        (
            "a stranger's valid half for the TEE",
            proof(agent.clone(), half(&stranger, TEE_PREFIX, hash).await),
        ),
        (
            "a half over the bare hash",
            proof(half(&wallet.agent, b"", hash).await, tee.clone()),
        ),
    ] {
        assert!(
            relay(&root, &wallet, &msg, &proof).await.is_none(),
            "{name}"
        );
    }
    assert_eq!(balance(&root, receiver.id()).await, before);

    let proof = proof(agent, tee);
    let gas = relay(&root, &wallet, &msg, &proof)
        .await
        .expect("both halves");
    println!("gas of a transfer: {gas}");
    assert_eq!(
        balance(&root, receiver.id()).await,
        before.saturating_add(NearToken::from_near(1))
    );

    assert!(
        relay(&root, &wallet, &msg, &proof).await.is_none(),
        "the same request twice"
    );
    assert_eq!(
        balance(&root, receiver.id()).await,
        before.saturating_add(NearToken::from_near(1))
    );
}

#[tokio::test]
async fn a_proof_in_another_form_is_refused() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "forms").await;

    let msg = wallet.msg(Request::new());
    let hash = msg.hash();
    let (agent, tee) = (wallet.agent_half(hash).await, wallet.tee_half(hash).await);
    let valid = proof(agent.clone(), tee.clone());
    let value: serde_json::Value = serde_json::from_str(&valid).unwrap();

    let with = |role: &str, field: &str, f: &dyn Fn(&str) -> String| {
        let mut value = value.clone();
        let s = value[role][field].as_str().unwrap().to_owned();
        value[role][field] = f(&s).into();
        value.to_string()
    };
    // drop or add one byte: four base64 characters hold three bytes
    let shorter = |s: &str| s[..s.len() - 4].to_owned();
    let longer = |s: &str| format!("{s}AAAA");

    for (name, proof) in [
        ("empty", String::new()),
        ("not JSON", "proof".to_owned()),
        ("the old form", "00".repeat(128)),
        ("an unknown field", {
            let mut value = value.clone();
            value["extension"] = "x".into();
            value.to_string()
        }),
        ("trailing data", format!("{valid}{{}}")),
        ("whitespace", valid.replace(':', ": ")),
        (
            "the TEE's half first",
            format!(r#"{{"tee":{},"agent":{}}}"#, value["tee"], value["agent"]),
        ),
        ("the halves as arrays, padded to the length", {
            let half = |role: &str| {
                format!(
                    "[{},{}]",
                    value[role]["public_key"], value[role]["signature"]
                )
            };
            let s = format!("[{},{}]", half("agent"), half("tee"));
            format!("{s}{}", " ".repeat(valid.len() - s.len()))
        }),
        (
            "base64 with no padding",
            with("agent", "public_key", &|s| {
                s.trim_end_matches('=').to_owned()
            }),
        ),
        (
            "the agent's key a byte short",
            with("agent", "public_key", &shorter),
        ),
        (
            "the agent's key a byte long",
            with("agent", "public_key", &longer),
        ),
        (
            "the TEE's signature a byte short",
            with("tee", "signature", &shorter),
        ),
        (
            "the TEE's signature a byte long",
            with("tee", "signature", &longer),
        ),
        (
            "the url-safe alphabet",
            with("agent", "signature", &|s| {
                s.replace('+', "-").replace('/', "_")
            }),
        ),
        (
            "a signature of zeros",
            with("agent", "signature", &|s| "A".repeat(s.len())),
        ),
        (
            "a changed signature",
            with("tee", "signature", &|s| {
                let c = if s.starts_with('A') { "B" } else { "A" };
                format!("{c}{}", &s[1..])
            }),
        ),
        (
            "a changed key",
            with("tee", "public_key", &|s| {
                let c = if s.starts_with('A') { "B" } else { "A" };
                format!("{c}{}", &s[1..])
            }),
        ),
        (
            "an oversize proof",
            format!("{}{valid}", " ".repeat(1 << 20)),
        ),
    ] {
        assert!(
            relay(&root, &wallet, &msg, &proof).await.is_none(),
            "{name}"
        );
    }

    let gas = relay(&root, &wallet, &msg, &valid).await.expect("valid");
    println!("gas of an empty request: {gas}");
}

#[tokio::test]
async fn a_request_signed_for_another_wallet_is_refused() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "mine").await;
    let another = Wallet::installed(&root, "another").await;

    // another wallet's keys over this wallet's request
    let msg = wallet.msg(transfer(another.id(), 1));
    assert!(
        relay(&root, &wallet, &msg, &another.proof(msg.hash()).await)
            .await
            .is_none()
    );

    // this wallet's keys over a request that names another wallet
    let msg = another.msg(transfer(wallet.id(), 1));
    assert!(
        relay(&root, &wallet, &msg, &wallet.proof(msg.hash()).await)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn it_works_with_the_keys_of_the_account_removed() {
    let root = root().await;
    let wallet = Wallet::create(&root, "keyless").await;
    let receiver = Wallet::create(&root, "paid").await;

    let [deploy, init] = Wallet::install(&wallet.public_key().to_string());
    wallet
        .account
        .transaction(wallet.id())
        .add_action(deploy)
        .add_action(init)
        .add_action(Action::delete_key(wallet.account_key.public_key()))
        .await
        .unwrap()
        .checked()
        .unwrap();

    assert!(
        wallet
            .account
            .transaction(receiver.id())
            .add_action(Action::transfer(NearToken::from_near(1)))
            .await
            .is_err(),
        "the removed key no longer signs for the account"
    );

    let before = balance(&root, receiver.id()).await;
    let msg = wallet.msg(transfer(receiver.id(), 2));
    assert!(
        relay(&root, &wallet, &msg, &wallet.proof(msg.hash()).await)
            .await
            .is_some()
    );
    assert_eq!(
        balance(&root, receiver.id()).await,
        before.saturating_add(NearToken::from_near(2))
    );
}

#[tokio::test]
async fn an_extension_is_added_only_under_both_signatures() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "extends").await;
    let op = || {
        Request::new().internal([WalletOp::AddExtension {
            account_id: "extension.near".parse().unwrap(),
        }])
    };

    let msg = wallet.msg(op());
    let tee = wallet.tee_half(msg.hash()).await;
    assert!(
        relay(&root, &wallet, &msg, &proof(tee.clone(), tee))
            .await
            .is_none()
    );

    let msg = wallet.msg(op());
    assert!(
        relay(&root, &wallet, &msg, &wallet.proof(msg.hash()).await)
            .await
            .is_some()
    );
    assert_eq!(
        root.near()
            .view::<Vec<String>>(wallet.id().clone(), "w_extensions")
            .await
            .unwrap(),
        ["extension.near"]
    );
}

#[tokio::test]
async fn the_largest_call_fits_the_gas_of_a_transaction() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "calls").await;
    let callee = Wallet::installed(&root, "callee").await;

    // 250 Tgas for the call and 48 KiB of arguments: the most an operation
    // of ours asks for
    let msg = wallet.msg(
        NearPromise::new(
            callee
                .id()
                .as_str()
                .parse::<defuse_wallet::AccountId>()
                .unwrap(),
        )
        .function_call(
            WalletFunctionCall::name("w_public_key")
                .args(vec![b' '; 48 << 10])
                .gas(defuse_wallet::Gas::from_tgas(250)),
        ),
    );
    let gas = relay_within(
        &root,
        &wallet,
        &msg,
        &wallet.proof(msg.hash()).await,
        CEILING_OF_A_CALL,
    )
    .await
    .expect("the largest call");
    println!("gas of the largest call: {gas}");
}

#[tokio::test]
async fn an_offchain_authorization_resolves_under_both_signatures_only() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "resolves").await;

    let msg = OffchainMessage {
        chain_id: root.near().chain_id().to_string(),
        signer_id: wallet.id().as_str().parse().unwrap(),
        path: Vec::new(),
        timestamp: Timestamp::now() - LAG,
        payload: "payload".to_string(),
    };
    let hash = msg.hash();
    let args = |proof: String| {
        let authorization: String = WalletAuthorization::Signature {
            msg: msg.clone(),
            proof,
        }
        .into();
        json!({ "path": [], "authorization": authorization })
    };
    let resolve = |proof: String| {
        root.near()
            .view::<serde_json::Value>(wallet.id().clone(), "w_resolve_auth")
            .args(args(proof))
    };
    let (agent, tee) = (wallet.agent_half(hash).await, wallet.tee_half(hash).await);

    assert_eq!(
        resolve(proof(agent.clone(), tee.clone())).await.unwrap()["payload"],
        "payload"
    );

    for proof in [
        json!({ "agent": agent }).to_string(),
        json!({ "tee": tee }).to_string(),
        proof(tee.clone(), agent.clone()),
        proof(agent.clone(), agent.clone()),
    ] {
        assert!(resolve(proof).await.is_err());
    }

    // a proof of a request is not a proof of an off-chain message
    let request = wallet.msg(Request::new());
    assert!(resolve(wallet.proof(request.hash()).await).await.is_err());

    // the gas of resolving, measured by calling the view in a transaction
    let burnt = root
        .transaction(wallet.id())
        .add_action(
            FunctionCall::new("w_resolve_auth")
                .args(args(proof(agent, tee)))
                .gas(Gas::from_tgas(300)),
        )
        .await
        .unwrap()
        .checked()
        .unwrap()
        .receipts_outcome
        .first()
        .unwrap()
        .outcome
        .gas_burnt;
    println!("gas of w_resolve_auth: {burnt}");
    assert!(burnt <= CEILING, "w_resolve_auth burnt {burnt}");
}
