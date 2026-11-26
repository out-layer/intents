//! The two-key wallet contract on a sandbox: installed on a named account by
//! the account itself, and driven by `w_execute_signed` from a relayer.

use std::{
    env, fs,
    path::Path,
    sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use defuse_wallet::{
    NearPromise, Request, RequestMessage, Timestamp, WalletAuthorization, WalletOp,
    offchain::OffchainMessage,
};
use defuse_wallet_two_key::{
    AGENT_PREFIX, TEE_PREFIX, TwoKeyPublicKey,
    crypto::ed25519::ed25519_dalek::{Signer, SigningKey},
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

static WASM: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../")
        // if out dir path is absolute - base is ignored during join
        .join(env::var("DEFUSE_USE_OUT_DIR").as_deref().unwrap_or("./res"))
        .join("defuse-wallet-two-key.wasm");
    fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
});
static CODE_HASH: LazyLock<[u8; 32]> = LazyLock::new(|| Sha256::digest(&*WASM).into());

/// Clocks of the sandbox and of the test differ by less than this.
const LAG: Duration = Duration::from_mins(1);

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

/// A wallet: a named account, the secret key that created it, and the two
/// keys of its pair.
struct Wallet {
    account: SigningNear,
    account_key: SecretKey,
    agent: SigningKey,
    tee: SigningKey,
    nonce: AtomicU32,
}

impl Wallet {
    /// Create and fund a sub-account of the root with a full-access key.
    async fn create(root: &SigningNear, name: &str) -> Self {
        static SEED: AtomicU32 = AtomicU32::new(1);
        let seed = || {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&SEED.fetch_add(1, Ordering::Relaxed).to_le_bytes());
            bytes
        };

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
            agent: SigningKey::from_bytes(&seed()),
            tee: SigningKey::from_bytes(&seed()),
            nonce: AtomicU32::new(0),
        }
    }

    fn id(&self) -> &AccountId {
        self.account.account_id()
    }

    fn public_key(&self) -> String {
        TwoKeyPublicKey {
            agent: self.agent.verifying_key().into(),
            tee: self.tee.verifying_key().into(),
        }
        .to_string()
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
        let [deploy, init] = Self::install(&wallet.public_key());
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

    fn agent_half(&self, hash: [u8; 32]) -> [u8; 64] {
        self.agent.sign(&[AGENT_PREFIX, &hash].concat()).to_bytes()
    }

    fn tee_half(&self, hash: [u8; 32]) -> [u8; 64] {
        self.tee.sign(&[TEE_PREFIX, &hash].concat()).to_bytes()
    }

    fn proof(&self, hash: [u8; 32]) -> String {
        hex::encode([self.agent_half(hash), self.tee_half(hash)].concat())
    }
}

/// Relay `w_execute_signed` from the root account; whether it succeeded.
async fn relay(root: &SigningNear, wallet: &Wallet, msg: &RequestMessage, proof: &str) -> bool {
    root.transaction(wallet.id())
        .add_action(
            FunctionCall::new("w_execute_signed")
                .args(json!({ "msg": msg, "proof": proof }))
                .gas(Gas::from_tgas(100)),
        )
        .await
        .unwrap()
        .checked()
        .is_ok()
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
        wallet.public_key()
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
    let [_, init] = Wallet::install(&other.public_key());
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
        wallet.public_key()
    );

    // an init sent by another account
    let fresh = Wallet::create(&root, "foreign").await;
    let [deploy, init] = Wallet::install(&fresh.public_key());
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

    // equal keys; no deposit
    let agent = hex::encode(fresh.agent.verifying_key().to_bytes());
    let [_, equal] = Wallet::install(&format!("{agent}{agent}"));
    let no_deposit = FunctionCall::new("w_init")
        .args(json!({ "public_key": fresh.public_key() }))
        .gas(Gas::from_tgas(10));
    for (name, action) in [
        ("equal keys", equal),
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
}

#[tokio::test]
async fn a_transfer_needs_both_signatures() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "both").await;
    let receiver = Wallet::create(&root, "receiver").await;
    let before = balance(&root, receiver.id()).await;

    let msg = wallet.msg(transfer(receiver.id(), 1));
    let hash = msg.hash();
    let (agent, tee) = (wallet.agent_half(hash), wallet.tee_half(hash));

    for (name, proof) in [
        ("the agent's signature only", hex::encode(agent)),
        ("the TEE's signature only", hex::encode(tee)),
        (
            "the agent's signature twice",
            hex::encode([agent, agent].concat()),
        ),
        (
            "the TEE's signature twice",
            hex::encode([tee, tee].concat()),
        ),
        ("the other order", hex::encode([tee, agent].concat())),
        ("uppercase", hex::encode_upper([agent, tee].concat())),
    ] {
        assert!(!relay(&root, &wallet, &msg, &proof).await, "{name}");
    }
    assert_eq!(balance(&root, receiver.id()).await, before);

    let proof = hex::encode([agent, tee].concat());
    assert!(relay(&root, &wallet, &msg, &proof).await);
    assert_eq!(
        balance(&root, receiver.id()).await,
        before.saturating_add(NearToken::from_near(1))
    );

    assert!(
        !relay(&root, &wallet, &msg, &proof).await,
        "the same request twice"
    );
    assert_eq!(
        balance(&root, receiver.id()).await,
        before.saturating_add(NearToken::from_near(1))
    );
}

#[tokio::test]
async fn a_request_signed_for_another_wallet_is_refused() {
    let root = root().await;
    let wallet = Wallet::installed(&root, "mine").await;
    let another = Wallet::installed(&root, "another").await;

    // another wallet's keys over this wallet's request
    let msg = wallet.msg(transfer(another.id(), 1));
    assert!(!relay(&root, &wallet, &msg, &another.proof(msg.hash())).await);

    // this wallet's keys over a request that names another wallet
    let msg = another.msg(transfer(wallet.id(), 1));
    assert!(!relay(&root, &wallet, &msg, &wallet.proof(msg.hash())).await);
}

#[tokio::test]
async fn it_works_with_the_keys_of_the_account_removed() {
    let root = root().await;
    let wallet = Wallet::create(&root, "keyless").await;
    let receiver = Wallet::create(&root, "paid").await;

    let [deploy, init] = Wallet::install(&wallet.public_key());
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
    assert!(relay(&root, &wallet, &msg, &wallet.proof(msg.hash())).await);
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
    assert!(
        !relay(
            &root,
            &wallet,
            &msg,
            &hex::encode(wallet.tee_half(msg.hash()))
        )
        .await
    );

    let msg = wallet.msg(op());
    assert!(relay(&root, &wallet, &msg, &wallet.proof(msg.hash())).await);
    assert_eq!(
        root.near()
            .view::<Vec<String>>(wallet.id().clone(), "w_extensions")
            .await
            .unwrap(),
        ["extension.near"]
    );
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
    let resolve = |proof: String| {
        let authorization: String = WalletAuthorization::Signature {
            msg: msg.clone(),
            proof,
        }
        .into();
        root.near()
            .view::<serde_json::Value>(wallet.id().clone(), "w_resolve_auth")
            .args(json!({ "path": [], "authorization": authorization }))
    };

    assert_eq!(
        resolve(wallet.proof(hash)).await.unwrap()["payload"],
        "payload"
    );

    for proof in [
        hex::encode(wallet.agent_half(hash)),
        hex::encode(wallet.tee_half(hash)),
        hex::encode([wallet.tee_half(hash), wallet.agent_half(hash)].concat()),
    ] {
        assert!(resolve(proof).await.is_err());
    }

    // a proof of a request is not a proof of an off-chain message
    let request = wallet.msg(Request::new());
    assert!(resolve(wallet.proof(request.hash())).await.is_err());
}
