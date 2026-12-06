use defuse_wallet::{State, contract::Error, wallet};
use near_sdk::{FunctionError, env, near};

use crate::{TwoKeyPublicKey, WalletTwoKeyMlDsa65};

wallet! {
    #[wallet(
        schema = WalletTwoKeyMlDsa65,
        metadata(
            standard(standard = "wallet-two-key-ml-dsa-65", version = "1.0.0")
        )
    )]
    struct Contract(_);
}

#[near]
impl Contract {
    /// Initialize a wallet contract on the existing account with the given
    /// pair of public key hashes (see [`TwoKeyPublicKey`] for the text
    /// form), no extensions and the default timeout.
    ///
    /// This method is allowed to be called only by the current
    /// account itself. It's recommended to call this method
    /// in the same receipt right after `UseGlobalContract` action.
    ///
    /// MUST attach at least 1yN for security reasons.
    #[cfg_attr(not(near), allow(dead_code))]
    #[allow(clippy::use_self, clippy::needless_pass_by_value)]
    #[private]
    #[payable]
    #[init]
    pub fn w_init(public_key: String) -> Self {
        if env::attached_deposit().is_zero() {
            // reject FunctionCall access keys
            Error::InsufficientDeposit.panic();
        }

        let public_key = public_key
            .parse::<TwoKeyPublicKey>()
            .unwrap_or_else(|err| env::panic_str(&err.to_string()));

        Self(State::new(public_key).into())
    }
}
