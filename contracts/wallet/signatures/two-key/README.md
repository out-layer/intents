# Two-key wallet contract

A variant of the [wallet contract](../../README.md) whose signature schema
holds two Ed25519 public keys, an agent's and a TEE's, and requires a
signature of each. Neither key authorizes anything alone.

| | |
|---|---|
| Public key (`w_public_key()`, `w_init(public_key)`) | `agent ‖ tee`, 128 characters of lowercase hex |
| Proof (`w_execute_signed(msg, proof)`, `w_resolve_auth`) | `sig_agent ‖ sig_tee`, 256 characters of lowercase hex |
| `sig_agent` | the agent key's signature over `"NEAR_WALLET_TWO_KEY/V1/AGENT" ‖ hash` |
| `sig_tee` | the TEE key's signature over `"NEAR_WALLET_TWO_KEY/V1/TEE" ‖ hash` |
| `hash` | the canonical hash of the request message, or of the NEP-641 off-chain message |

Any other form of the public key or of the proof is refused: another length,
an uppercase character, a separator. A pair of equal keys and a key of low
order are refused, at initialization and at verification.

The contract is installed on an existing account: `UseGlobalContract` by the
code hash, then `w_init(public_key)` in the same transaction, called by the
account itself with 1 yoctoNEAR attached. The state it writes has no
extensions, signatures enabled, sub-wallet 0 and the default timeout.

`vectors/halves.json` holds the test vectors of the proof; an implementation
that signs for this contract checks itself against that file.
