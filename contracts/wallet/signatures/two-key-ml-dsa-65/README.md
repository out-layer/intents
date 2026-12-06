# Two-key ML-DSA-65 wallet contract

A post-quantum variant of the [wallet contract](../../README.md) whose
signature schema holds the hashes of two ML-DSA-65 public keys, an agent's and
a TEE's, and requires a signature of each. Neither key authorizes anything
alone.

| | |
|---|---|
| Public key (`w_public_key()`, `w_init(public_key)`) | `hash(agent) ‖ hash(tee)`, 128 characters of lowercase hex |
| `hash(key)` | `SHA3-256("near:ml-dsa-65-pubkey-hash:v1" ‖ key)`, the handle NEAR stores for an ML-DSA-65 access key |
| Proof (`w_execute_signed(msg, proof)`, `w_resolve_auth`) | JSON `{"agent": half, "tee": half}`, where a half is `{"public_key", "signature"}` in base64 |
| `agent.signature` | the agent key's signature over `"NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/AGENT" ‖ hash` |
| `tee.signature` | the TEE key's signature over `"NEAR_WALLET_TWO_KEY_ML_DSA_65/V1/TEE" ‖ hash` |
| `hash` | the canonical hash of the request message, or of the NEP-641 off-chain message |

A proof has one text: compact JSON, `agent` then `tee`, `public_key` then
`signature`, standard base64 with padding, 14113 characters. Any other text is
refused: whitespace, another order of fields, another field, base64 without
padding. A half is refused when its public key is not the one whose hash the
state holds. A pair of equal hashes is refused, at initialization and at
verification.

The state holds hashes, so the contract cannot tell the hash of a key from any
other 32 bytes: a pair computed wrongly installs and then accepts nothing.
Execute a request before the account's own keys are removed or it is funded.

The contract is installed on an existing account: `UseGlobalContract` by the
code hash, then `w_init(public_key)` in the same transaction, called by the
account itself with 1 yoctoNEAR attached. The state it writes has no
extensions, signatures enabled, sub-wallet 0 and the default timeout.

`vectors/proofs.json` holds the test vectors: the seeds of three keys, proofs
to build from them with the digest of each proof's text, and proofs given as
text. Its signatures are deterministic (FIPS 204 with `rnd` of 32 zero bytes);
a hedged signature verifies as well and gives other digests. An implementation
that signs for this contract carries a byte-identical copy of the file and
checks itself against it.
