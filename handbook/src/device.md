# Device rules

The rules for an honest device protect its key from a malicious host. The full rules are in the protocol BIP, under The message, steps 2 and 4, User approval and Key separation.

## The message

Compute `m` yourself from data the user approves, such as the transaction. Don't offer an entry point that signs a hash the host supplies, because the user can't read it. Refuse `SIGHASH_SINGLE` with no matching output.

## Step 2

- Derive `k0` exactly as the BIP specifies, from the key, `m` and `hc`. The derivation masks the key with a hash of `hc` and uses tags reserved for this protocol.
- Send `R0_bytes` with the real parity of `k0 * G`. Don't negate `k0` at this step.
- You don't need to keep any state, or ask for approval.
- The mask doesn't protect against power or emission measurements by the host, because the host chooses `hc`. Step 2 needs no approval, so a host with physical access can run it as often as it likes. If physical attacks concern you, limit how often step 2 runs.

## Step 4

- Get the user's approval first. Approval has to cover everything the signature commits to, including a non-default sighash type and, for a Taproot script path, the leaf. Approval given around step 2 doesn't count for step 4.
- Recompute `hc` from `rho`, and `k0` and `R0_bytes` as in step 2. Never use a stored value, and never accept any of these from the host. A host that could supply them could get two signatures on one base nonce and solve for the key.
- Sign with `k0 + t`. For ECDSA, normalize to low `s`.
- Run the host's checks on your own signature before sending it, and fail if one doesn't pass. This is required. Retries reuse the same nonce, so one faulty signature next to a correct one would give away the key.

## Key separation

Don't expose these nonce functions through an ordinary signing interface, and don't use them for any signature outside this protocol. An ordinary signing interface under the same key mustn't let a host choose inputs that make it produce `k0`.

For ECDSA, a device may instead use the alternative derivation: secp256k1-zkp's RFC 6979 nonce with `hc` as additional data, as Jade and BitBox02 already do. It must say so, and it must make sure no ordinary signing interface lets a host supply `hc` as extra nonce data under the same key, because equal inputs give an equal base nonce. The default derivation can't collide with ordinary signing at all, and it is the only one the proof covers. BIP340 has no alternative.

## Secrets

Don't log or disclose `t`, `k0`, `k'`, the masked key or intermediate hash states, and erase them after use. Process `rho` and values derived from it in constant time. A signing library can leave such values on the stack, so a device concerned about memory readout has to clear them.
