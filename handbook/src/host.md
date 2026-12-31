# Host rules

The host does most of the work. A device can be dishonest, so every rule that matters for the protection is enforced by the host. These are the main ones. The full rules are in the protocol BIP, under Host randomness, Attempts and failures, and step 5.

The host can be more than one program, such as a wallet and a driver like HWI that talks to the device. All of them together are the host and follow these rules. The wallet draws `rho` and counts failures. A driver passes on only the commitment or signature for each requested pair, never logs `rho` or `R0_bytes`, never retries on its own, and never takes `rho` as a command-line argument. A driver that runs both passes in one call runs step 5 itself and says so in its result; the wallet still records the attempt first and counts any failure of the call.

## `rho`

- Draw a new `rho` for every attempt, and for every message and key within it, from a secure random source. Never derive it from something else. You may hash the fresh random bytes together with a long-term secret of your own and a counter, so a weak random source alone doesn't expose `rho`.
- Never log it, publish it, share it or write it to durable storage, during or after signing. Swap, hibernation images and crash dumps count as durable storage, so keep it in memory the system won't swap or dump. Erase it when the attempt ends.
- Keep `R0_bytes` in memory with `rho`. A restart ends the attempt.
- Use a link that keeps `rho` from third parties. Anyone who learns `rho` can recover the key from a backdoored device's signature. QR codes and files don't meet this on their own, and the drafts don't define a transport that does.

## The checks

Before sending `rho`, check that `R0_bytes` is a valid point and store it. After step 4, check, using only your own values and the stored `R0_bytes`:

1. `R0_bytes` parses as a point.
2. `t = hash(R0_bytes, rho)` is below `n`.
3. `W = R0 + t * G` is not the point at infinity.
4. The signature's `r` matches `W`.
5. The signature verifies for your own `pk` and `m`.

For ECDSA, also require low `s`, and check that the verification point equals `W` or `-W`. Use nothing the device sent other than the signature. Don't forward `R0_bytes`.

Compute `t * G` with a constant-time fixed-base multiplication, such as libsecp256k1's `secp256k1_ec_pubkey_create`, then add `R0`. That function refuses `t = 0`, which the protocol allows with probability about `2^-256`. Take `W = R0` in that case. The library's public-key tweak runs in variable time and can leak bits of `t`, which a backdoored device's maker could turn into bits of the nonce. Our C module does this. secp256k1-zkp and pull request 1140 use the variable-time tweak today.

## Attempts

An **attempt** is one run of the protocol with one set of `rho` values. Before sending `hc`, record durably that an attempt is open for that device. That way a crash can't hide a failure.

An attempt ends as completed, abandoned or failed. It is abandoned only if the user stops or changes the request before `rho` is sent, or if they turn down the signature on the device for a reason that has nothing to do with what it showed (see below). Anything else that ends it unsuccessfully is a failure.

## Counting failures

Timeouts, errors, refusals, malformed responses, a changed `R0_bytes`, failed checks and host restarts all count as failure events. Don't try to tell a transport fault from a refusal, because a device can make one look like the other.

- Keep a durable failure count per device. Identify the device by the keys in your own wallet data, never by an identifier the device reports.
- Add one at the first failure event in an attempt, and at most once per attempt, in the same atomic write as the attempt's state. A later success doesn't undo it.
- An attempt still open at startup counts as failed.
- You can ask the user about a refusal at step 4 before you count it. If they say they declined on the device, for a reason unrelated to what it showed, don't count it, and end the attempt. If the attempt already had a failure, it still ends as failed. Keep the attempt recorded as open while you ask.
- Stop at a limit. Once the count reaches it, refuse further attempts with that device until the user resets the count. The limit should be no more than 16.
- If you know several wallets use one device, such as passphrase wallets on one seed, keep one count for them.
- Reset the count only when the user asks, with a clear statement of what is being cleared. Say that a reset restarts your limit but doesn't undo what may already have leaked.

## Retries

Within an attempt you can retry a few times. Three retries each for steps 2 and 4 is the suggested default.

- You can repeat step 2 with the same `hc`. If `R0_bytes` comes back different, the attempt fails, because a second value is a second choice of nonce.
- If step 4 gives you no valid signature, repeat steps 3 and 4 with the same `rho`, rather than starting a new attempt. A new attempt gives the device a fresh choice. Don't retry after a changed `R0_bytes`, a cancellation on the host, a restart or a decline you didn't count.

## Warnings

If the count has gone up since the user last acknowledged a warning, warn the user before starting another attempt with that device. Say that a failure was recorded and that repeated failures can mean a malicious device. Changing the message, reconnecting or restarting doesn't clear this.

Don't start a new attempt silently after a failure, and don't change the fee or coins by yourself because of one, because an observer can see a changed transaction. If a device can't do anti-exfil signing, don't fall back to ordinary signing unless the user decides to, knowing they lose the protection. The loss covers every key on the device, not just this signature, because a malicious device can leak its seed through one ordinary signature.

Remember which devices have completed an attempt. If one of them later says it doesn't support anti-exfil, count a failure and warn the user that a device which used the protocol before now refuses it, before any ordinary signing.
