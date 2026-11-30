# Anti-exfil ECDSA vectors, alternative derivation

`bip-anti-exfil-ecdsa-rfc6979.json` gives the ECDSA protocol under the alternative derivation of `spec/bip-anti-exfil.md`: secp256k1-zkp's RFC 6979 nonce, keyed with the secret key, the reduced message and `hc`.

The top level has `title`, `specification_revision`, `license`, `keys_are_artificial`, `encoding`, `source`, `derivation`, `expected` and `valid`. Each entry of `valid` has `id`, `sk`, `m`, `rho`, `pk`, `hc`, `R0_bytes` and `sig`, as lowercase hex. `sig` is `r || s`, 64 bytes, with low `s`.

The ten cases use the `sk`, `m` and `rho` of the valid ECDSA cases in `bip-anti-exfil.json`, with the same ids, so `pk` and `hc` are the same there. `R0_bytes` and `sig` differ in every case.

A device that uses the alternative derivation, given `sk`, `m` and `rho`, must produce `R0_bytes` in step 2 and `sig` in step 4. A host must accept every `(pk, m, rho, R0_bytes, sig)`.

`scripts/gen_rfc6979_vectors.py` writes the file from the reference, and `scripts/check_bip_vectors.py` recomputes it with its own code. The values were also compared with unmodified secp256k1-zkp at commits 45f6f0f1 (Jade's pin) and b117030: equal byte for byte. Every key here is artificial and must never hold funds.

Available under CC0-1.0 or MIT, at your option.
