#!/usr/bin/env python3
"""Write vectors/bip-anti-exfil-ecdsa-rfc6979.json: the ECDSA protocol under the
alternative RFC 6979 derivation, for the ten valid ECDSA cases of
vectors/bip-anti-exfil.json (same sk, m and rho).

The values come from reference/anti_exfil.py. They were also compared byte for
byte with unmodified secp256k1-zkp, whose ecdsa_s2c module defines the
derivation; scripts/check_bip_vectors.py recomputes them with its own code.

Usage: gen_rfc6979_vectors.py [--check]
"""
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "vectors/bip-anti-exfil.json"
OUT = ROOT / "vectors/bip-anti-exfil-ecdsa-rfc6979.json"


def load_ref():
    for rel in ("reference/anti_exfil.py", "reference/anti_exfil.py"):  # private tree, public tree
        path = ROOT / rel
        if path.exists():
            spec = importlib.util.spec_from_file_location("ref_for_rfc6979_vectors", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    sys.exit("reference/anti_exfil.py not found")


def build():
    ref = load_ref()
    src = json.loads(SOURCE.read_text())
    cases = []
    for c in src["ecdsa"]["valid"]:
        sk, m, rho = (bytes.fromhex(c[k]) for k in ("sk", "m", "rho"))
        pk = ref.ecdsa_public_key(sk)
        hc = ref.ecdsa_host_commit(rho)
        r0 = ref.ecdsa_device_commit_rfc6979(sk, m, hc)
        sig = ref.ecdsa_device_sign_rfc6979(sk, m, rho)
        assert pk.hex() == c["pk"] and hc.hex() == c["hc"], c["id"]
        assert r0.hex() != c["R0_bytes"], c["id"] + ": same opening as the default derivation"
        assert ref.ecdsa_host_verify(pk, m, rho, r0, sig), c["id"] + ": host check refuses"
        cases.append({"id": c["id"], "sk": c["sk"], "m": c["m"], "rho": c["rho"], "pk": pk.hex(),
                      "hc": hc.hex(), "R0_bytes": r0.hex(), "sig": sig.hex()})
    return {
        "title": "Anti-exfil ECDSA protocol under the alternative RFC 6979 derivation",
        "specification_revision": "0.19",
        "license": "MIT",
        "keys_are_artificial": True,
        "encoding": src["encoding"],
        "source": "sk, m and rho are those of the ten valid ECDSA cases in vectors/bip-anti-exfil.json, with the same ids.",
        "derivation": "keydata = bytes32(d) || bytes32(int(m) mod n) || hc; k0 is the first RFC 6979 HMAC-SHA256 output in [1, n-1], "
                      "as secp256k1-zkp's ecdsa_s2c module computes it. Steps 1, 3, 4 and 5 are those of the ECDSA protocol.",
        "expected": "A device using the alternative derivation produces R0_bytes in step 2 and sig in step 4. "
                    "A host accepts each tuple (pk, m, rho, R0_bytes, sig). R0_bytes differs from the default derivation's in every case.",
        "valid": cases,
    }


def main():
    text = json.dumps(build(), indent=2) + "\n"
    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        if not OUT.exists() or OUT.read_text() != text:
            print("FAIL: %s is not what this script writes" % OUT.relative_to(ROOT))
            return 1
        print("matches files on disk")
        return 0
    OUT.write_text(text)
    print("wrote %s (%d cases)" % (OUT.relative_to(ROOT), len(json.loads(text)["valid"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
