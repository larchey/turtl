"""Seed the composite fuzz target (fuzz_targets/composite.rs) with the
ML-DSA-87 / ECDSA P-384 vectors of RFC 10073, each behind the mode byte that
reads it: 0 raw public key, 2 raw private key, 3 PKCS #8, 4 signature.

    python3 fuzz/seed_composite.py tests/data/composite/rfc10073.json fuzz/corpus/composite \
        [tests/data/composite/composite-kem-24.json fuzz/corpus/composite_kem]
"""
import base64
import json
import os
import sys

vectors, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
for case in json.load(open(vectors))["tests"]:
    if case["tcId"] != "id-MLDSA87-ECDSA-P384-SHA512":
        continue
    for mode, field in [(0, "pk"), (2, "sk"), (3, "sk_pkcs8"), (4, "s")]:
        with open(os.path.join(out, f"rfc10073-{field}"), "wb") as f:
            f.write(bytes([mode]) + base64.b64decode(case[field]))

# The composite_kem target: the ML-KEM-1024 / ECDH P-384 vectors of
# draft-ietf-lamps-pq-composite-kem-24 (0 public key, 2 private key, 3 PKCS #8,
# 4 the ciphertext, for the key the target fixes), when a third and fourth
# argument name them.
if len(sys.argv) > 4:
    vectors, out = sys.argv[3], sys.argv[4]
    os.makedirs(out, exist_ok=True)
    for case in json.load(open(vectors))["tests"]:
        if case["tcId"] != "id-MLKEM1024-ECDH-P384-SHA3-256":
            continue
        for mode, field in [(0, "ek"), (2, "dk"), (3, "dk_pkcs8"), (4, "c")]:
            with open(os.path.join(out, f"composite-kem-24-{field}"), "wb") as f:
                f.write(bytes([mode]) + base64.b64decode(case[field]))
