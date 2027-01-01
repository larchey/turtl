"""Extract the AES-256 cases with a 96-bit IV and a 128-bit tag from NIST's
CAVP GCM test vectors (gcmtestvectors.zip, CAVS 14.0) as JSON.

    python3 extract.py gcmEncryptExtIV256.rsp gcmDecrypt256.rsp cavp.json

turtl's Aes256Gcm takes only 12-byte nonces and full 16-byte tags, so the other
IV and tag lengths are left out. Decrypt cases marked FAIL have no PT.
"""
import json, sys

def cases(path):
    out, params, cur = [], {}, None
    for line in open(path):
        line = line.strip()
        if line.startswith("["):
            k, v = line[1:-1].split(" = ")
            params[k] = int(v)
        elif line.startswith("Count = "):
            cur = dict(params)
            out.append(cur)
        elif line == "FAIL":
            cur["fail"] = True
        elif " = " in line and cur is not None:
            k, v = line.split(" = ")
            cur[k] = v.strip()
        elif line.endswith(" =") and cur is not None:
            cur[line[:-2]] = ""
    return out

def keep(c):
    return c["Keylen"] == 256 and c["IVlen"] == 96 and c["Taglen"] == 128

def vector(c):
    v = {k.lower(): c.get(k, "") for k in ("Key", "IV", "AAD", "CT", "Tag")}
    if c.get("fail"):
        v["result"] = "invalid"
    else:
        v["pt"] = c["PT"]
        v["result"] = "valid"
    return v

enc, dec, dst = sys.argv[1:]
encrypt = [vector(c) for c in cases(enc) if keep(c)]
decrypt = [vector(c) for c in cases(dec) if keep(c)]
assert all(v["result"] == "valid" for v in encrypt)
json.dump({"source": "NIST CAVP gcmtestvectors.zip (CAVS 14.0), AES-256, 96-bit IV, 128-bit tag",
           "encrypt": encrypt, "decrypt": decrypt}, open(dst, "w"), indent=0)
print(len(encrypt), "encrypt,", len(decrypt), "decrypt,",
      sum(v["result"] == "invalid" for v in decrypt), "of them invalid")
