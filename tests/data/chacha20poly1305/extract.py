"""Extract the test vectors of RFC 8439 Appendix A as JSON, checking each one.

    python3 extract.py rfc8439.txt rfc8439.json

Every vector is recomputed with the plain reference below before it is written,
so a mistake in the extraction fails here rather than in turtl's tests.
"""
import json, re, sys

lines = []

def section(start, end):
    i = next(k for k, l in enumerate(lines) if l.startswith(start))
    j = next(k for k, l in enumerate(lines) if k > i and l.startswith(end))
    return lines[i + 1 : j]

HEX_OFF = re.compile(r"^\s*\d{3}  ((?:[0-9a-fA-F]{2} )*[0-9a-fA-F]{2})(?:\s|$)")
HEX_BARE = re.compile(r"^\s*([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*)\s*$")
COUNTER = re.compile(r"^\s*(?:Initial )?Block Counter = (\d+)")

def vectors(body, single=False):
    out, cur, field = [], None, None
    if single:
        cur = {"fields": {}}
        out.append(cur)
    for l in body:
        if re.match(r"^\s*Test Vector #\d+", l):
            cur = {"fields": {}}
            out.append(cur)
            field = None
            continue
        if cur is None:
            continue
        m = COUNTER.match(l)
        if m:
            cur["fields"]["counter"] = int(m.group(1))
            field = None
            continue
        m = HEX_OFF.match(l) or HEX_BARE.match(l)
        if m and field:
            cur["fields"].setdefault(field, "")
            cur["fields"][field] += m.group(1).replace(" ", "").lower()
            continue
        s = l.strip()
        if not s or s.startswith("="):
            continue
        # A label is a short line, with or without its colon; anything else (a
        # sentence, the ChaCha state, "out bytes") ends the field.
        if len(s) < 32 and not s.endswith(".") and not re.match(r"^[0-9a-f]{8}\b", s):
            field = s.rstrip(":")
        else:
            field = None
    return out

# A plain reference, to check the extraction before the vectors are written out.
def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def block(key, counter, nonce):
    import struct
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    w = s[:]
    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = rotl(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = rotl(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = rotl(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = rotl(w[b] ^ w[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(w, s)])

def xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i : i + 64], ks))
    return bytes(out)

def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p, acc = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i : i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")

def pad16(b):
    return b + bytes(-len(b) % 16)

def aead_tag(key, nonce, aad, ct):
    otk = block(key, 0, nonce)[:32]
    mac = pad16(aad) + pad16(ct) + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little")
    return poly1305(otk, mac)

def extract(path):
    global lines
    text = open(path).read().split("\n")
    lines = [l for l in text if not re.match(r"^(Nir & Langley|RFC 8439 ).*", l) and "\f" not in l]
    get = lambda a, b, single=False: [v["fields"] for v in vectors(section(a, b), single)]
    h = bytes.fromhex
    out = {"source": "RFC 8439, Appendix A", "block": [], "encrypt": [], "poly1305": [],
           "poly1305_key": [], "aead_decrypt": []}
    for v in get("A.1.", "A.2."):
        assert block(h(v["Key"]), v["counter"], h(v["Nonce"])) == h(v["Keystream"])
        out["block"].append({"key": v["Key"], "nonce": v["Nonce"], "counter": v["counter"], "keystream": v["Keystream"]})
    for v in get("A.2.", "A.3."):
        assert xor(h(v["Key"]), v["counter"], h(v["Nonce"]), h(v["Plaintext"])) == h(v["Ciphertext"])
        out["encrypt"].append({"key": v["Key"], "nonce": v["Nonce"], "counter": v["counter"],
                               "plaintext": v["Plaintext"], "ciphertext": v["Ciphertext"]})
    for v in get("A.3.", "A.4."):
        key = v.get("One-time Poly1305 Key") or v["R"] + v["S"]
        msg, tag = v.get("Text to MAC", v.get("data")), v.get("Tag", v.get("tag"))
        assert poly1305(h(key), h(msg)) == h(tag)
        out["poly1305"].append({"key": key, "message": msg, "tag": tag})
    for v in get("A.4.", "A.5."):
        assert block(h(v["The ChaCha20 Key"]), 0, h(v["The nonce"]))[:32] == h(v["Poly1305 one-time key"])
        out["poly1305_key"].append({"key": v["The ChaCha20 Key"], "nonce": v["The nonce"], "one_time_key": v["Poly1305 one-time key"]})
    for v in get("A.5.", "Appendix B.", True):
        k, n, aad, ct, tag = (h(v[f]) for f in ("The ChaCha20 Key", "The nonce", "The AAD", "Ciphertext", "Received Tag"))
        assert aead_tag(k, n, aad, ct) == tag == h(v["Calculated Tag"])
        assert xor(k, 1, n, ct) == h(v["Plaintext"])
        out["aead_decrypt"].append({"key": v["The ChaCha20 Key"], "nonce": v["The nonce"], "aad": v["The AAD"],
                                    "ciphertext": v["Ciphertext"], "tag": v["Received Tag"], "plaintext": v["Plaintext"]})
    return out

if __name__ == "__main__":
    out = extract(sys.argv[1])
    print({k: len(v) for k, v in out.items() if isinstance(v, list)}, file=sys.stderr)
    json.dump(out, open(sys.argv[2], "w"), indent=1)
    open(sys.argv[2], "a").write("\n")
