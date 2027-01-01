"""Extract the test vectors of RFC 4231 (HMAC-SHA-2) and RFC 5869 (HKDF) as JSON.

    python3 extract.py rfc4231.txt rfc5869.txt vectors.json

Every value is recomputed with Python's hmac and hashlib before it is written,
so a mistake in the extraction fails here rather than in turtl's tests.
"""
import hashlib, hmac, json, re, sys

def pages(path):
    return [l for l in open(path).read().split("\n")
            if not re.match(r"^(RFC \d+ |Nir|Krawczyk|Nystrom)", l) and "\f" not in l
            and not re.search(r"\[Page \d+\]$", l)]

def fields(block):
    """Name = hex, with continuation lines, into a dict of hex strings."""
    out, name = {}, None
    for l in block:
        # RFC 4231's test case 3 writes "Key" without its "=".
        m = re.match(r"^\s{3}([A-Za-z][\w-]*)\s*=?\s+(?:0x)?([0-9a-f]{2,})(?:\s|$)", l)
        if m:
            name = m.group(1)
            out[name] = m.group(2)
            continue
        m = re.match(r"^\s{10,}(?:0x)?([0-9a-f]{2,})(?:\s|$)", l)
        if m and name:
            out[name] += m.group(1)
            continue
        name = None
    return out

def rfc4231(path):
    lines = pages(path)
    starts = [i for i, l in enumerate(lines) if re.match(r"^4\.\d+\.  Test Case \d+", l)]
    end = next(i for i, l in enumerate(lines) if l.startswith("5.  Security"))
    cases = []
    for a, b in zip(starts, starts[1:] + [end]):
        f = fields(lines[a:b])
        truncated = "Test Case 5" in lines[a]
        case = {"key": f["Key"], "data": f["Data"]}
        for name, h in [("sha256", hashlib.sha256), ("sha384", hashlib.sha384), ("sha512", hashlib.sha512)]:
            tag = f["HMAC-SHA-" + name[3:]]
            full = hmac.new(bytes.fromhex(f["Key"]), bytes.fromhex(f["Data"]), h).hexdigest()
            assert full.startswith(tag) and (truncated or full == tag), (lines[a], name)
            case[name] = tag
        case["truncated"] = truncated
        cases.append(case)
    return cases

def hkdf(h, salt, ikm, info, length):
    prk = hmac.new(salt or bytes(h().digest_size), ikm, h).digest()
    okm, t = b"", b""
    for i in range((length + h().digest_size - 1) // h().digest_size):
        t = hmac.new(prk, t + info + bytes([i + 1]), h).digest()
        okm += t
    return prk, okm[:length]

def rfc5869(path):
    lines = pages(path)
    starts = [i for i, l in enumerate(lines) if re.match(r"^A\.\d+\.  Test Case \d+", l)]
    end = next(i for i, l in enumerate(lines) if l.startswith("Appendix B") or l.startswith("Authors"))
    cases = []
    for a, b in zip(starts, starts[1:] + [end]):
        text = "\n".join(lines[a:b])
        if "SHA-1" in text:
            continue  # turtl refuses SHA-1
        f = fields(lines[a:b])
        length = int(re.search(r"L\s+=\s+(\d+)", text).group(1))
        salt = f.get("salt", "")
        info = f.get("info", "")
        prk, okm = hkdf(hashlib.sha256, bytes.fromhex(salt), bytes.fromhex(f["IKM"]), bytes.fromhex(info), length)
        assert prk.hex() == f["PRK"] and okm.hex() == f["OKM"], lines[a]
        cases.append({"ikm": f["IKM"], "salt": salt, "info": info, "length": length, "prk": f["PRK"], "okm": f["OKM"]})
    return cases

if __name__ == "__main__":
    out = {"rfc4231": rfc4231(sys.argv[1]), "rfc5869": rfc5869(sys.argv[2])}
    print({k: len(v) for k, v in out.items()}, file=sys.stderr)
    with open(sys.argv[3], "w") as f:
        json.dump(out, f, indent=1)
        f.write("\n")
