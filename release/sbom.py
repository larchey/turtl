#!/usr/bin/env python3
"""CycloneDX 1.6 SBOM for a turtl release, from Cargo's own records, offline.

    python3 release/sbom.py CRATE_FILE COMMIT_TIME > turtl-VERSION.cdx.json

Run in the source tree the crate was packaged from. It lists every crate that
can be compiled into turtl (normal dependencies, all features, every target),
each with the SHA-256 Cargo.lock records for it, and the dependency graph. The
released crate itself is the top component, with the SHA-256 of the .crate
file. The same commit and crate give the same bytes.
"""
import hashlib
import json
import subprocess
import sys
import tomllib
import uuid


def main():
    crate_file, commit_time = sys.argv[1], sys.argv[2]
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
        check=True, capture_output=True).stdout)
    with open("Cargo.lock", "rb") as f:
        lock = tomllib.load(f)
    checksums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}

    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]

    def normal(node):
        return sorted({d["pkg"] for d in node["deps"]
                       if any(k["kind"] is None for k in d["dep_kinds"])})

    reachable, todo = set(), [root]
    while todo:
        pid = todo.pop()
        if pid not in reachable:
            reachable.add(pid)
            todo.extend(normal(nodes[pid]))

    def purl(p):
        return f"pkg:cargo/{p['name']}@{p['version']}"

    def component(p, sha256):
        c = {"type": "library", "bom-ref": purl(p), "name": p["name"], "version": p["version"],
             "purl": purl(p)}
        if sha256:
            c["hashes"] = [{"alg": "SHA-256", "content": sha256}]
        if p.get("license"):
            c["licenses"] = [{"expression": p["license"]}]
        return c

    top = packages[root]
    with open(crate_file, "rb") as f:
        crate_sha = hashlib.sha256(f.read()).hexdigest()
    main_component = component(top, crate_sha)
    main_component["externalReferences"] = [{"type": "vcs", "url": top["repository"]}]

    deps = sorted((packages[i] for i in reachable if i != root), key=lambda p: (p["name"], p["version"]))
    missing = [purl(p) for p in deps if not checksums.get((p["name"], p["version"]))]
    if missing:
        sys.exit(f"no Cargo.lock checksum for {missing}")
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, purl(top) + "#" + crate_sha)),
        "version": 1,
        "metadata": {
            "timestamp": commit_time,
            "tools": {"components": [{"type": "application", "name": "turtl release/sbom.py"}]},
            "component": main_component,
        },
        "components": [component(p, checksums[(p["name"], p["version"])]) for p in deps],
        "dependencies": [{"ref": purl(packages[i]), "dependsOn": [purl(packages[d]) for d in normal(nodes[i])]}
                         for i in sorted(reachable, key=lambda i: purl(packages[i]))],
    }
    json.dump(bom, sys.stdout, indent=2, sort_keys=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
