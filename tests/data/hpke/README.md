`pq.json` is the test-vector file of draft-ietf-hpke-pq, unchanged:
https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json
(SHA-256 35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c).

`rfc9180-base.json` holds RFC 9180's base-mode vectors for the KDFs and AEADs turtl has
(HKDF-SHA256 and HKDF-SHA512; AES-256-GCM, ChaCha20-Poly1305 and export only), from
https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/b1f7cb0/test-vectors.json
(SHA-256 61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6). Their KEMs are the
classical DHKEMs, which turtl's HPKE does not offer, so only the key schedule is checked: from
`shared_secret` and `info` on. Of each vector's 257 messages, the first three and the last are
kept. The file was made with:

    python3 -c "import json; d = json.load(open('test-vectors.json')); json.dump([
      {k: v[k] for k in ('kem_id', 'kdf_id', 'aead_id', 'info', 'shared_secret', 'key',
                         'base_nonce', 'exporter_secret', 'exports')}
      | {'encryptions': [dict(seq=i, **e) for i, e in enumerate(v['encryptions'])
                         if i < 3 or i == len(v['encryptions']) - 1]}
      for v in d if v['mode'] == 0 and v['kdf_id'] in (1, 2, 3)
      and v['aead_id'] in (2, 3, 65535)], open('rfc9180-base.json', 'w'), indent=0)"
