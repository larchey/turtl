#!/bin/sh
# Test data from OpenSSL 3.5 for turtl's interop test. Test keys only.
#
# Run with OpenSSL 3.5 or later, with this folder mounted at /out, e.g.
#   docker run --rm --network none -v "$PWD":/out -v "$PWD/make.sh":/make.sh:ro \
#     IMAGE sh /make.sh
# The seed-only and priv-only keys are then stored as DER, decoded from
# OpenSSL's PEM output without re-encoding:
#   for f in *-seed-only.key *-priv-only.key; do
#     sed '1d;$d' "$f" | base64 -d > "${f%.key}.der" && rm "$f"; done
# and msg is removed (tests/openssl.rs has the same message).
set -eu
cd /out
printf 'turtl and OpenSSL' > msg
for a in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHAKE-128f SLH-DSA-SHA2-128f SLH-DSA-SHAKE-256s ML-KEM-512 ML-KEM-768 ML-KEM-1024; do
  l=$(echo $a | tr A-Z a-z)
  openssl genpkey -algorithm $a -out $l.key
  openssl pkey -in $l.key -pubout -out $l.pub
  case $a in
    ML-DSA-*)
      p=ml-dsa
      for f in seed-only priv-only; do openssl pkey -in $l.key -provparam $p.output_formats=$f -out $l-$f.key; done
      openssl pkeyutl -sign -rawin -inkey $l.key -in msg -pkeyopt deterministic:1 -out $l-det.sig
      openssl pkeyutl -sign -rawin -inkey $l.key -in msg -pkeyopt deterministic:1 -pkeyopt context-string:openssl -out $l-det-ctx.sig
      openssl pkeyutl -sign -rawin -inkey $l.key -in msg -out $l-hedged.sig ;;
    SLH-DSA-*)
      openssl pkeyutl -sign -rawin -inkey $l.key -in msg -pkeyopt deterministic:1 -out $l-det.sig
      openssl pkeyutl -sign -rawin -inkey $l.key -in msg -pkeyopt deterministic:1 -pkeyopt context-string:openssl -out $l-det-ctx.sig
      openssl pkeyutl -sign -rawin -inkey $l.key -in msg -out $l-hedged.sig ;;
    ML-KEM-*)
      for f in seed-only priv-only; do openssl pkey -in $l.key -provparam ml-kem.output_formats=$f -out $l-$f.key; done
      openssl pkeyutl -encap -pubin -inkey $l.pub -out $l.ct -secret $l.ss
      openssl pkeyutl -decap -inkey $l.key -in $l.ct -secret $l.ss2
      cmp $l.ss $l.ss2 && rm $l.ss2 ;;
  esac
done
openssl version > VERSION

# ECDSA P-384 (tests/openssl.rs, ecdsa feature). After OpenSSL's part below,
# turtl signs ecdsa-msg1..3 with ecdsa-p384.key deterministically, as DER,
# into ecdsa-p384-turtl1..3.sig; OpenSSL then verifies those (and refuses a
# tampered message) with
#   openssl dgst -sha384 -verify ecdsa-p384.pub -signature ecdsa-p384-turtlN.sig ecdsa-msgN
# The messages are removed afterwards: the test has them.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out ecdsa-p384.key
# The raw scalar and uncompressed point, as hex.
openssl pkey -in ecdsa-p384.key -text -noout | awk '/^priv:/{m="d"} /^pub:/{m="q"} /^ASN1|^NIST/{m=""} m && /^ /{gsub(/[ :]/,""); printf "%s", $0 > ("ecdsa-p384." m ".hex")}'
for i in 1 2 3; do
  printf 'turtl and OpenSSL, ECDSA message %s' "$i" > ecdsa-msg$i
  openssl dgst -sha384 -sign ecdsa-p384.key -out ecdsa-p384-openssl$i.sig ecdsa-msg$i
done
openssl pkey -in ecdsa-p384.key -pubout -out ecdsa-p384.pub

# P-384 keys in PKCS #8 and SubjectPublicKeyInfo (tests/openssl.rs, ecdsa and
# pkcs8 features): turtl reads the key above and writes it back byte for byte,
# reads the same key without its public point, and refuses a P-256 key and a
# P-384 key with explicit curve parameters.
openssl ec -in ecdsa-p384.key -no_public -out ecdsa-p384-no-public.sec1
openssl pkcs8 -topk8 -nocrypt -in ecdsa-p384-no-public.sec1 -out ecdsa-p384-no-public.key
rm ecdsa-p384-no-public.sec1
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ecdsa-p256.key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:explicit -out ecdsa-p384-explicit.key
openssl pkey -in ecdsa-p384-explicit.key -pubout -out ecdsa-p384-explicit.pub
