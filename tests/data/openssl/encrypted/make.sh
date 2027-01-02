#!/bin/sh
# Password-encrypted copies of ../ml-dsa-65.key, a test key, made by OpenSSL
# 3.5 for turtl's interop test. The password is a test password only.
#
# Run with OpenSSL 3.5 or later, with tests/data/openssl mounted at /out, e.g.
#   docker run --rm --network none -v "$PWD":/out IMAGE sh /out/encrypted/make.sh
#
# Then, after turtl has written encrypted/turtl.pem (tests/pkcs8_encrypted.rs,
# test `turtl_writes_the_fixture`, with TURTL_WRITE_FIXTURE=1), run it again
# with the argument `check`: OpenSSL must decrypt turtl's file to the same key.
set -eu
cd /out/encrypted
key=../ml-dsa-65.key
pass=pass:turtl-test-password
if [ "${1:-}" = check ]; then
  openssl pkey -in turtl.pem -passin $pass -out turtl-opened.key
  openssl pkey -in $key -out original.key
  cmp turtl-opened.key original.key
  rm turtl-opened.key original.key
  echo "OpenSSL read turtl.pem"
  exit 0
fi
# Accepted: PBES2, PBKDF2 with HMAC-SHA-2, AES-256-CBC.
for prf in hmacWithSHA256 hmacWithSHA384 hmacWithSHA512; do
  openssl pkcs8 -topk8 -in $key -v2 aes-256-cbc -v2prf $prf -iter 2048 -passout $pass \
    -out aes-256-cbc-$(echo $prf | tr A-Z a-z | sed 's/hmacwith//').pem
done
# Refused: SHA-1 as the PRF, a cipher other than AES-256-CBC, scrypt, PBES1.
openssl pkcs8 -topk8 -in $key -v2 aes-256-cbc -v2prf hmacWithSHA1 -iter 2048 -passout $pass -out prf-sha1.pem
openssl pkcs8 -topk8 -in $key -v2 aes-128-cbc -v2prf hmacWithSHA256 -iter 2048 -passout $pass -out aes-128-cbc.pem
openssl pkcs8 -topk8 -in $key -scrypt -scrypt_N 1024 -passout $pass -out scrypt.pem
openssl pkcs8 -topk8 -in $key -v1 PBE-SHA1-3DES -iter 2048 -passout $pass -out pbes1.pem
openssl version > VERSION
