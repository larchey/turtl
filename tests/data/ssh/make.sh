#!/bin/sh
# Test data for tests/ssh.rs, from stock OpenSSH 10.7p2. Test keys only.
#
#   OPENSSH=/prefix ./make.sh openssh   keys, and OpenSSH's signature and certificate
#   TURTL_SSH_WRITE=1 cargo test --all-features --test ssh --test ssh_keyfile
#                                       turtl's signatures, certificates and key files
#   OPENSSH=/prefix ./make.sh check     stock OpenSSH checks turtl's files, and an sshd login
#
# `check` runs sshd on 127.0.0.1:2222 and adds a user "alice"; run it as root in a
# throwaway container, for example fedora:43 with OpenSSH 10.7p2 built from the
# release tarball with --prefix=/prefix (sshd finds its helpers there).
set -u
cd "$(dirname "$0")"
B=${OPENSSH:-/usr}
K=$B/bin/ssh-keygen

case "${1:-}" in
openssh)
  rm -f ca ca.pub user user.pub host host.pub msg1.openssh.sig openssh-user-cert.pub
  $K -q -t mldsa87-p384 -N "" -C "turtl test CA" -f ca
  $K -q -t ed25519 -N "" -C user -f user
  $K -q -t ed25519 -N "" -C host -f host
  printf 'turtl and OpenSSH, message 1\n' > msg1
  printf 'turtl and OpenSSH, message 2\n' > msg2
  $K -q -Y sign -f ca -n file msg1 && mv msg1.sig msg1.openssh.sig
  cp user.pub ouser.pub
  $K -q -s ca -I openssh-cert -n alice -z 2 ouser.pub && mv ouser-cert.pub openssh-user-cert.pub
  rm -f ouser.pub
  # The CA key encrypted by ssh-keygen, with each cipher turtl reads.
  P="turtl test passphrase"
  for c in aes256-gcm@openssh.com chacha20-poly1305@openssh.com; do
    n=ca-${c%%@*}; rm -f $n; cp ca $n; chmod 600 $n
    $K -q -p -f $n -P "" -N "$P" -Z $c -a 4
  done
  rm -f ca-aes256-ctr; cp ca ca-aes256-ctr; chmod 600 ca-aes256-ctr
  $K -q -p -f ca-aes256-ctr -P "" -N "$P"   # the default cipher and rounds
  chmod 644 ca-aes256-* ca-chacha20-*
  ;;
check)
  pass=0 fail=0
  ok() { if "$@"; then echo "PASS: $desc"; pass=$((pass + 1)); else echo "FAIL: $desc"; fail=$((fail + 1)); fi; }
  no() { if "$@"; then echo "FAIL (accepted): $desc"; fail=$((fail + 1)); else echo "PASS (refused): $desc"; pass=$((pass + 1)); fi; }
  T=$(mktemp -d)
  $B/bin/ssh -V
  echo "test $(cat ca.pub)" > $T/allowed
  verify() { $K -Y verify -f $T/allowed -I test -n file -s "$1" < "$2"; }
  desc="turtl signature 1"; ok verify msg1.turtl.sig msg1
  desc="turtl signature 2"; ok verify msg2.turtl.sig msg2
  desc="turtl signature on another message"; no verify msg1.turtl.sig msg2
  # One base64 character changed inside the ML-DSA part, then inside r or s.
  awk 'NR == 10 { $0 = substr($0, 1, 20) (substr($0, 21, 1) == "A" ? "B" : "A") substr($0, 22) } { print }' msg1.turtl.sig > $T/bad-mldsa.sig
  n=$(wc -l < msg1.turtl.sig)
  awk -v L=$((n - 2)) 'NR == L { $0 = substr($0, 1, 5) (substr($0, 6, 1) == "A" ? "B" : "A") substr($0, 7) } { print }' msg1.turtl.sig > $T/bad-ecdsa.sig
  desc="turtl signature, ML-DSA part damaged"; no verify $T/bad-mldsa.sig msg1
  desc="turtl signature, ECDSA part damaged"; no verify $T/bad-ecdsa.sig msg1
  desc="certificate signed by turtl parses"; ok sh -c "$K -L -f user-cert.pub | grep -q 'Signing CA: MLDSA87-P384'"
  awk '{ s = $2; c = substr(s, length(s) - 10, 1); $2 = substr(s, 1, length(s) - 11) (c == "A" ? "B" : "A") substr(s, length(s) - 9); print }' user-cert.pub > $T/bad-cert.pub
  desc="certificate signed by turtl, damaged"; no sh -c "$K -L -f $T/bad-cert.pub > /dev/null"

  # turtl's key files: ssh-keygen reads them, decrypts the encrypted one
  # only with the right passphrase, re-encrypts it, and signs with it.
  P="turtl test passphrase"
  pub() { $K -y "$@" | cut -d' ' -f1-2; }
  want=$(cut -d' ' -f1-2 ca.pub)
  cp ca.turtl $T/plain; cp ca.turtl-encrypted $T/enc; chmod 600 $T/plain $T/enc
  desc="ssh-keygen reads turtl's unencrypted key file"; ok [ "$(pub -f $T/plain)" = "$want" ]
  desc="ssh-keygen reads turtl's encrypted key file with the passphrase"; ok [ "$(pub -P "$P" -f $T/enc)" = "$want" ]
  desc="ssh-keygen refuses turtl's encrypted key file with another passphrase"; no sh -c "$K -y -P 'not it' -f $T/enc > /dev/null 2>&1"
  reencrypt() { $K -q -p -f $T/enc -P "$P" -N "new passphrase" && [ "$(pub -P "new passphrase" -f $T/enc)" = "$want" ]; }
  desc="ssh-keygen re-encrypts turtl's key file under a new passphrase"; ok reencrypt
  desc="ssh-keygen removes the passphrase from turtl's key file"; ok $K -q -p -f $T/enc -P "new passphrase" -N ""
  $K -q -Y sign -f $T/enc -n file msg1 && mv msg1.sig $T/enc.sig
  desc="a signature from turtl's key file, once decrypted, verifies"; ok verify $T/enc.sig msg1

  # A login through stock sshd with TrustedUserCAKeys set to the turtl CA.
  mkdir -p /var/empty /run/sshd
  grep -q '^sshd:' /etc/passwd || echo 'sshd:x:74:74::/var/empty:/sbin/nologin' >> /etc/passwd
  grep -q '^alice:' /etc/passwd || {
    echo 'alice:x:1001:1001::/tmp:/bin/sh' >> /etc/passwd
    echo 'alice:*:20000:0:99999:7:::' >> /etc/shadow
  }
  cp host $T/hostkey; cp host-cert.pub $T/hostkey-cert.pub; chmod 600 $T/hostkey
  cp ca.pub $T/ca.pub; cp user $T/user; chmod 600 $T/user
  cat > $T/sshd_config <<C
Port 2222
ListenAddress 127.0.0.1
HostKey $T/hostkey
HostCertificate $T/hostkey-cert.pub
TrustedUserCAKeys $T/ca.pub
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
PidFile $T/sshd.pid
C
  $B/sbin/sshd -f $T/sshd_config -E $T/sshd.log || cat $T/sshd.log
  sleep 1
  # The client trusts the server only through its host certificate.
  echo "@cert-authority 127.0.0.1 $(cat ca.pub)" > $T/known_hosts
  login() {
    $B/bin/ssh -F none -p 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
      -o UserKnownHostsFile=$T/known_hosts -o LogLevel=ERROR -i $T/user -o CertificateFile="$1" \
      alice@127.0.0.1 echo logged-in 2>&1
  }
  out=$(login "$PWD/user-cert.pub"); echo "  ssh: $out"
  desc="login with the user certificate turtl signed, to a server known only by its turtl host certificate"; ok [ "$out" = logged-in ]
  out=$(login "$T/bad-cert.pub"); echo "  ssh: $out"
  desc="sshd login with that certificate damaged"; ok sh -c "echo \"$out\" | grep -q \"Permission denied (publickey)\""
  out=$(login "$PWD/user-forced-cert.pub"); echo "  ssh: $out"
  desc="sshd runs the command the turtl certificate forces"; ok [ "$out" = forced-by-turtl-cert ]
  # The host certificate: without a CA it trusts, the client refuses the server.
  echo "@cert-authority 127.0.0.1 $(cat user.pub)" > $T/known_hosts
  out=$(login "$PWD/user-cert.pub"); echo "  ssh: $out"
  desc="client refuses the server when it trusts another CA"; ok sh -c "echo \"$out\" | grep -q 'Host key verification failed'"
  cat $T/sshd.log
  kill "$(cat $T/sshd.pid)"
  rm -rf "$T"
  echo "passed $pass, failed $fail"
  [ "$fail" = 0 ]
  ;;
*)
  echo "usage: $0 openssh|check" >&2; exit 2 ;;
esac
