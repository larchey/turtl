#!/bin/sh
# Test data for tests/ssh.rs, from stock OpenSSH 10.7p2. Test keys only.
#
#   OPENSSH=/prefix ./make.sh openssh   keys, and OpenSSH's signature and certificate
#   TURTL_SSH_WRITE=1 cargo test --features ssh --test ssh   turtl's signatures and certificates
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
